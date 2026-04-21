"""
pipeline/full.py — V2 labeling pipeline entry point.

`analyze_snippet(source, language, populate_dynamic, specs_dir)`

Layers:
  1. Static AST analysis — calls analyze_snippet_static() to get
     C-field snapshots (same as V1).
  2. Shadow taint propagation — runs TaintPropagator over the AST and
     merges TField into each snapshot.
  3. Dynamic V/L capture (optional, requires populate_dynamic=True) —
     runs the snippet under sys.settrace + lifecycle hooks and merges
     VField and LField into snapshots.
  4. Predicate evaluation — re-evaluates taint-flow predicates using the
     populated T field, then corrects snippet-level labels.

Returns a AnalysisResult that extends the V1 result with populated
V/T/L fields.

Reading guide — start here, then follow imports:
  analyze_snippet()              ← top-level entry point (this file)
  analyze_snippet_static()       ← pipeline/static.py (V1 C-field)
  TaintPropagator.visit()        ← taint/propagator.py (taint flow)
  StateCollector.make_trace_callback() ← dynamic/tracer.py (runtime capture)
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from labeling.verifier_registry import get_chain

# V1 static analysis
from pipeline.static import (
    InstrumentationResult,
    Snapshot,
    analyze_snippet_static,
)

# V2 snapshot fields
from pipeline.snapshot import LField, TField, VField

# Taint propagator
from taint.propagator import TaintPropagator
from taint.specs import load_taint_specs

# Dynamic instrumentation
from dynamic import list_defined_functions, run_dynamic_analysis

# ---------------------------------------------------------------------------
# CWE → predicate-ID mapping for taint-flow predicates
# These predicates cannot fire from static C-field alone; they need T.sinks_reached.
# ---------------------------------------------------------------------------
_CWE_TO_PRED: Dict[str, str] = {
    "CWE-89":  "P_89",
    "CWE-22":  "P_22",
    "CWE-78":  "P_78",
    "CWE-94":  "P_94",
    "CWE-502": "P_502",
    "CWE-918": "P_918",
    "CWE-611": "P_611",
    "CWE-79":  "P_79",
    "CWE-676": "P_676",   # os.exec* sinks defined in taint_specs.yaml
}

# Taint kinds that represent actual untrusted external input.
# Bare 'param' taint is intentionally excluded — function parameters that
# receive unknown arguments are tracked for flow, but they don't constitute
# evidence of untrusted-source injection unless they came from one of the
# sources below.  This prevents false positives like:
#   def verify_file_integrity(filepath): open(filepath, ...)
# firing P_22 just because `filepath` is a function parameter.
_UNTRUSTED_TAINT_KINDS: frozenset = frozenset({
    "http_param", "http_body", "http_header", "file_upload",
    "cli_arg",    "env_var",   "stdin",       "file_content",
})

# Subset of _UNTRUSTED_TAINT_KINDS used for the cross-function "relaxed gate":
# if ANY variable in the snippet carries one of these kinds, we allow
# param-tainted sinks too (they may be called from an untrusted context).
#
# file_content is intentionally EXCLUDED: a function that reads a file
# opened via a parameter doesn't imply the file contents came from an
# untrusted external caller.  test5's leak_file_handle(filename) → f.read()
# produces file_content taint internally — that should NOT cause open(filename)
# to fire P_22 via the relaxed gate.  Only genuine externally-visible entry
# points (CLI, HTTP, stdin, env) justify the gate.
_EXTERNAL_INPUT_KINDS: frozenset = frozenset({
    "http_param", "http_body", "http_header", "file_upload",
    "cli_arg",    "env_var",   "stdin",
})

# Predicates where static pattern-matching alone is insufficient evidence —
# they MUST have T.sinks_reached support to fire at snippet level.
#
# P_22  (path traversal):  USER_CONTROLLED_VAR_RE matches many benign variable
#        names — without taint evidence these are false positives.
# P_78  (command injection): os.system / subprocess can be called safely with
#        literal commands — taint confirms user data reaches the shell.
# P_94  (code injection):    eval/exec can be called with literal expressions —
#        taint confirms user data reaches the code evaluator.
# P_502 (deserialization):   deserializers can be called with hardcoded data —
#        taint confirms untrusted bytes/stream are being deserialized.
# P_676 (dangerous function): os.exec* can be called with literal paths —
#        taint confirms user data reaches the process-replacement call.
_TAINT_REQUIRED_PREDS: frozenset = frozenset({
    "P_22", "P_78", "P_94", "P_502", "P_676",
})


# ---------------------------------------------------------------------------
# Analysis result type
# ---------------------------------------------------------------------------

@dataclass
class AnalysisResult:
    """
    Full V2 analysis result.

    Fields mirror InstrumentationResult but snapshots now carry populated
    V, T, and L objects when dynamic execution succeeded.
    """
    v1: InstrumentationResult         # the underlying V1 result
    taint_sink_hits: List[Dict]       # raw sink hit records from TaintPropagator
    dynamic_ran: bool                 # True if sys.settrace execution succeeded
    warnings: List[str] = field(default_factory=list)
    # Layer 4c: snippet-level labels from Semgrep + verifier chain {cwe: 1}
    verified_snippet_labels: Dict[str, int] = field(default_factory=dict)

    # --- convenience pass-throughs ---

    @property
    def snapshots(self) -> List[Snapshot]:
        return self.v1.snapshots

    @property
    def snippet_labels(self) -> Dict[str, int]:
        return self.v1.snippet_labels

    @property
    def snippet(self):
        return self.v1.snippet

    @property
    def metadata(self) -> Dict:
        return self.v1.metadata


# Keep old name as alias.
V2InstrumentationResult = AnalysisResult


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

_DEFAULT_SPECS_DIR = Path(__file__).parent.parent / "specs"


def analyze_snippet(
    source: str,
    language: str = "python",
    populate_dynamic: bool = True,
    specs_dir: Optional[str] = None,
) -> AnalysisResult:
    """
    Full V2 pipeline: static C-field + shadow taint + optional dynamic V/L.

    Args:
        source           — Python source code string.
        language         — 'python' (only Python is supported for V2).
        populate_dynamic — if True, run the code under sys.settrace to
                           populate V and L fields.  Defaults to True.
        specs_dir        — directory containing taint_specs.yaml.
                           Defaults to ExecSAE/specs/.

    Returns:
        AnalysisResult with populated snapshot fields.
    """
    warnings: List[str] = []
    dynamic_ran = False

    # ── Layer 1: V1 static analysis (C-field + static predicates) ─────────
    v1_result = analyze_snippet_static(source, language)

    if language != "python":
        # C/C++ has no dynamic layer yet.
        return AnalysisResult(
            v1=v1_result,
            taint_sink_hits=[],
            dynamic_ran=False,
            warnings=["V2 dynamic analysis is Python-only."],
        )

    # ── Layer 2: Shadow taint propagation ─────────────────────────────────
    _specs_dir = Path(specs_dir) if specs_dir else _DEFAULT_SPECS_DIR
    taint_specs_path = str(_specs_dir / "taint_specs.yaml")
    sources, sinks, sanitizers = load_taint_specs(taint_specs_path)

    try:
        tree = ast.parse(source)
        propagator = TaintPropagator(sources, sinks, sanitizers)
        propagator.visit(tree)
    except SyntaxError as exc:
        warnings.append(f"TaintPropagator: SyntaxError — {exc}")
        propagator = None

    # Merge taint results into snapshots.
    if propagator is not None:
        _apply_taint_fields(v1_result.snapshots, propagator)

    # ── Layer 3: Dynamic V / L capture ────────────────────────────────────
    if populate_dynamic:
        fn_names = list_defined_functions(source)
        try:
            collector, stub_registry, lifecycle_tracker = run_dynamic_analysis(
                source, fn_names
            )
            _apply_value_fields(v1_result.snapshots, collector)
            _apply_lifecycle_fields(v1_result.snapshots, lifecycle_tracker)
            _apply_stub_call_sites(v1_result.snapshots, stub_registry)
            dynamic_ran = True
        except Exception as exc:
            warnings.append(f"Dynamic instrumentation failed: {exc}")

    # ── Layer 0: Semgrep scan (runs after dynamic so L/T/V are available) ────
    semgrep_candidates: List[Dict] = []
    if language == "python":
        try:
            from semgrep.scanner import scan_file as _semgrep_scan
            semgrep_candidates = _semgrep_scan(source)
        except Exception as exc:
            warnings.append(f"Semgrep scan failed: {exc}")
    _attach_semgrep_candidates(v1_result.snapshots, semgrep_candidates)

    # L-field lifecycle candidates (CWE-401/667) bypass Semgrep — generated
    # from runtime L-field state instead.
    lifecycle_candidates = _generate_lifecycle_candidates(v1_result.snapshots)
    for snap in v1_result.snapshots:
        snap.semgrep_candidates.extend(lifecycle_candidates)

    # ── Layer 4: Re-evaluate taint-flow predicate labels per snapshot ──────
    # The V1 static labels were computed before T was populated, so predicates
    # like P_89 that check T.sinks_reached are stuck at 0. Re-run taint-flow
    # predicates now so that e.g. cursor.execute gets P_89=1 in its per-line
    # label dict.
    _label_taint_sinks_per_snapshot(v1_result.snapshots)

    # ── Layer 4b: Correct snippet-level labels using per-snapshot evidence ──
    # Static predicates (e.g. SQLInjectionPredicate) can fire on raw keyword
    # matches (e.g. SQL_KEYWORD_RE sees "update" in "encryptor.update(...)").
    # After taint propagation we know which taint-flow predicates *actually*
    # fired at the per-snapshot level. Override snippet_labels so the top-level
    # CWE table can never show a taint-flow predicate that has zero per-snapshot
    # support, eliminating false positives from overly broad static heuristics.
    _correct_labels_from_taint_evidence(v1_result)

    # ── Layer 4c (new): Verify Semgrep candidates against C/V/T/L state ────
    verified_snippet_labels = verify_candidates(v1_result.snapshots, v1_result.snippet)

    return AnalysisResult(
        v1=v1_result,
        taint_sink_hits=propagator.sink_hits if propagator else [],
        dynamic_ran=dynamic_ran,
        warnings=warnings,
        verified_snippet_labels=verified_snippet_labels,
    )


# Keep old name as alias.
instrument_snippet_v2 = analyze_snippet


# ---------------------------------------------------------------------------
# Field merge helpers (Layer 2 & 3)
# ---------------------------------------------------------------------------

def _apply_taint_fields(
    snapshots: List[Snapshot],
    propagator: TaintPropagator,
) -> None:
    """Populate snapshot.T from TaintPropagator results.

    Taint-kind tiering:
    ────────────────────
    The propagator marks every function parameter with kind 'param', which is
    cheap to compute but causes false positives: `open(filepath)` fires P_22
    on any function that opens a file, even when there is no evidence that
    `filepath` came from user input.

    Fix: only promote a sink hit to T.sinks_reached when:
      (a) the taint came DIRECTLY from an untrusted source kind
          (http_param, cli_arg, stdin, env_var, file_content, …), OR
      (b) the snippet has at least ONE external-input taint anywhere —
          indicating an entry point (main, handler, …) whose args were marked
          cli_arg, or a web framework source — in which case we allow
          param-tainted sinks too, because they may be reachable via
          cross-function calls that the propagator doesn't trace
          inter-procedurally.

    This lets `main(user_input) → search_products(term) → cursor.execute`
    fire P_89 (test2), while `verify_file_integrity(filepath) → open(filepath)`
    does NOT fire P_22 (test1) since no untrusted source is present.
    """
    # Pre-compute once: does the snippet have any EXTERNAL-input-source taint?
    # Uses _EXTERNAL_INPUT_KINDS (not _UNTRUSTED_TAINT_KINDS) to avoid
    # file_content triggering the gate on internal file-read patterns.
    has_untrusted_source: bool = any(
        tv.taints & _EXTERNAL_INPUT_KINDS
        for line_vars in propagator.taint_by_line.values()
        for tv in line_vars.values()
    ) or any(
        hit.get("tainted_with", set()) & _EXTERNAL_INPUT_KINDS
        for hit in propagator.sink_hits
    )

    for snap in snapshots:
        line = snap.program_point.line_no
        taint_at_line = propagator.taint_by_line.get(line, {})

        t = TField()
        for var_name, taint_val in taint_at_line.items():
            t.tainted.add(var_name)
            t.tainted_with[var_name] = set(taint_val.taints)
            if taint_val.sources:
                t.sources[var_name] = taint_val.sources[0][1]

        # Attach sink hits using tiered filtering (see docstring above).
        for hit in propagator.sink_hits:
            if hit["line"] != line:
                continue
            taint_kinds = hit.get("tainted_with", set())
            if not taint_kinds:
                continue
            if (taint_kinds & _UNTRUSTED_TAINT_KINDS or
                    (has_untrusted_source and taint_kinds)):
                t.sinks_reached.add((
                    hit["sink_function"],
                    hit["cwe"],
                    line,
                ))

        if t.tainted or t.sinks_reached:
            t.populated = True

        snap.T = t  # type: ignore[assignment]


def _apply_value_fields(
    snapshots: List[Snapshot],
    collector,
) -> None:
    """Populate snapshot.V from StateCollector results."""
    states_by_line = collector.get_states_by_line()
    for snap in snapshots:
        line = snap.program_point.line_no
        captured = states_by_line.get(line)
        if captured:
            # Use the most-recent captured state at this line.
            last = captured[-1]
            v = VField(values=dict(last.local_vars), populated=True)
            snap.V = v  # type: ignore[assignment]


def _apply_lifecycle_fields(
    snapshots: List[Snapshot],
    tracker,
) -> None:
    """Populate snapshot.L from LifecycleTracker state (same state for all snapshots)."""
    state = tracker.get_state()
    populated = bool(
        state["open_files"] or state["held_locks"] or
        state["closed_files"] or state["released_locks"]
    )
    if not populated:
        return
    l = LField(
        open_files=state["open_files"],
        closed_files=state["closed_files"],
        held_locks=state["held_locks"],
        released_locks=state["released_locks"],
        populated=True,
    )
    for snap in snapshots:
        snap.L = l  # type: ignore[assignment]


def _apply_stub_call_sites(
    snapshots: List[Snapshot],
    registry,
) -> None:
    """
    Merge stub-recorded sink calls into existing snapshots.

    If no matching snapshot exists for a stub call's line, create a
    synthetic one so predicates can fire on it.
    """
    from pipeline.static import CField, ProgramPoint, Snapshot as _Snap

    by_line = {s.program_point.line_no: s for s in snapshots}

    for call in registry.calls:
        line = call.get("line_no")
        if line is None:
            continue
        snap = by_line.get(line)
        if snap is None:
            # Create synthetic snapshot for this stub call site.
            snap = _Snap(
                program_point=ProgramPoint(
                    line_no=line,
                    col_offset=0,
                    kind="stubbed_call",
                    name=call["name"],
                ),
                C=CField(
                    stack=["<stub>"],
                    local_calls=[call["name"]],
                    tags=set(),
                    enclosing_function=None,
                ),
            )
            snapshots.append(snap)
            by_line[line] = snap

        # Attach recorded args to V.
        if snap.V is None:
            snap.V = VField()  # type: ignore[assignment]
        v = snap.V
        for i, arg_repr in enumerate(call.get("args", [])):
            v.values[f"arg_{i}"] = arg_repr
        for k, val_repr in call.get("kwargs", {}).items():
            v.values[f"kw_{k}"] = val_repr
        v.populated = True

    # Re-sort snapshots by line number.
    snapshots.sort(key=lambda s: s.program_point.line_no)


# ---------------------------------------------------------------------------
# Label correction helpers (Layer 4)
# ---------------------------------------------------------------------------

def _label_taint_sinks_per_snapshot(snapshots: List[Snapshot]) -> None:
    """
    After T-field merge, update snap.labels for every taint-flow predicate.

    The V1 static labels were computed before T was populated, so predicates
    like P_89 that check T.sinks_reached are stuck at 0. This pass fires
    them correctly at the per-snapshot level.
    """
    for snap in snapshots:
        t = snap.T
        if t is None or not getattr(t, "populated", False):
            continue
        for (sink_fn, cwe, _line) in t.sinks_reached:
            pred_id = _CWE_TO_PRED.get(cwe)
            if pred_id:
                snap.labels[pred_id] = 1


def _correct_labels_from_taint_evidence(v1_result: "InstrumentationResult") -> None:
    """
    Override snippet-level labels for taint-flow predicates using per-snapshot
    ground truth.

    Static predicates (e.g. SQLInjectionPredicate) match raw keywords and can
    fire on safe code — for example, SQL_KEYWORD_RE (case-insensitive) sees
    "update" inside "encryptor.update(plaintext)" and falsely fires P_89.

    After taint propagation has populated snap.T and _label_taint_sinks_per_snapshot
    has updated per-snapshot labels, we know exactly which taint-flow predicates
    have real evidence.  This function:
      1. Collects every predicate_id that fires in at least one snapshot (via
         snap.labels — set by static predicates and _label_taint_sinks_per_snapshot).
      2. Separately collects predicate IDs with T.sinks_reached evidence.
      3. For each taint-flow predicate (those listed in _CWE_TO_PRED):
         - If it's in _TAINT_REQUIRED_PREDS: only set to 1 when T.sinks_reached
           evidence exists — static pattern matching alone is insufficient.
           (P_22: USER_CONTROLLED_VAR_RE matches many benign variable names.)
         - Otherwise: set to 1 if fired in any snapshot (static OR taint),
           zero out if no snapshot evidence.
    Non-taint-flow predicates (crypto, RNG, etc.) are left unchanged.
    """
    # Collect predicate IDs that have per-snapshot evidence (static + taint).
    fired_in_snapshot: set = set()
    for snap in v1_result.snapshots:
        for pid, val in snap.labels.items():
            if val == 1:
                fired_in_snapshot.add(pid)

    # Collect predicate IDs with T.sinks_reached evidence specifically.
    taint_sink_fired: set = set()
    for snap in v1_result.snapshots:
        t = snap.T
        if t is None or not getattr(t, "populated", False):
            continue
        for (_sink_fn, cwe, _line) in t.sinks_reached:
            pid = _CWE_TO_PRED.get(cwe)
            if pid:
                taint_sink_fired.add(pid)

    # Taint-flow predicates managed by T.sinks_reached.
    taint_pred_ids = set(_CWE_TO_PRED.values())

    for pid in taint_pred_ids:
        if pid in _TAINT_REQUIRED_PREDS:
            # These predicates require taint evidence — static alone is noise.
            v1_result.snippet_labels[pid] = 1 if pid in taint_sink_fired else 0
        elif pid in fired_in_snapshot:
            v1_result.snippet_labels[pid] = 1
        else:
            # Zero out even if the static heuristic fired — it was a false positive.
            v1_result.snippet_labels[pid] = 0


# ---------------------------------------------------------------------------
# Layer 0 + Layer 4 (new): Semgrep scan → verifier confirmation
# ---------------------------------------------------------------------------

def _attach_semgrep_candidates(
    snapshots: List[Snapshot],
    semgrep_candidates: List[Dict],
) -> None:
    """Map Layer 0 Semgrep findings to snapshots whose line falls in [line_start, line_end]."""
    by_line: Dict[int, List[Dict]] = {}
    for candidate in semgrep_candidates:
        for ln in range(candidate["line_start"], candidate["line_end"] + 1):
            by_line.setdefault(ln, []).append(candidate)
    for snap in snapshots:
        snap.semgrep_candidates = by_line.get(snap.program_point.line_no, [])


def _generate_lifecycle_candidates(snapshots: List[Snapshot]) -> List[Dict]:
    """Generate CWE-401/667 candidates from L-field end-state (Semgrep can't detect this).

    Scans all snapshots for an L field with populated open_files / held_locks
    and emits one candidate per relevant snapshot line.
    """
    candidates: List[Dict] = []
    seen_lines_401: set = set()
    seen_lines_667: set = set()
    for snap in snapshots:
        l = snap.L
        if l is None or not getattr(l, "populated", False):
            continue
        ln = snap.program_point.line_no
        if l.open_files and ln not in seen_lines_401:
            candidates.append({
                "cwe": "CWE-401",
                "rule_id": "execsae.lifecycle.resource-leak",
                "line_start": ln,
                "line_end": ln,
                "col_start": 0,
                "col_end": 0,
                "severity": "WARNING",
                "metavars": {},
                "message": "Resource opened but never closed.",
            })
            seen_lines_401.add(ln)
        if l.held_locks and ln not in seen_lines_667:
            candidates.append({
                "cwe": "CWE-667",
                "rule_id": "execsae.lifecycle.lock-leak",
                "line_start": ln,
                "line_end": ln,
                "col_start": 0,
                "col_end": 0,
                "severity": "WARNING",
                "metavars": {},
                "message": "Lock acquired but never released.",
            })
            seen_lines_667.add(ln)
    return candidates


def verify_candidates(
    snapshots: List[Snapshot],
    snippet,
) -> Dict[str, int]:
    """Layer 4 (new): run verifier chains on each Semgrep candidate per snapshot.

    Returns a snippet-level dict {cwe: 1} for every CWE confirmed by at
    least one snapshot, and writes snap.verified_labels on each snapshot.
    """
    snippet_verified: Dict[str, int] = {}
    for snap in snapshots:
        for candidate in snap.semgrep_candidates:
            cwe = candidate.get("cwe", "")
            chain = get_chain(cwe)
            if all(v.verify(snap, candidate, snippet) for v in chain):
                snap.verified_labels[cwe] = 1
                snippet_verified[cwe] = 1
    return snippet_verified
