"""
pipeline/full.py — V2 labeling pipeline entry point.

`analyze_snippet(source, language, populate_dynamic, specs_dir)`

Stages:
  1. Semgrep (Layer 0) — static pattern detection → semgrep_candidates
  2. Static AST analysis (Layer 1) — C-field snapshots via analyze_snippet_static()
  3. Shadow taint propagation (Layer 2) — TaintPropagator → snap.T
  4. Dynamic V/L capture (Layer 3, optional) — sys.settrace → snap.V, snap.L
  5. Merge + Label (Layer 4) — merger.merge() produces authoritative snippet_labels

Returns an AnalysisResult with a single authoritative snippet_labels dict.

Reading guide — start here, then follow imports:
  analyze_snippet()              ← top-level entry point (this file)
  pipeline.merger.merge()        ← 3-pass merge (Semgrep → taint → lifecycle)
  analyze_snippet_static()       ← pipeline/static.py (V1 C-field)
  TaintPropagator.visit()        ← taint/propagator.py (taint flow)
  StateCollector.make_trace_callback() ← dynamic/tracer.py (runtime capture)
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from pipeline.merger import merge as _merger_merge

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

# C-field intrinsic CWE detection (Layer 1 tag → candidate generation)
from labeling.constants import WEAK_HASH_FUNCTIONS, WEAK_RNG_FUNCTIONS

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
    # Authoritative CWE labels from merger (Semgrep + taint + dynamic) {cwe: 1}
    snippet_labels: Dict[str, int] = field(default_factory=dict)
    # Provenance for each label: {cwe: {source, rule_id, line, sink_fn}}
    # source is one of: "semgrep" | "taint" | "dynamic"
    label_sources: Dict[str, dict] = field(default_factory=dict)

    # --- convenience pass-throughs ---

    @property
    def snapshots(self) -> List[Snapshot]:
        return self.v1.snapshots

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
    populate_taint: bool = True,
    specs_dir: Optional[str] = None,
) -> AnalysisResult:
    """
    Full V2 pipeline: static C-field + shadow taint + optional dynamic V/L.

    Args:
        source           — Python source code string.
        language         — 'python' (only Python is supported for V2).
        populate_dynamic — if True, run the code under sys.settrace to
                           populate V and L fields.  Defaults to True.
        populate_taint   — if True, run shadow taint propagation (Layer 2).
                           Set False for static mode (Semgrep + C-tags only).
        specs_dir        — directory containing taint_specs.yaml.
                           Defaults to ExecSAE/specs/.

    Returns:
        AnalysisResult with populated snapshot fields.
    """
    warnings: List[str] = []
    dynamic_ran = False

    # ── Layer 1: V1 static analysis (C-field) ────────────────────────────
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
    propagator = None
    if populate_taint:
        _specs_dir = Path(specs_dir) if specs_dir else _DEFAULT_SPECS_DIR
        taint_specs_path = str(_specs_dir / "taint_specs.yaml")
        sources, sinks, sanitizers = load_taint_specs(taint_specs_path)

        try:
            tree = ast.parse(source)
            propagator = TaintPropagator(sources, sinks, sanitizers)
            propagator.visit(tree)
        except SyntaxError as exc:
            warnings.append(f"TaintPropagator: SyntaxError — {exc}")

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

    # C-field tag candidates (CWE-328/330) — intrinsic CWEs where calling the
    # function is the vulnerability; no taint required.
    tag_candidates = _generate_tag_candidates(v1_result.snapshots)
    _tag_by_line: Dict[int, List[Dict]] = {}
    for _tc in tag_candidates:
        _tag_by_line.setdefault(_tc["line_start"], []).append(_tc)
    for snap in v1_result.snapshots:
        snap.semgrep_candidates.extend(_tag_by_line.get(snap.program_point.line_no, []))

    # ── Layer 4: Merge + Label ─────────────────────────────────────────────
    # Pass 1: verify Semgrep candidates via verifier chains (T/V/L evidence)
    # Pass 2: add taint-only CWEs from snap.T.sinks_reached
    # Pass 3: add lifecycle CWEs from L-field candidates
    snippet_labels, label_sources = _merger_merge(v1_result.snapshots, v1_result.snippet)

    # Pass 4: direct-label sink hits that landed off-snapshot (e.g. return statements).
    # These come from SpecialSinkDetectors and carry a concrete source kind — no nearest-
    # snapshot fallback needed; just promote them straight to snippet_labels.
    if propagator:
        snapshot_lines: Set[int] = {s.program_point.line_no for s in v1_result.snapshots}
        for hit in propagator.sink_hits:
            if hit["line"] in snapshot_lines:
                continue  # already handled via snap.T.sinks_reached in merger Pass 2
            cwe = hit.get("cwe", "")
            if not cwe or cwe in snippet_labels:
                continue
            taint_kinds = hit.get("tainted_with", set())
            if taint_kinds & _UNTRUSTED_TAINT_KINDS:
                snippet_labels[cwe] = 1
                label_sources[cwe] = {
                    "source":  "taint",
                    "rule_id": "",
                    "line":    hit["line"],
                    "sink_fn": hit.get("sink_function", ""),
                }

    return AnalysisResult(
        v1=v1_result,
        taint_sink_hits=propagator.sink_hits if propagator else [],
        dynamic_ran=dynamic_ran,
        warnings=warnings,
        snippet_labels=snippet_labels,
        label_sources=label_sources,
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
# Layer 0 helpers: Semgrep candidate attachment + lifecycle generation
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


# C-field tag → (constants set, CWE, rule_id)
# The constants set is the authoritative whitelist; the C-tag is the coarse Layer 1 filter.
_TAG_INTRINSIC: List[Tuple[str, frozenset, str, str]] = [
    ("weak_rng_source",       WEAK_RNG_FUNCTIONS,  "CWE-330", "execsae.intrinsic.weak-rng"),
    ("weak_crypto_primitive", WEAK_HASH_FUNCTIONS, "CWE-328", "execsae.intrinsic.weak-hash"),
]


def _generate_tag_candidates(snapshots: List[Snapshot]) -> List[Dict]:
    """Generate CWE-328/330 candidates from C-field tags + constants.py validation.

    Fires for Call-kind snapshots where the C-tag is set AND the call name is
    in the corresponding constants.py authoritative set.  No taint required —
    calling the function IS the vulnerability.
    """
    candidates: List[Dict] = []
    seen: set = set()
    for snap in snapshots:
        if snap.program_point.kind != "Call":
            continue
        name = snap.program_point.name
        line = snap.program_point.line_no
        for tag, func_set, cwe, rule_id in _TAG_INTRINSIC:
            if tag not in snap.C.tags:
                continue
            if name not in func_set:
                continue
            key = (cwe, line)
            if key in seen:
                continue
            seen.add(key)
            candidates.append({
                "cwe":        cwe,
                "rule_id":    rule_id,
                "line_start": line,
                "line_end":   line,
                "col_start":  0,
                "col_end":    0,
                "severity":   "WARNING",
                "metavars":   {},
                "message":    f"Dangerous function (C-field): {name}",
            })
    return candidates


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


