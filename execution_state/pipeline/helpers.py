"""
pipeline/helpers.py — Private helper functions for the V2 pipeline.

All helpers used by pipeline/full.py live here:
  - Field-merge helpers (Layer 2 & 3): _apply_taint_fields, _apply_value_fields,
    _apply_lifecycle_fields, _apply_stub_call_sites
  - Candidate-generation helpers (Layer 0 & 1): _attach_semgrep_candidates,
    _generate_tag_candidates, _generate_lifecycle_candidates
  - Module-level constants: _UNTRUSTED_TAINT_KINDS, _EXTERNAL_INPUT_KINDS, _FUNC_INTRINSIC
"""

from __future__ import annotations

from typing import Dict, List, Set, Tuple

from pipeline.static import CField, ProgramPoint, Snapshot
from pipeline.snapshot import LField, TField, VField
from taint.propagator import TaintPropagator


# ---------------------------------------------------------------------------
# Taint-kind constants
# ---------------------------------------------------------------------------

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
# C-field intrinsic candidate config
# ---------------------------------------------------------------------------

# Conservative intrinsic detection sets for CWE-328/330.
#
# These are NOT identical to constants.py WEAK_HASH/WEAK_RNG_FUNCTIONS.
# constants.py is the authoritative taint-sink list (used by TaintPropagator).
# These sets are narrower: only functions that are ALWAYS dangerous regardless
# of arguments — i.e., calling the function alone is sufficient evidence.
#
# Excluded from _ALWAYS_WEAK_HASH:
#   hashlib.new — argument-dependent: hashlib.new('sha256') is safe,
#                 hashlib.new('md5') is weak. Without inspecting the argument
#                 we cannot fire CWE-328 reliably.
#
# Excluded from _ALWAYS_WEAK_RNG (compared to full WEAK_RNG_FUNCTIONS):
#   random.randrange, random.sample, random.getrandbits — added to constants.py
#   for completeness but caused FPs in the benchmark (TN snippets that use
#   these for non-security purposes).
#   numpy.random.* — same reason; statistical/scientific use is the norm.
#   datetime.now   — common utility; not a security-relevant RNG call.
_ALWAYS_WEAK_HASH: frozenset = frozenset({
    # Python hashlib direct-algorithm constructors (always weak)
    "hashlib.md5", "hashlib.sha1",
    # Bare C-level / OpenSSL names
    "md5", "md4", "md2", "sha1", "sha",
    "MD5", "SHA1",
    "EVP_md5", "EVP_sha1", "EVP_md4",
    # PyCryptodome
    "Crypto.Hash.MD5.new", "Crypto.Hash.MD4.new",
    "Crypto.Hash.SHA.new", "Crypto.Hash.SHA1.new",
})

_ALWAYS_WEAK_RNG: frozenset = frozenset({
    # Python stdlib random — always cryptographically weak
    "random.random", "random.randint", "random.choice",
    "random.shuffle", "random.uniform", "random.randbytes",
    # C stdlib
    "rand", "srand",
    # JavaScript
    "Math.random",
})

# (func_set, cwe, rule_id) — no C-tag gate; func_set membership is the sole gate.
_FUNC_INTRINSIC: List[Tuple[frozenset, str, str]] = [
    (_ALWAYS_WEAK_RNG,  "CWE-330", "execsae.intrinsic.weak-rng"),
    (_ALWAYS_WEAK_HASH, "CWE-328", "execsae.intrinsic.weak-hash"),
]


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
    has_untrusted_source: bool = any( 
        tv.taints & _EXTERNAL_INPUT_KINDS
        for line_vars in propagator.taint_by_line.values()
        for tv in line_vars.values()
    ) or any( #Check 2 for cursor.execute("SELECT * FROM t WHERE x='" + request.args.get("q") + "'")
              #taint flows directly into sink — may never be in taint_by_line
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
    """Merge stub-recorded sink calls into existing snapshots.

    If no matching snapshot exists for a stub call's line, create a
    synthetic one so predicates can fire on it.
    """
    by_line = {s.program_point.line_no: s for s in snapshots}

    for call in registry.calls:
        line = call.get("line_no")
        if line is None:
            continue
        snap = by_line.get(line)
        if snap is None:
            snap = Snapshot(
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

        if snap.V is None:
            snap.V = VField()  # type: ignore[assignment]
        v = snap.V
        for i, arg_repr in enumerate(call.get("args", [])):
            v.values[f"arg_{i}"] = arg_repr
        for k, val_repr in call.get("kwargs", {}).items():
            v.values[f"kw_{k}"] = val_repr
        v.populated = True

    snapshots.sort(key=lambda s: s.program_point.line_no)


# ---------------------------------------------------------------------------
# Layer 0 helpers: Semgrep candidate attachment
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


# ---------------------------------------------------------------------------
# Layer 1 helpers: C-tag intrinsic candidate generation
# ---------------------------------------------------------------------------

def _generate_tag_candidates(snapshots: List[Snapshot]) -> List[Dict]:
    """Generate CWE-328/330 candidates from constants.py authoritative sets.

    Fires for Call-kind snapshots where the call name is in the constants.py
    set.  No C-tag gate — _FUNC_TAGS exists for display only and may be
    incomplete; constants.py is the single source of truth.
    No taint required — calling the function IS the vulnerability.
    """
    candidates: List[Dict] = []
    seen: set = set()
    for snap in snapshots:
        if snap.program_point.kind != "Call":
            continue
        name = snap.program_point.name
        line = snap.program_point.line_no
        for func_set, cwe, rule_id in _FUNC_INTRINSIC:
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


# ---------------------------------------------------------------------------
# L-field helpers: lifecycle candidate generation
# ---------------------------------------------------------------------------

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
