"""
pipeline/full.py — V2 labeling pipeline entry point.

`analyze_snippet(source, language, populate_taint, populate_dynamic, specs_dir)`

Stages:
  1. Semgrep (Layer 0) — static pattern detection → semgrep_candidates
  2. Static AST analysis (Layer 1) — C-field snapshots via analyze_snippet_static()
  3. Shadow taint propagation (Layer 2) — TaintPropagator → snap.T
  4. Dynamic V/L capture (Layer 3, optional) — sys.settrace → snap.V, snap.L
  5. Merge + Label (Layer 4) — merger.merge() produces authoritative snippet_labels

Returns an AnalysisResult with a single authoritative snippet_labels dict.

Reading guide — start here, then follow imports:
  analyze_snippet()              ← top-level entry point (this file)
  pipeline.helpers               ← all field-merge and candidate helpers
  pipeline.merger.merge()        ← 3-pass merge (Semgrep → taint → lifecycle)
  analyze_snippet_static()       ← pipeline/static.py (V1 C-field)
  TaintPropagator.visit()        ← taint/propagator.py (taint flow)
  StateCollector.make_trace_callback() ← dynamic/tracer.py (runtime capture)
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set

from pipeline.merger import merge as _merger_merge

# V1 static analysis
from pipeline.static import (
    InstrumentationResult,
    Snapshot,
    analyze_snippet_static,
)

# Taint propagator
from taint.propagator import TaintPropagator
from taint.specs import load_taint_specs

# Dynamic instrumentation
from dynamic import list_defined_functions, run_dynamic_analysis

# All private helpers and constants
from pipeline.helpers import (
    _UNTRUSTED_TAINT_KINDS,
    _apply_taint_fields,
    _apply_value_fields,
    _apply_lifecycle_fields,
    _apply_stub_call_sites,
    _attach_semgrep_candidates,
    _generate_tag_candidates,
    _generate_lifecycle_candidates,
)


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
    # source is one of: "semgrep" | "taint" | "dynamic" | "static"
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
