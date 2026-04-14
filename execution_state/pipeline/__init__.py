"""
pipeline/ — Orchestration layer.  Start reading here.

Reading order for new contributors:
  1. pipeline/full.py       → analyze_snippet(): the top-level entry point,
                               shows all 4 layers in sequence
  2. pipeline/static.py     → analyze_snippet_static(): V1 C-field extraction
                               (calls, semantic tags, stack)
  3. pipeline/snapshot.py   → VField, TField, LField: the data attached
                               to each program point
  4. labeling/predicates.py → CWE predicate classes: what we detect and why
  5. taint/propagator.py    → TaintPropagator: how taint flows through the AST
  6. dynamic/tracer.py      → StateCollector: how we capture runtime values

Public API:
    from pipeline import analyze_snippet
    result = analyze_snippet(source, language='python', populate_dynamic=True)
"""

from pipeline.full import AnalysisResult, analyze_snippet

# Backward-compat aliases
from pipeline.full import instrument_snippet_v2, V2InstrumentationResult

__all__ = [
    "analyze_snippet",
    "AnalysisResult",
    # aliases
    "instrument_snippet_v2",
    "V2InstrumentationResult",
]
