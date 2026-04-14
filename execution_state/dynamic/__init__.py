"""
dynamic/__init__.py — Dynamic instrumentation orchestrator.

`run_dynamic_analysis(source, function_names)` is the single public entry
point for runtime V-field and L-field collection.

It runs source code through four phases:
  1. Compile the source with filename '<snippet>' (so the tracer can
     identify snippet frames vs stdlib frames).
  2. Install safe stubs for OS/subprocess calls (prevent real side effects).
  3. Install lifecycle hooks for open() and threading.Lock.
  4. Execute the module-level code under sys.settrace (Phase 1).
  5. Auto-call every defined function with fuzzed inputs (Phase 2).
  6. Tear down hooks and return StateCollector, StubRegistry, LifecycleTracker.
"""

from __future__ import annotations

import ast
import sys
from typing import Any, Dict, List, Tuple

from dynamic.driver import fuzz_call_functions
from dynamic.lifecycle import LifecycleTracker
from dynamic.stubs import StubRegistry, install_safe_stubs, restore_original_calls
from dynamic.tracer import StateCollector


def run_dynamic_analysis(
    source: str,
    function_names: List[str],
    extra_namespace: Dict[str, Any] | None = None,
) -> Tuple[StateCollector, StubRegistry, LifecycleTracker]:
    """
    Run `source` under full dynamic instrumentation.

    Args:
        source          — Python source code string.
        function_names  — list of top-level function names to auto-call.
        extra_namespace — additional names to inject into the exec namespace.

    Returns:
        (StateCollector, StubRegistry, LifecycleTracker)

    Never raises — all exceptions from user code are caught internally.
    """
    collector = StateCollector()
    registry  = StubRegistry()
    tracker   = LifecycleTracker()

    namespace: Dict[str, Any] = {"__name__": "<snippet>"}
    if extra_namespace:
        namespace.update(extra_namespace)

    try:
        compiled = compile(source, "<snippet>", "exec")
    except SyntaxError:
        return collector, registry, tracker

    saved_stubs = install_safe_stubs(registry)
    saved_open  = tracker.install_file_tracking()
    saved_lock  = tracker.install_lock_tracking()

    try:
        # Phase 1: module-level execution
        sys.settrace(collector.make_trace_callback())
        try:
            exec(compiled, namespace)  # noqa: S102
        except Exception:
            pass
        finally:
            sys.settrace(None)

        # Phase 2: auto-call defined functions with fuzzed inputs
        sys.settrace(collector.make_trace_callback())
        try:
            fuzz_call_functions(namespace, function_names)
        except Exception:
            pass
        finally:
            sys.settrace(None)

    finally:
        restore_original_calls(saved_stubs)
        tracker.restore(saved_open, saved_lock)

    return collector, registry, tracker


# Keep old name as alias.
run_dynamic_instrumentation = run_dynamic_analysis


def list_defined_functions(source: str) -> List[str]:
    """Return the names of all top-level function definitions in source (via AST walk)."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    return [
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]


# Keep old name as alias.
extract_function_names = list_defined_functions
