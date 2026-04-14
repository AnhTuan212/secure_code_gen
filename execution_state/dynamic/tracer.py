"""
dynamic/tracer.py — sys.settrace callback for V-field capture.

StateCollector installs itself as the trace function, fires on every
'line' event in snippet code (<snippet> filename), and builds a list
of CapturedState objects with variable values + call stack.

Only frames whose co_filename == '<snippet>' are captured; all stdlib
and stub internals are silently skipped.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List


@dataclass
class CapturedState:
    """Variable values captured at one program point during execution."""
    line_no:       int
    function_name: str
    local_vars:    Dict[str, str]   # name → safe repr (max 200 chars)
    call_stack:    List[str]        # innermost-first list of function names


class StateCollector:
    """Installs a sys.settrace callback and collects per-line snapshots."""

    # Maximum repr length per variable value to avoid huge string blowups.
    MAX_REPR_LEN = 200

    def __init__(self) -> None:
        self.states: List[CapturedState] = []

    # ------------------------------------------------------------------ public

    def make_trace_callback(self) -> Callable:
        """Return the trace function to pass to sys.settrace()."""
        collector = self

        def _trace(frame, event, arg):
            if event == "line":
                try:
                    collector._capture_frame_locals(frame)
                except Exception:
                    pass  # never let the tracer itself crash
            return _trace

        return _trace

    # Keep old name as alias so existing callers don't break.
    make_callback = make_trace_callback

    def get_states_by_line(self) -> Dict[int, List["CapturedState"]]:
        """Group captured states by their line number."""
        by_line: Dict[int, List[CapturedState]] = {}
        for state in self.states:
            by_line.setdefault(state.line_no, []).append(state)
        return by_line

    # Keep old name as alias.
    states_by_line = get_states_by_line

    # ------------------------------------------------------------------ internal

    # Repr prefixes that indicate non-meaningful values (modules, callables, classes).
    _SKIP_REPR_PREFIXES = ("<module", "<function", "<class", "<built-in", "<method")

    def _capture_frame_locals(self, frame) -> None:
        """Extract local variables and call stack from a snippet frame."""
        # Only capture frames from snippet code.
        if frame.f_code.co_filename != "<snippet>":
            return

        local_vars: Dict[str, str] = {}
        for k, v in frame.f_locals.items():
            if k.startswith("__"):
                continue
            r = self._safe_value_repr(v)
            # Skip modules, functions, and class objects — they clutter V with
            # noise that hurts both readability and SAE training quality.
            if any(r.startswith(p) for p in self._SKIP_REPR_PREFIXES):
                continue
            local_vars[k] = r

        # Walk stack — only snippet frames, innermost first.
        stack: List[str] = []
        f = frame
        while f is not None:
            if f.f_code.co_filename == "<snippet>":
                name = f.f_code.co_name
                # Skip thread bootstrap names that Python injects.
                if name not in {"_bootstrap", "_bootstrap_inner", "run"}:
                    stack.append(name)
            f = f.f_back
        # stack is currently innermost-first; reverse so outermost is first.
        stack.reverse()

        self.states.append(CapturedState(
            line_no=frame.f_lineno,
            function_name=frame.f_code.co_name,
            local_vars=local_vars,
            call_stack=stack,
        ))

    @classmethod
    def _safe_value_repr(cls, value: Any) -> str:
        """Return a truncated, safe repr string for any value."""
        try:
            import types
            # Skip module, function, and builtin objects — not useful in V.
            if isinstance(value, (
                types.ModuleType,
                types.FunctionType,
                types.BuiltinFunctionType,
                types.MethodType,
            )):
                return f"<{type(value).__name__}>"
            s = repr(value)
            if len(s) > cls.MAX_REPR_LEN:
                s = s[:cls.MAX_REPR_LEN] + "…"
            return s
        except Exception:
            return f"<{type(value).__name__}>"

    # Keep old name as alias.
    _safe_repr = _safe_value_repr
