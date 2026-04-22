"""
taint/special_sinks/base.py — SpecialSinkDetector ABC.

A SpecialSinkDetector handles detection patterns that cannot be expressed as a
simple source→sink YAML rule (e.g. "tainted return from a web route" for CWE-79).

The TaintPropagator calls each registered detector at three AST hook points:
  on_enter_function — when entering a FunctionDef body
  on_exit_function  — when leaving a FunctionDef body
  on_return         — when visiting a return statement (after evaluating the value)

Returning a non-None dict from on_return appends that dict to propagator.sink_hits.
"""

from __future__ import annotations

import ast
from typing import TYPE_CHECKING, Dict, Optional

if TYPE_CHECKING:
    from taint.propagator import TaintPropagator
    from taint.value import TaintValue


class SpecialSinkDetector:
    """Base class for CWE-specific sink detectors.  All methods are no-ops by default."""

    def on_enter_function(
        self,
        node: ast.FunctionDef,
        propagator: "TaintPropagator",
    ) -> None:
        pass

    def on_exit_function(
        self,
        node: ast.FunctionDef,
        propagator: "TaintPropagator",
    ) -> None:
        pass

    def on_return(
        self,
        node: ast.Return,
        propagator: "TaintPropagator",
        ret_taint: "TaintValue",
    ) -> Optional[Dict]:
        return None
