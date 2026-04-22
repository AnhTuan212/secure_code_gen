"""
taint/special_sinks/xss.py — CWE-79 (XSS) detector.

Detects tainted returns from Flask/FastAPI/Django web route handlers.

The OWASP Benchmark XSS pattern always uses:
    RESPONSE += f'...{param}...'
    return RESPONSE            ← NOT a function call, so YAML sinks don't fire

This detector tracks which functions are web routes (via decorator inspection)
and records a sink hit when a web-tainted value is returned from one.
"""

from __future__ import annotations

import ast
from typing import Dict, List, Optional, TYPE_CHECKING

from taint.special_sinks.base import SpecialSinkDetector

if TYPE_CHECKING:
    from taint.propagator import TaintPropagator
    from taint.value import TaintValue


class XSSDetector(SpecialSinkDetector):
    """CWE-79: tainted return from a web route handler."""

    _ROUTE_DECORATOR_SUFFIXES: frozenset = frozenset({
        "route", "get", "post", "put", "delete", "patch", "head", "options",
    })

    _WEB_INPUT_KINDS: frozenset = frozenset({
        "http_param", "http_body", "http_header", "http_cookie", "file_upload",
    })

    def __init__(self) -> None:
        self._route_stack: List[bool] = []

    def _is_route_decorator(self, decorator: ast.AST, propagator: "TaintPropagator") -> bool:
        if isinstance(decorator, ast.Call):
            decorator = decorator.func
        name = propagator._ast_to_dotted_name(decorator)
        return name.rsplit(".", 1)[-1] in self._ROUTE_DECORATOR_SUFFIXES

    def on_enter_function(self, node: ast.FunctionDef, propagator: "TaintPropagator") -> None:
        is_route = any(
            self._is_route_decorator(d, propagator) for d in node.decorator_list
        )
        self._route_stack.append(is_route)

    def on_exit_function(self, node: ast.FunctionDef, propagator: "TaintPropagator") -> None:
        self._route_stack.pop()

    def on_return(
        self,
        node: ast.Return,
        propagator: "TaintPropagator",
        ret_taint: "TaintValue",
    ) -> Optional[Dict]:
        if (ret_taint.is_tainted
                and self._route_stack
                and self._route_stack[-1]
                and ret_taint.taints & self._WEB_INPUT_KINDS):
            return {
                "line":          node.lineno,
                "sink_kind":     "xss",
                "cwe":           "CWE-79",
                "sink_function": "return",
                "tainted_with":  set(ret_taint.taints),
                "sources":       list(ret_taint.sources),
            }
        return None
