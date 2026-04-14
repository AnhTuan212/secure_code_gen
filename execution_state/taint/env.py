"""
taint/env.py — TaintEnvironment (per-scope variable → TaintValue map).

Environments are chained: each function scope has a parent pointer to the
enclosing scope.  Lookups walk up the chain; writes are local.
"""

from __future__ import annotations

from typing import Dict, Optional, Set

from taint.value import TaintValue


class TaintEnvironment:
    """Maps variable name → TaintValue within one lexical scope."""

    def __init__(self, parent: Optional["TaintEnvironment"] = None) -> None:
        self.parent = parent
        self.bindings: Dict[str, TaintValue] = {}

    def get(self, name: str) -> TaintValue:
        """Lookup variable; returns clean TaintValue if not found anywhere."""
        if name in self.bindings:
            return self.bindings[name]
        if self.parent is not None:
            return self.parent.get(name)
        return TaintValue()

    def set(self, name: str, value: TaintValue) -> None:
        """Write to the current (innermost) scope."""
        self.bindings[name] = value

    def all_tainted(self) -> Set[str]:
        """Return all variable names that carry taint in this scope or above."""
        result = {name for name, val in self.bindings.items() if val.is_tainted}
        if self.parent is not None:
            result |= self.parent.all_tainted()
        return result

    def snapshot(self) -> Dict[str, TaintValue]:
        """Flat dict of everything tainted in this scope (not ancestors)."""
        return {k: v for k, v in self.bindings.items() if v.is_tainted}
