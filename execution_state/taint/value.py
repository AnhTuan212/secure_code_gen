"""
execsae/taint/value.py — TaintValue dataclass.

A TaintValue is attached to every tracked variable. It carries:
  taints   — the set of source *kinds* that contaminate this value
             (e.g. 'http_param', 'stdin', 'env_var').
  sources  — provenance list of (line_no, source_pattern) pairs so
             debugging can trace where each taint came from.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Set, Tuple


@dataclass
class TaintValue:
    """Represents the taint carried by a single expression or variable."""

    taints: Set[str] = field(default_factory=set)
    sources: List[Tuple[int, str]] = field(default_factory=list)

    @property
    def is_tainted(self) -> bool:
        return bool(self.taints)

    def merge(self, other: "TaintValue") -> "TaintValue":
        """Union of taint from two values (e.g. left + right of a BinOp)."""
        return TaintValue(
            taints=self.taints | other.taints,
            sources=self.sources + other.sources,
        )

    def remove_taints(self, kinds: Set[str]) -> "TaintValue":
        """Return a new value with the specified taint kinds removed (sanitization)."""
        return TaintValue(
            taints=self.taints - kinds,
            sources=self.sources,
        )

    def __repr__(self) -> str:
        if not self.is_tainted:
            return "TaintValue(clean)"
        return f"TaintValue(taints={self.taints!r})"
