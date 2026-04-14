"""
pipeline/snapshot.py — V/T/L field dataclasses for V2 snapshots.

V1 snapshots carry V=None, T=None, L=None.
V2 snapshots carry populated VField, TField, LField objects alongside
the existing CField from pipeline/static.py.

Design:
    Each field has a `populated` flag.  Code that reads the fields
    should guard on `field.populated` before trusting the values.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Set, Tuple


# ---------------------------------------------------------------------------
# V field — variable values captured at runtime
# ---------------------------------------------------------------------------

@dataclass
class VField:
    """
    Concrete variable values at one program point.

    `values`    — variable name → safe repr string (max 200 chars each).
    `populated` — True only after dynamic execution ran successfully.
    """
    values: Dict[str, str] = field(default_factory=dict)
    populated: bool = False

    @classmethod
    def empty(cls) -> "VField":
        return cls()

    def get_int(self, name: str) -> int | None:
        """Return int value of variable `name`, or None if unavailable / non-integer."""
        raw = self.values.get(name)
        if raw is None:
            return None
        try:
            return int(raw)
        except (ValueError, TypeError):
            return None


# ---------------------------------------------------------------------------
# T field — taint propagation results
# ---------------------------------------------------------------------------

@dataclass
class TField:
    """
    Taint state at one program point.

    `tainted`    — set of variable names currently carrying taint.
    `tainted_with` — variable name → set of taint kinds (e.g. {'http_param'}).
    `sources`    — variable name → human-readable source description.
    `sinks_reached` — set of (sink_function_name, cwe_string, line_no) tuples.
    `populated`  — True after TaintPropagator ran.
    """
    tainted: Set[str] = field(default_factory=set)
    tainted_with: Dict[str, Set[str]] = field(default_factory=dict)
    sources: Dict[str, str] = field(default_factory=dict)
    sinks_reached: Set[Tuple[str, str, int]] = field(default_factory=set)
    populated: bool = False

    @classmethod
    def empty(cls) -> "TField":
        return cls()

    def is_var_tainted(self, name: str) -> bool:
        return name in self.tainted

    def taint_kinds(self, name: str) -> Set[str]:
        return self.tainted_with.get(name, set())


# ---------------------------------------------------------------------------
# L field — lifecycle / resource state
# ---------------------------------------------------------------------------

@dataclass
class LField:
    """
    Resource lifecycle state at one program point.

    `open_files`     — IDs (str) of file handles currently open.
    `closed_files`   — IDs of file handles already closed.
    `held_locks`     — IDs of threading.Lock objects currently held.
    `released_locks` — IDs of locks released at some earlier point.
    `populated`      — True after LifecycleTracker ran.
    """
    open_files: Set[str] = field(default_factory=set)
    closed_files: Set[str] = field(default_factory=set)
    held_locks: Set[str] = field(default_factory=set)
    released_locks: Set[str] = field(default_factory=set)
    populated: bool = False

    @classmethod
    def empty(cls) -> "LField":
        return cls()

    def has_open_files(self) -> bool:
        return bool(self.open_files)

    def has_held_locks(self) -> bool:
        return bool(self.held_locks)
