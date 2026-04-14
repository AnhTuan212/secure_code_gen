"""
Snippet data model for ExecSAE static predicates.

Snippet is the C field of (V, T, L, C) computed statically from source code.
It collects all function calls and assignments found in a code snippet,
which is everything the predicate functions need.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set


@dataclass
class Assignment:
    """A static assignment found in the snippet."""
    target: str               # variable name being assigned to
    value: str                # textual representation of the right-hand side
    is_string_literal: bool   # is the RHS a string literal?
    string_value: Optional[str] = None   # value if string literal, else None
    line_no: int = 0


@dataclass
class FunctionCall:
    """A static function call found in the snippet."""
    name: str                                        # full dotted name, e.g. 'hashlib.md5'
    args: List[str] = field(default_factory=list)    # textual args
    string_args: List[str] = field(default_factory=list)  # string-literal args lowercased
    keyword_args: Dict[str, str] = field(default_factory=dict)
    line_no: int = 0


@dataclass
class Snippet:
    """
    Parsed snippet ready for predicate evaluation.

    Represents the static C field of (V, T, L, C): call graph +
    identifier names. No execution required to build this.
    """
    source: str
    language: str                                          # 'python' or 'c'
    calls: List[FunctionCall] = field(default_factory=list)
    assignments: List[Assignment] = field(default_factory=list)
    call_names: Set[str] = field(default_factory=set)     # fast lookup set
    string_literals: List[str] = field(default_factory=list)
    raw_text_lower: str = ""
