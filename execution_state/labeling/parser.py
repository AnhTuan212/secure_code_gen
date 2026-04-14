"""
Snippet parsers for ExecSAE static predicates.

Class hierarchy:
  SnippetParser (ABC)
  ├── PythonSnippetParser   — uses ast module
  └── CSnippetParser        — uses regex (upgrade to tree-sitter for production)

Factory:
  get_snippet_parser(language) -> SnippetParser
  parse_snippet(source, language) -> Snippet          ← convenience wrapper
"""

from __future__ import annotations

import ast
import re
from abc import ABC, abstractmethod

from labeling.snippet import Assignment, FunctionCall, Snippet


class SnippetParser(ABC):
    """Abstract base for language-specific snippet parsers."""

    @abstractmethod
    def parse(self, source: str) -> Snippet:
        """Parse source code into a Snippet ready for predicate evaluation."""
        ...

    # Convenience: make parsers callable
    def __call__(self, source: str) -> Snippet:
        return self.parse(source)


class PythonSnippetParser(SnippetParser):
    """
    Parse a Python snippet using the stdlib `ast` module.

    Extracts:
      - All function calls (with full dotted name, positional args, kwargs)
      - All simple assignments (variable = expr)
      - All string literals
    """

    def parse(self, source: str) -> Snippet:
        snippet = Snippet(
            source=source,
            language="python",
            raw_text_lower=source.lower(),
        )
        try:
            tree = ast.parse(source)
        except SyntaxError:
            # Return minimal snippet from raw text — predicates can still
            # use raw_text_lower for substring checks.
            return snippet

        # First pass: collect import aliases (e.g. `import xml.etree.ElementTree as ET`)
        aliases: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname:
                        aliases[alias.asname] = alias.name
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                for alias in node.names:
                    full = f"{module}.{alias.name}" if module else alias.name
                    key = alias.asname if alias.asname else alias.name
                    aliases[key] = full

        # Second pass: calls, assignments, string literals
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                self._handle_call(node, snippet, aliases)
            elif isinstance(node, ast.Assign):
                self._handle_assign(node, snippet)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                snippet.string_literals.append(node.value)

        return snippet

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _handle_call(self, node: ast.Call, snippet: Snippet, aliases: dict = None) -> None:
        name = _ast_call_to_name(node.func)
        if not name:
            return
        # Resolve alias: e.g. ET.parse -> xml.etree.ElementTree.parse
        if aliases:
            parts = name.split(".", 1)
            if parts[0] in aliases:
                expanded_prefix = aliases[parts[0]]
                name = f"{expanded_prefix}.{parts[1]}" if len(parts) > 1 else expanded_prefix

        string_args = []
        args_text = []
        kwargs: dict = {}

        for arg in node.args:
            args_text.append(_unparse(arg))
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                string_args.append(arg.value.lower())

        for kw in node.keywords:
            if kw.arg:
                kwargs[kw.arg] = _unparse(kw.value)

        call = FunctionCall(
            name=name,
            args=args_text,
            string_args=string_args,
            keyword_args=kwargs,
            line_no=node.lineno,
        )
        snippet.calls.append(call)
        snippet.call_names.add(name)
        # Also add short name for matching without module prefix
        if "." in name:
            snippet.call_names.add(name.split(".")[-1])

    def _handle_assign(self, node: ast.Assign, snippet: Snippet) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                target_name = target.id
            elif isinstance(target, ast.Attribute):
                target_name = target.attr
            else:
                continue

            is_str = isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
            snippet.assignments.append(Assignment(
                target=target_name,
                value=_unparse(node.value),
                is_string_literal=is_str,
                string_value=node.value.value if is_str else None,
                line_no=node.lineno,
            ))


class CSnippetParser(SnippetParser):
    """
    Parse a C/C++ snippet using regex patterns.

    Lightweight v1 implementation. For production accuracy, replace with
    `pycparser` or `tree-sitter-c`.

    Extracts:
      - All function calls (by name only; no argument parsing)
      - Assignments of string literals to variables
    """

    # C keywords to skip when matching identifiers before '('
    _C_KEYWORDS = frozenset({
        "if", "while", "for", "switch", "return", "sizeof",
        "typedef", "struct", "enum", "union", "else", "do",
    })

    _CALL_RE = re.compile(r"\b([a-zA-Z_][a-zA-Z_0-9]*)\s*\(")
    _ASSIGN_RE = re.compile(
        r"(?:char\s*\*?\s*|const\s+char\s*\*?\s*|String\s+|var\s+|let\s+)?"
        r"([a-zA-Z_][a-zA-Z_0-9]*)\s*=\s*\"([^\"]*)\"",
    )

    def parse(self, source: str) -> Snippet:
        snippet = Snippet(
            source=source,
            language="c",
            raw_text_lower=source.lower(),
        )

        for match in self._CALL_RE.finditer(source):
            name = match.group(1)
            if name in self._C_KEYWORDS:
                continue
            line_no = source[: match.start()].count("\n") + 1
            snippet.calls.append(FunctionCall(name=name, line_no=line_no))
            snippet.call_names.add(name)

        for match in self._ASSIGN_RE.finditer(source):
            target, value = match.group(1), match.group(2)
            line_no = source[: match.start()].count("\n") + 1
            snippet.assignments.append(Assignment(
                target=target,
                value=f'"{value}"',
                is_string_literal=True,
                string_value=value,
                line_no=line_no,
            ))
            snippet.string_literals.append(value)

        return snippet


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------

_PARSERS: dict[str, SnippetParser] = {
    "python": PythonSnippetParser(),
    "c": CSnippetParser(),
    "cpp": CSnippetParser(),
    "c++": CSnippetParser(),
}


def get_snippet_parser(language: str) -> SnippetParser:
    """Return the appropriate parser for the given language string."""
    key = language.lower()
    if key not in _PARSERS:
        raise ValueError(f"Unsupported language: {language!r}. Supported: {list(_PARSERS)}")
    return _PARSERS[key]


# Keep the old name as an alias so existing callers don't break.
get_parser = get_snippet_parser


def parse_snippet(source: str, language: str) -> Snippet:
    """Convenience wrapper: parse source in the given language."""
    return get_snippet_parser(language).parse(source)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _ast_call_to_name(func_node: ast.expr) -> str:
    """Recover the dotted name of a call's function expression from its AST node."""
    if isinstance(func_node, ast.Name):
        return func_node.id
    if isinstance(func_node, ast.Attribute):
        prefix = _ast_call_to_name(func_node.value)
        return f"{prefix}.{func_node.attr}" if prefix else func_node.attr
    return ""


def _unparse(node: ast.expr) -> str:
    """Unparse an AST expression to a string (Python 3.9+)."""
    if hasattr(ast, "unparse"):
        return ast.unparse(node)
    # Fallback for older Python
    if isinstance(node, ast.Constant):
        return repr(node.value)
    return ""
