"""
ExecSAE labeling package.

Public API:
    from labeling import parse_snippet
    snippet = parse_snippet(source_code, language='python')
"""

from labeling.parser import get_snippet_parser, parse_snippet
from labeling.snippet import Assignment, FunctionCall, Snippet

# Keep old name as alias for any callers using get_parser directly.
get_parser = get_snippet_parser

__all__ = [
    "parse_snippet",
    "get_snippet_parser",
    "get_parser",
    "Snippet",
    "FunctionCall",
    "Assignment",
]
