"""
execsae/taint/specs.py — YAML taint-spec loader and wildcard matcher.

Spec format (specs/taint_specs.yaml):
    sources:
      - {pattern: "input",          kind: stdin}
      - {pattern: "*.args.*",       kind: http_param}
    sinks:
      - {pattern: "cursor.execute", kind: sql, cwe: CWE-89, arg_position: 0}
      - {pattern: "os.system",      kind: shell, cwe: CWE-78, arg_position: 0,
         sink_when: {kwarg_equals: {shell: true}}}
    sanitizers:
      - {pattern: "html.escape",    sanitizes: [xss, http_param]}

Each entry is loaded into a list of dicts.  `load_taint_specs` returns
three lists: (sources, sinks, sanitizers).
"""

from __future__ import annotations

import fnmatch
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

try:
    import yaml  # pyyaml
    _YAML_AVAILABLE = True
except ImportError:
    _YAML_AVAILABLE = False


# ---------------------------------------------------------------------------
# Loader
# ---------------------------------------------------------------------------

def load_taint_specs(
    yaml_path: str,
) -> Tuple[List[Dict], List[Dict], List[Dict]]:
    """
    Load taint_specs.yaml and return (sources, sinks, sanitizers).

    Falls back to empty lists if the file is missing or pyyaml is unavailable.
    """
    path = Path(yaml_path)
    if not path.exists() or not _YAML_AVAILABLE:
        return [], [], []

    with path.open() as fh:
        data = yaml.safe_load(fh) or {}

    sources    = data.get("sources", []) or []
    sinks      = data.get("sinks", []) or []
    sanitizers = data.get("sanitizers", []) or []

    return sources, sinks, sanitizers


# ---------------------------------------------------------------------------
# Wildcard matching helpers (used by TaintPropagator)
# ---------------------------------------------------------------------------

def match_source(name: str, sources: List[Dict]) -> Optional[str]:
    """Return source kind if `name` matches any source spec pattern, else None."""
    for spec in sources:
        if fnmatch.fnmatch(name, spec["pattern"]):
            return spec["kind"]
    return None


def match_sink(name: str, sinks: List[Dict]) -> Optional[Dict]:
    """Return sink spec dict if `name` matches any sink pattern, else None."""
    for spec in sinks:
        if fnmatch.fnmatch(name, spec["pattern"]):
            return spec
    return None


def match_sanitizer(name: str, sanitizers: List[Dict]) -> Optional[Set[str]]:
    """Return set of taint kinds sanitized by this function, or None."""
    for spec in sanitizers:
        if fnmatch.fnmatch(name, spec["pattern"]):
            return set(spec.get("sanitizes", []))
    return None
