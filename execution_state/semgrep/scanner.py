"""
semgrep/scanner.py — Layer 0: Semgrep batch scanner for ExecSAE.

Runs semgrep on one file (for run.py per-file use) or many files (for dataset
batch processing), then returns structured CWE candidates keyed by snippet ID
and line number.

Public API:
    from semgrep.scanner import scan_file, batch_scan

    # Single file (run.py usage):
    candidates = scan_file(source_code, configs=["p/python", "p/security-audit"])
    # → [{cwe, rule_id, line_start, line_end, metavars, severity, message}, ...]

    # Batch (dataset processing):
    results = batch_scan({"id1": code1, "id2": code2}, configs=[...])
    # → {"id1": [...], "id2": [...]}
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Dict, List

# Allow imports from repo root when this module is loaded directly.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from labeling.cwe_aliases import normalize as _normalize_cwe

CWE_ID_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)

# Default rule configs. Community rules cover most CWEs; custom rules handle
# CWE-185, CWE-290, CWE-807 (see rules/execsae_custom.yaml).
_DEFAULT_CONFIGS = [
    "p/python",
    "p/security-audit",
]

# Path to the custom rules file (relative to this file's directory).
_CUSTOM_RULES = os.path.join(os.path.dirname(__file__), "..", "rules", "execsae_custom.yaml")


def _parse_semgrep_output(raw_output: str, id_map: Dict[str, str]) -> Dict[str, List[Dict]]:
    """Parse semgrep JSON output into per-snippet candidate lists."""
    try:
        output = json.loads(raw_output) if raw_output.strip() else {"results": []}
    except json.JSONDecodeError:
        return {sid: [] for sid in id_map.values()}

    by_snippet: Dict[str, List[Dict]] = {sid: [] for sid in id_map.values()}

    for r in output.get("results", []):
        fname = os.path.basename(r.get("path", ""))
        sid = id_map.get(fname)
        if not sid:
            continue

        # Extract CWE IDs from rule metadata.
        extra = r.get("extra", {})
        meta = extra.get("metadata", {})
        cwe_raw = meta.get("cwe", [])
        if isinstance(cwe_raw, str):
            cwe_raw = [cwe_raw]
        cwe_ids = []
        for c in cwe_raw:
            m = CWE_ID_RE.search(str(c))
            if m:
                cwe_ids.append(f"CWE-{m.group(1)}")

        # Also try to infer CWE from rule ID if metadata is missing.
        if not cwe_ids:
            rule_id = r.get("check_id", "")
            m = CWE_ID_RE.search(rule_id)
            if m:
                cwe_ids.append(f"CWE-{m.group(1)}")

        if not cwe_ids:
            continue  # no CWE mapping → skip

        # Extract metavariable bindings (Semgrep's matched sub-expressions).
        metavars: Dict[str, Dict] = {}
        for var_name, var_data in extra.get("metavars", {}).items():
            metavars[var_name] = {
                "content":  var_data.get("abstract_content", ""),
                "line":     var_data.get("start", {}).get("line"),
            }

        for cwe_id in cwe_ids:
            by_snippet[sid].append({
                "cwe":        _normalize_cwe(cwe_id),
                "rule_id":    r.get("check_id", ""),
                "line_start": r["start"]["line"],
                "line_end":   r["end"]["line"],
                "col_start":  r["start"]["col"],
                "col_end":    r["end"]["col"],
                "severity":   extra.get("severity", "WARNING"),
                "metavars":   metavars,
                "message":    extra.get("message", ""),
            })

    return by_snippet


def _run_semgrep(scan_dir: str, configs: List[str]) -> str:
    """Invoke semgrep and return raw stdout."""
    cmd = [
        "semgrep", "scan",
        "--json",
        "--quiet",
        "--no-git-ignore",
        "--disable-version-check",
        "--metrics=off",
    ]
    for cfg in configs:
        cmd.extend(["--config", cfg])
    cmd.append(scan_dir)

    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=300,
    )
    return result.stdout


def scan_file(source: str, configs: List[str] | None = None) -> List[Dict]:
    """
    Scan a single Python snippet string and return CWE candidates.

    Used by run.py for single-file analysis. Creates a temp dir, writes the
    snippet, runs semgrep, returns the candidates list for that snippet.

    Args:
        source:  Python source code string.
        configs: Semgrep config paths/registries. Defaults to p/python + p/security-audit.

    Returns:
        List of candidate dicts: [{cwe, rule_id, line_start, line_end, metavars, ...}]
    """
    if configs is None:
        configs = list(_DEFAULT_CONFIGS)
        if os.path.isfile(_CUSTOM_RULES):
            configs.append(_CUSTOM_RULES)

    scan_dir = tempfile.mkdtemp(prefix="execsae_semgrep_")
    fname = "snippet.py"
    try:
        with open(os.path.join(scan_dir, fname), "w") as f:
            f.write(source)

        raw = _run_semgrep(scan_dir, configs)
        id_map = {fname: "snippet"}
        results = _parse_semgrep_output(raw, id_map)
        return results.get("snippet", [])
    finally:
        shutil.rmtree(scan_dir, ignore_errors=True)


def batch_scan(
    snippets: Dict[str, str],
    configs: List[str] | None = None,
) -> Dict[str, List[Dict]]:
    """
    Scan many snippets at once and return candidates keyed by snippet ID.

    More efficient than calling scan_file() in a loop because semgrep starts
    once for the whole batch.

    Args:
        snippets: {snippet_id: source_code_string}
        configs:  Semgrep config paths/registries.

    Returns:
        {snippet_id: [candidate, ...]}
    """
    if configs is None:
        configs = list(_DEFAULT_CONFIGS)
        if os.path.isfile(_CUSTOM_RULES):
            configs.append(_CUSTOM_RULES)

    scan_dir = tempfile.mkdtemp(prefix="execsae_semgrep_batch_")
    id_map: Dict[str, str] = {}  # filename → snippet_id
    try:
        for sid, code in snippets.items():
            # Sanitize snippet_id so it's a valid filename.
            safe_name = re.sub(r"[^\w.-]", "_", sid) + ".py"
            with open(os.path.join(scan_dir, safe_name), "w") as f:
                f.write(code)
            id_map[safe_name] = sid

        raw = _run_semgrep(scan_dir, configs)
        return _parse_semgrep_output(raw, id_map)
    finally:
        shutil.rmtree(scan_dir, ignore_errors=True)
