"""Run Semgrep with all ExecSAE rules and emit per-file CWE labels.

Output format mirrors `run.py` so it can be diffed directly against the
full ExecSAE pipeline:

    <path>\tLabels: CWE-89 CWE-78 ...

Usage:
    python scripts/run_semgrep_baseline.py <file_or_dir> [<file_or_dir> ...]
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from typing import Iterable

# CWE alias normalization — mirrors labeling/cwe_aliases.py
_ALIASES = {
    "CWE-95": "CWE-94",
    "CWE-77": "CWE-78",
}

_CWE_ID_RE = re.compile(r"CWE-(\d+)")
_RULES_DIR = Path(__file__).resolve().parent.parent / "rules"

_RULE_FILES = [
    "execsae_custom.yaml",
    "execsae_intrinsic.yaml",
    "execsae_taint_injection.yaml",
    "execsae_taint_authz.yaml",
    "execsae_taint_xss.yaml",
    "execsae_metadata.yaml",
    "execsae_cookie.yaml",
]


def normalize_cwe(cwe: str) -> str:
    return _ALIASES.get(cwe, cwe)


def extract_cwes(finding: dict) -> list[str]:
    cwe_raw = finding.get("extra", {}).get("metadata", {}).get("cwe", [])
    if isinstance(cwe_raw, str):
        cwe_raw = [cwe_raw]
    cwes: list[str] = []
    for c in cwe_raw:
        m = _CWE_ID_RE.search(str(c))
        if m:
            cwes.append(normalize_cwe(f"CWE-{m.group(1)}"))
    return cwes


def run_semgrep(targets: list[str]) -> dict:
    cmd = [
        "semgrep", "scan",
        "--json", "--quiet",
        "--no-git-ignore",
        "--disable-version-check",
        "--metrics=off",
    ]
    for f in _RULE_FILES:
        path = _RULES_DIR / f
        if path.exists():
            cmd.extend(["--config", str(path)])
    cmd.extend(targets)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    if not proc.stdout.strip():
        return {"results": []}
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {"results": []}


def aggregate(semgrep_output: dict) -> dict[str, set[str]]:
    by_file: dict[str, set[str]] = defaultdict(set)
    for r in semgrep_output.get("results", []):
        path = r["path"]
        for cwe in extract_cwes(r):
            by_file[path].add(cwe)
    return by_file


def expand_targets(args: Iterable[str]) -> list[str]:
    out: list[str] = []
    for a in args:
        p = Path(a)
        if p.is_dir():
            out.extend(str(f) for f in p.rglob("*.py"))
        else:
            out.append(str(p))
    return out


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: run_semgrep_baseline.py <file_or_dir> ...", file=sys.stderr)
        return 1

    targets = expand_targets(sys.argv[1:])
    if not targets:
        print("No Python files found.", file=sys.stderr)
        return 1

    raw = run_semgrep(targets)
    by_file = aggregate(raw)

    # Emit one line per scanned target so callers can grep `Labels:`.
    for t in targets:
        # Semgrep paths are relative to CWD; normalize to absolute for matching.
        cwes = sorted(by_file.get(t, set()) | by_file.get(str(Path(t).resolve()), set()))
        if cwes:
            print(f"{t}\tLabels: {' '.join(cwes)}")
        else:
            print(f"{t}\tLabels: (none)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
