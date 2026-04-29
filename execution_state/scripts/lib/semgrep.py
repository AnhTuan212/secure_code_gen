"""Subprocess wrapper around the `semgrep scan` CLI.

Single entry point used by both the per-file scanner and the benchmark
evaluator.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


def run_semgrep(
    targets: list[str],
    rule_files: list[Path],
    *,
    jobs: int = 0,
    dataflow_traces: bool = False,
    timeout: int = 1800,
) -> dict:
    """Invoke `semgrep scan --json` and return the parsed JSON dict.

    Args:
        targets:          files / directories to scan (passed positionally)
        rule_files:       YAML rule files to load (one --config per file)
        jobs:             value for `--jobs`. 0 = let Semgrep choose
        dataflow_traces:  pass `--dataflow-traces` (source→sink chain
                          fields appear in the JSON for taint-mode rules)
        timeout:          subprocess timeout in seconds

    Returns:
        The complete Semgrep JSON dict, or `{"results": []}` on any error.
    """
    if not rule_files:
        print("[semgrep] no rule files given.", file=sys.stderr)
        return {"results": []}

    cmd = _build_cmd(targets, rule_files, jobs, dataflow_traces)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

    if not proc.stdout.strip():
        if proc.stderr:
            print(f"[semgrep] no output. stderr (truncated):\n"
                  f"{proc.stderr[:500]}", file=sys.stderr)
        return {"results": []}

    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        print(f"[semgrep] JSON parse failed: {exc}", file=sys.stderr)
        return {"results": []}


def _build_cmd(
    targets: list[str],
    rule_files: list[Path],
    jobs: int,
    dataflow_traces: bool,
) -> list[str]:
    cmd = [
        "semgrep", "scan",
        "--json", "--quiet",
        "--no-git-ignore",
        "--disable-version-check",
        "--metrics=off",
    ]
    if jobs > 0:
        cmd.extend(["--jobs", str(jobs)])
    if dataflow_traces:
        cmd.append("--dataflow-traces")
    for path in rule_files:
        cmd.extend(["--config", str(path)])
    cmd.extend(targets)
    return cmd
