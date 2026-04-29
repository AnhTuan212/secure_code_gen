"""Run Semgrep with the configured rules and emit per-file CWE labels.

Output format:
    <path>\\tLabels: CWE-89 CWE-78 ...

Usage:
    python scripts/run_semgrep_baseline.py FILE_OR_DIR [...]
    python scripts/run_semgrep_baseline.py -l java FILE
    python scripts/run_semgrep_baseline.py -l java --dump-json FILE   # → ./json_run/

Detail (rule, line, message, source→sink trace) lives in the per-file JSON
when --dump-json is used. Logic for everything else is in scripts/lib/.
"""
from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from pathlib import Path

# Allow `from lib.X import ...` when running as a standalone script
sys.path.insert(0, str(Path(__file__).resolve().parent))

from lib.cwe import extract_cwes
from lib.output import dump_per_file_json
from lib.rules import (
    LANG_CONFIG,
    expand_targets,
    get_rule_files,
    supported_languages,
)
from lib.semgrep import run_semgrep


def main() -> int:
    args = parse_args()
    cfg = LANG_CONFIG[args.language]

    rule_files = get_rule_files(args.language)
    targets = expand_targets(args.targets, cfg["file_globs"])
    if not targets:
        print(f"No {args.language} files found in: {args.targets}", file=sys.stderr)
        return 1

    raw = run_semgrep(
        targets,
        rule_files,
        dataflow_traces=args.dataflow_traces or args.dump_json,
    )

    if args.dump_json:
        dump_per_file_json(raw, targets, args.json_dir)

    print_labels(raw, targets)
    return 0


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--language", "-l",
        choices=supported_languages(), default="python",
        help="Source language (default: python).",
    )
    p.add_argument(
        "--dump-json", action="store_true",
        help="Write per-file Semgrep JSON into --json-dir (default: ./json_run).",
    )
    p.add_argument(
        "--json-dir", type=Path, default=Path("json_run"), metavar="DIR",
        help="Output directory for --dump-json (default: ./json_run).",
    )
    p.add_argument(
        "--dataflow-traces", action="store_true",
        help="Include source→sink trace info in the JSON (implied by --dump-json).",
    )
    p.add_argument("targets", nargs="+", help="Files or directories to scan.")
    return p.parse_args()


def print_labels(raw: dict, targets: list[str]) -> None:
    """Print one `Labels: CWE-XX ...` line per target."""
    cwes_by_file: dict[str, set[str]] = defaultdict(set)
    for r in raw.get("results", []):
        for cwe in extract_cwes(r):
            cwes_by_file[r["path"]].add(cwe)

    for target in targets:
        cwes = sorted(
            cwes_by_file.get(target, set())
            | cwes_by_file.get(str(Path(target).resolve()), set())
        )
        label = " ".join(cwes) if cwes else "(none)"
        print(f"{target}\tLabels: {label}")


if __name__ == "__main__":
    sys.exit(main())
