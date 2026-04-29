"""Evaluate the Semgrep ruleset against an OWASP-style benchmark.

Reads ground-truth `expectedresults.csv`, runs all rules across the benchmark
directory once, and reports overall + per-category TP/TN/FP/FN with metrics.

Usage:
    python scripts/evaluate.py BENCH_DIR EXPECTED_CSV [-l LANG] [--jobs N]
    python scripts/evaluate.py BenchmarkPython/testcode \\
        BenchmarkPython/expectedresults-0.1.csv -l python --jobs 16

Logic lives in scripts/lib/. This script just wires up the CLI.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

# Allow `from lib.X import ...` when running as a standalone script
sys.path.insert(0, str(Path(__file__).resolve().parent))

from lib.benchmark import (
    aggregate,
    findings_by_file_cwes,
    parse_expected,
    print_per_category,
    print_summary,
)
from lib.rules import SOURCE_EXT, get_rule_files, supported_languages
from lib.semgrep import run_semgrep


def main() -> int:
    args = parse_args()

    expected = parse_expected(args.expected_csv)
    print(f"Loaded {len(expected)} expected results.", file=sys.stderr)

    rule_files = get_rule_files(args.language)
    print(f"Loaded {len(rule_files)} rule files for {args.language}.",
          file=sys.stderr)

    ext = args.source_ext or SOURCE_EXT.get(args.language, ".py")

    print(f"[semgrep] --jobs {args.jobs} on {args.benchmark_dir}",
          file=sys.stderr, flush=True)
    raw = run_semgrep(
        [str(args.benchmark_dir)],
        rule_files,
        jobs=args.jobs,
    )

    findings = findings_by_file_cwes(raw)
    print(f"[semgrep] findings in {len(findings)} files",
          file=sys.stderr, flush=True)

    overall, by_cat = aggregate(findings, args.benchmark_dir, expected, ext)
    print_summary(overall)
    print_per_category(by_cat)
    return 0


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("benchmark_dir", type=Path,
                   help="Directory containing the benchmark source files.")
    p.add_argument("expected_csv", type=Path,
                   help="Ground-truth CSV: test_name,category,real,cwe.")
    p.add_argument(
        "--jobs", type=int, default=os.cpu_count() or 4,
        help="Semgrep --jobs (default: cpu_count).",
    )
    p.add_argument(
        "--language", "-l",
        choices=supported_languages(), default="python",
        help="Selects rule directories under rules/ (default: python).",
    )
    p.add_argument(
        "--source-ext", default=None,
        help="Benchmark source file extension (default: derived from language).",
    )
    return p.parse_args()


if __name__ == "__main__":
    sys.exit(main())
