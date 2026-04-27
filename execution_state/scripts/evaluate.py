"""Evaluate the Semgrep ruleset against OWASP BenchmarkPython.

Reads expected results, runs the rules in `rules/` once across the whole
benchmark directory, then reports overall and per-category TP/TN/FP/FN.

Usage:
    python scripts/evaluate.py <benchmark_dir> <expectedresults.csv> [--jobs N]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

# CWE alias normalization
_ALIASES = {
    "CWE-95": "CWE-94",
    "CWE-77": "CWE-78",
}

_CWE_ID_RE = re.compile(r"CWE-(\d+)")
_REPO_ROOT = Path(__file__).resolve().parent.parent
_RULES_DIR = _REPO_ROOT / "rules"

_RULE_FILES = [
    "execsae_custom.yaml",
    "execsae_intrinsic.yaml",
    "execsae_taint_injection.yaml",
    "execsae_taint_authz.yaml",
    "execsae_taint_xss.yaml",
    "execsae_metadata.yaml",
    "execsae_cookie.yaml",
]


def parse_expected(csv_path: Path) -> dict[str, dict]:
    expected: dict[str, dict] = {}
    with open(csv_path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 4:
                continue
            name, category, real, cwe = parts[0], parts[1], parts[2], parts[3]
            expected[name] = {
                "category": category,
                "real_vuln": real.lower() == "true",
                "cwe": f"CWE-{cwe}",
            }
    return expected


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


def run_semgrep_batch(target_dir: Path, jobs: int) -> dict[str, set[str]]:
    cmd = [
        "semgrep", "scan",
        "--json", "--quiet",
        "--no-git-ignore",
        "--disable-version-check",
        "--metrics=off",
        "--jobs", str(jobs),
    ]
    for f in _RULE_FILES:
        rule_path = _RULES_DIR / f
        if rule_path.exists():
            cmd.extend(["--config", str(rule_path)])
    cmd.append(str(target_dir))

    print(f"[semgrep] --jobs {jobs} on {target_dir}", file=sys.stderr, flush=True)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
    if not proc.stdout.strip():
        print(f"[semgrep] no output. stderr:\n{proc.stderr[:500]}", file=sys.stderr)
        return {}

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        print(f"[semgrep] failed JSON parse: {exc}", file=sys.stderr)
        return {}

    by_file: dict[str, set[str]] = defaultdict(set)
    for r in data.get("results", []):
        path = str(Path(r["path"]).resolve())
        for cwe in extract_cwes(r):
            by_file[path].add(cwe)
    print(f"[semgrep] findings in {len(by_file)} files", file=sys.stderr, flush=True)
    return dict(by_file)


def classify(detected: set[str], expected_cwe: str, real: bool) -> str:
    has = expected_cwe in detected
    if real:
        return "TP" if has else "FN"
    return "FP" if has else "TN"


def metrics(d: dict[str, int]) -> dict[str, float]:
    tp, tn, fp, fn = d["TP"], d["TN"], d["FP"], d["FN"]
    n = tp + tn + fp + fn
    p = tp + fp
    r = tp + fn
    return {
        "Acc":  (tp + tn) / n if n else 0.0,
        "Prec": tp / p if p else 0.0,
        "Rec":  tp / r if r else 0.0,
        "F1":   (2 * tp) / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0,
        "FPR":  fp / (fp + tn) if (fp + tn) else 0.0,
    }


def aggregate(
    findings_by_file: dict[str, set[str]],
    benchmark_dir: Path,
    expected: dict[str, dict],
) -> tuple[dict[str, int], dict[str, dict[str, int]]]:
    overall = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
    by_cat: dict[str, dict[str, int]] = defaultdict(
        lambda: {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
    )
    for test_name, info in expected.items():
        test_path = (benchmark_dir / f"{test_name}.py").resolve()
        if not test_path.exists():
            continue
        detected = findings_by_file.get(str(test_path), set())
        klass = classify(detected, info["cwe"], info["real_vuln"])
        overall[klass] += 1
        by_cat[info["category"]][klass] += 1
    return overall, dict(by_cat)


def print_summary(overall: dict[str, int]) -> None:
    m = metrics(overall)
    print("\n══ Semgrep ruleset evaluation ══")
    print(
        f"  TP={overall['TP']:4d}  TN={overall['TN']:4d}  "
        f"FP={overall['FP']:4d}  FN={overall['FN']:4d}  "
        f"Acc={m['Acc']:.3f}  Prec={m['Prec']:.3f}  "
        f"Rec={m['Rec']:.3f}  F1={m['F1']:.3f}  FPR={m['FPR']:.3f}"
    )


def print_per_category(by_cat: dict[str, dict[str, int]]) -> None:
    print("\n══ Per-category breakdown ══")
    print(f"  {'category':<14} {'TP':>4} {'TN':>4} {'FP':>4} {'FN':>4}  "
          f"{'F1':>5}  {'Prec':>5}  {'Rec':>5}")
    for c in sorted(by_cat):
        d = by_cat[c]
        m = metrics(d)
        print(
            f"  {c:<14} "
            f"{d['TP']:>4d} {d['TN']:>4d} {d['FP']:>4d} {d['FN']:>4d}  "
            f"{m['F1']:>.3f}  {m['Prec']:>.3f}  {m['Rec']:>.3f}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("benchmark_dir", type=Path)
    parser.add_argument("expected_csv", type=Path)
    parser.add_argument(
        "--jobs", type=int, default=os.cpu_count() or 4,
        help="Semgrep --jobs (default: cpu_count)",
    )
    args = parser.parse_args()

    expected = parse_expected(args.expected_csv)
    print(f"Loaded {len(expected)} expected results.", file=sys.stderr)

    findings = run_semgrep_batch(args.benchmark_dir, args.jobs)
    overall, by_cat = aggregate(findings, args.benchmark_dir, expected)

    print_summary(overall)
    print_per_category(by_cat)
    return 0


if __name__ == "__main__":
    sys.exit(main())
