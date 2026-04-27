"""Compare Semgrep-only baseline against the full ExecSAE pipeline.

Reads OWASP BenchmarkPython expected results, runs the Semgrep-only baseline
on every test (single batched Semgrep invocation), and reuses the existing
ExecSAE benchmark CSV (output of run_benchmark.py) for the ExecSAE arm.

Usage:
    # Default: compares against execution_state/benchmark_results.csv
    python scripts/compare_pipelines.py \\
        <benchmark_dir> <expectedresults.csv>

    # Skip the ExecSAE side (baseline only):
    python scripts/compare_pipelines.py \\
        <benchmark_dir> <expectedresults.csv> --skip-execsae

    # Compare against a different ExecSAE CSV:
    python scripts/compare_pipelines.py \\
        <benchmark_dir> <expectedresults.csv> \\
        --execsae-csv path/to/benchmark_results.csv

To re-generate the ExecSAE CSV first:
    python run_benchmark.py <benchmark_dir> <expectedresults.csv> --workers 16
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

# CWE alias normalization — mirrors labeling/cwe_aliases.py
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


# --------------------------------------------------------------------------
# Expected results
# --------------------------------------------------------------------------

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


# --------------------------------------------------------------------------
# Semgrep-only baseline (single batched invocation)
# --------------------------------------------------------------------------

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

    print(f"[baseline] semgrep --jobs {jobs} on {target_dir}",
          file=sys.stderr, flush=True)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
    if not proc.stdout.strip():
        print(f"[baseline] no output. stderr:\n{proc.stderr[:500]}",
              file=sys.stderr)
        return {}

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        print(f"[baseline] failed JSON parse: {exc}", file=sys.stderr)
        return {}

    by_file: dict[str, set[str]] = defaultdict(set)
    for r in data.get("results", []):
        path = str(Path(r["path"]).resolve())
        for cwe in extract_cwes(r):
            by_file[path].add(cwe)
    print(f"[baseline] findings in {len(by_file)} files",
          file=sys.stderr, flush=True)
    return dict(by_file)


# --------------------------------------------------------------------------
# ExecSAE results — read from existing CSV (output of run_benchmark.py)
# --------------------------------------------------------------------------

def load_execsae_csv(csv_path: Path) -> dict[str, dict]:
    """Load benchmark_results.csv produced by run_benchmark.py.

    Returns: {test_name: {outcome, detected_cwes, category, cwe, real_vuln}}
    """
    out: dict[str, dict] = {}
    with open(csv_path, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            out[row["test_name"]] = {
                "category":  row["category"],
                "cwe":       row["cwe"],
                "real_vuln": row["real_vuln"].lower() == "true",
                "outcome":   row["outcome"],
                "detected_cwes": set(row["detected_cwes"].split()) if row["detected_cwes"] else set(),
            }
    return out


# --------------------------------------------------------------------------
# Classification + metrics
# --------------------------------------------------------------------------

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


def aggregate_baseline(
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


def aggregate_execsae(
    execsae_rows: dict[str, dict],
) -> tuple[dict[str, int], dict[str, dict[str, int]]]:
    overall = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
    by_cat: dict[str, dict[str, int]] = defaultdict(
        lambda: {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
    )
    for row in execsae_rows.values():
        klass = row["outcome"]
        overall[klass] += 1
        by_cat[row["category"]][klass] += 1
    return overall, dict(by_cat)


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------

def print_summary(name: str, overall: dict[str, int]) -> None:
    m = metrics(overall)
    print(f"\n══ {name} ══")
    print(
        f"  TP={overall['TP']:4d}  TN={overall['TN']:4d}  "
        f"FP={overall['FP']:4d}  FN={overall['FN']:4d}  "
        f"Acc={m['Acc']:.3f}  Prec={m['Prec']:.3f}  "
        f"Rec={m['Rec']:.3f}  F1={m['F1']:.3f}  FPR={m['FPR']:.3f}"
    )


def print_diff(
    sem_cat: dict[str, dict[str, int]],
    exec_cat: dict[str, dict[str, int]],
) -> None:
    cats = sorted(set(sem_cat) | set(exec_cat))
    print("\n══ Per-category counts (Semgrep-only / Full ExecSAE) ══")
    print(
        f"  {'category':<14} {'TP s/e':>10} {'TN s/e':>10} "
        f"{'FP s/e':>10} {'FN s/e':>10}"
    )
    for c in cats:
        s = sem_cat.get(c, {"TP": 0, "TN": 0, "FP": 0, "FN": 0})
        e = exec_cat.get(c, {"TP": 0, "TN": 0, "FP": 0, "FN": 0})
        print(
            f"  {c:<14} "
            f"{s['TP']:>4d}/{e['TP']:<4d} "
            f"{s['TN']:>4d}/{e['TN']:<4d} "
            f"{s['FP']:>4d}/{e['FP']:<4d} "
            f"{s['FN']:>4d}/{e['FN']:<4d}"
        )


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("benchmark_dir", type=Path)
    parser.add_argument("expected_csv", type=Path)
    parser.add_argument(
        "--jobs", type=int, default=os.cpu_count() or 4,
        help="Semgrep --jobs (default: cpu_count)",
    )
    parser.add_argument(
        "--execsae-csv", type=Path,
        default=_REPO_ROOT / "benchmark_results.csv",
        help="ExecSAE benchmark CSV (output of run_benchmark.py)",
    )
    parser.add_argument(
        "--skip-execsae", action="store_true",
        help="Run only the Semgrep-only baseline.",
    )
    parser.add_argument(
        "--skip-baseline", action="store_true",
        help="Read only the ExecSAE CSV.",
    )
    args = parser.parse_args()

    expected = parse_expected(args.expected_csv)
    print(f"Loaded {len(expected)} expected results.", file=sys.stderr)

    sem_overall = sem_cat = None
    exec_overall = exec_cat = None

    if not args.skip_baseline:
        sem_findings = run_semgrep_batch(args.benchmark_dir, args.jobs)
        sem_overall, sem_cat = aggregate_baseline(
            sem_findings, args.benchmark_dir, expected
        )
        print_summary("Semgrep-only baseline (new rules)", sem_overall)

    if not args.skip_execsae:
        if not args.execsae_csv.exists():
            print(
                f"\nExecSAE CSV not found at {args.execsae_csv}.\n"
                f"Generate it with:\n"
                f"  python run_benchmark.py {args.benchmark_dir} "
                f"{args.expected_csv} --workers 16\n",
                file=sys.stderr,
            )
        else:
            execsae_rows = load_execsae_csv(args.execsae_csv)
            print(
                f"[execsae] loaded {len(execsae_rows)} rows from {args.execsae_csv}",
                file=sys.stderr,
            )
            exec_overall, exec_cat = aggregate_execsae(execsae_rows)
            print_summary("Full ExecSAE pipeline", exec_overall)

    if sem_cat and exec_cat:
        print_diff(sem_cat, exec_cat)

    return 0


if __name__ == "__main__":
    sys.exit(main())
