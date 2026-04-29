"""Benchmark evaluation: ground-truth parsing, classification, metrics, reporting.

Used by scripts/evaluate.py to compare Semgrep output against an
OWASP-style `expectedresults.csv`.
"""
from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from .cwe import extract_cwes


# ─── ground-truth CSV ─────────────────────────────────────────────────────

def parse_expected(csv_path: Path) -> dict[str, dict]:
    """Parse `expectedresults.csv` into `{test_name: {category, real_vuln, cwe}}`.

    Format (after the `#` header):
        BenchmarkTest00001,pathtraver,true,22
    """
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
                "category":  category,
                "real_vuln": real.lower() == "true",
                "cwe":       f"CWE-{cwe}",
            }
    return expected


# ─── findings → per-file CWE set ──────────────────────────────────────────

def findings_by_file_cwes(raw: dict) -> dict[str, set[str]]:
    """Build `{absolute_path: {detected_CWE, ...}}` from Semgrep output."""
    by_file: dict[str, set[str]] = defaultdict(set)
    for r in raw.get("results", []):
        path = str(Path(r["path"]).resolve())
        for cwe in extract_cwes(r):
            by_file[path].add(cwe)
    return dict(by_file)


# ─── classification + metrics ─────────────────────────────────────────────

def classify(detected: set[str], expected_cwe: str, real_vuln: bool) -> str:
    """Return TP / TN / FP / FN for one test.

    A test is TP if its expected CWE was detected and the test is a real
    vuln; FP if detected on a non-vuln; etc.
    """
    has_expected = expected_cwe in detected
    if real_vuln:
        return "TP" if has_expected else "FN"
    return "FP" if has_expected else "TN"


def metrics(counts: dict[str, int]) -> dict[str, float]:
    """Compute Acc / Prec / Rec / F1 / FPR from a {TP,TN,FP,FN} dict."""
    tp, tn, fp, fn = counts["TP"], counts["TN"], counts["FP"], counts["FN"]
    n = tp + tn + fp + fn
    return {
        "Acc":  (tp + tn) / n if n else 0.0,
        "Prec": tp / (tp + fp) if (tp + fp) else 0.0,
        "Rec":  tp / (tp + fn) if (tp + fn) else 0.0,
        "F1":   (2 * tp) / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0,
        "FPR":  fp / (fp + tn) if (fp + tn) else 0.0,
    }


def aggregate(
    findings_by_file: dict[str, set[str]],
    benchmark_dir: Path,
    expected: dict[str, dict],
    ext: str = ".py",
) -> tuple[dict[str, int], dict[str, dict[str, int]]]:
    """Classify every expected test; return (overall, by_category) tallies."""
    overall = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
    by_cat: dict[str, dict[str, int]] = defaultdict(
        lambda: {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
    )
    for test_name, info in expected.items():
        test_path = (benchmark_dir / f"{test_name}{ext}").resolve()
        if not test_path.exists():
            continue
        detected = findings_by_file.get(str(test_path), set())
        outcome = classify(detected, info["cwe"], info["real_vuln"])
        overall[outcome] += 1
        by_cat[info["category"]][outcome] += 1
    return overall, dict(by_cat)


# ─── reporting ────────────────────────────────────────────────────────────

def print_summary(overall: dict[str, int]) -> None:
    """Print one line of overall TP/TN/FP/FN counts and metrics."""
    m = metrics(overall)
    print("\n══ Semgrep ruleset evaluation ══")
    print(
        f"  TP={overall['TP']:4d}  TN={overall['TN']:4d}  "
        f"FP={overall['FP']:4d}  FN={overall['FN']:4d}  "
        f"Acc={m['Acc']:.3f}  Prec={m['Prec']:.3f}  "
        f"Rec={m['Rec']:.3f}  F1={m['F1']:.3f}  FPR={m['FPR']:.3f}"
    )


def print_per_category(by_cat: dict[str, dict[str, int]]) -> None:
    """Print a per-category table of counts and metrics."""
    print("\n══ Per-category breakdown ══")
    print(
        f"  {'category':<14} {'TP':>4} {'TN':>4} {'FP':>4} {'FN':>4}  "
        f"{'F1':>5}  {'Prec':>5}  {'Rec':>5}"
    )
    for c in sorted(by_cat):
        d = by_cat[c]
        m = metrics(d)
        print(
            f"  {c:<14} "
            f"{d['TP']:>4d} {d['TN']:>4d} {d['FP']:>4d} {d['FN']:>4d}  "
            f"{m['F1']:>.3f}  {m['Prec']:>.3f}  {m['Rec']:>.3f}"
        )
