#!/usr/bin/env python3
"""
run_benchmark.py — ExecSAE benchmark runner against OWASP Benchmark Python.

Usage:
    python run_benchmark.py TESTCODE_DIR GROUNDTRUTH_CSV [options]

Options:
    --workers N        Parallel workers (default: 4)
    --output FILE      Per-test results CSV (default: benchmark_results.csv)
    --no-dynamic       Skip dynamic analysis (faster, less accurate)
    --resume           Skip tests already present in --output file

Metrics printed: Accuracy, Precision, Recall, F1, FPR — overall and per category.

Detection rule: a test is "detected positive" if the ExecSAE pipeline emits
the specific CWE listed in the ground truth CSV for that file.
"""

from __future__ import annotations

import argparse
import csv
import os
import re
import subprocess
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional, Set

SCRIPT_DIR = Path(__file__).parent  # execution_state/


# ── Ground truth ──────────────────────────────────────────────────────────────

def load_groundtruth(csv_path: str) -> Dict[str, dict]:
    """Parse CSV → {test_name: {category, real_vuln, cwe}}."""
    gt: Dict[str, dict] = {}
    with open(csv_path) as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 4:
                continue
            test_name, category, real_vuln_str, cwe_num = parts[:4]
            gt[test_name] = {
                "category": category,
                "real_vuln": real_vuln_str.lower() == "true",
                "cwe": f"CWE-{cwe_num}",
            }
    return gt


# ── Analysis runner ───────────────────────────────────────────────────────────

def run_analysis(filepath: str, dynamic: bool) -> Optional[Set[str]]:
    """
    Run ExecSAE on one file. Returns the set of detected CWE strings (e.g. {"CWE-22"}),
    empty set if nothing detected, None on timeout/error.
    """
    cmd = [sys.executable, str(SCRIPT_DIR / "run.py"), filepath]
    name_file = filepath.split("/")[-1]
    if dynamic:
        cmd.append("--taint")
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=120,
            cwd=str(SCRIPT_DIR),
        )
        if dynamic:
            log_path = SCRIPT_DIR / "logs" / f"{name_file}.log"
            log_path.parent.mkdir(parents=True, exist_ok=True)
            log_path.write_text(proc.stdout + proc.stderr)
        combined = proc.stdout + proc.stderr
        for line in combined.splitlines():
            stripped = line.strip()
            if stripped.startswith("Labels:"):
                cwe_text = re.sub(r"^Labels:\s*", "", stripped).strip()
                if not cwe_text:
                    return set()
                return set(cwe_text.split())
        return set()
    except subprocess.TimeoutExpired:
        return None
    except Exception:
        return None


# ── Per-test evaluation ───────────────────────────────────────────────────────

def evaluate_test(
    test_name: str,
    filepath: str,
    gt_entry: dict,
    dynamic: bool,
) -> dict:
    detected_cwes = run_analysis(filepath, dynamic)
    timed_out = detected_cwes is None
    if timed_out:
        detected_cwes = set()

    target_cwe = gt_entry["cwe"]
    detected = target_cwe in detected_cwes
    real_vuln = gt_entry["real_vuln"]

    if real_vuln and detected:
        outcome = "TP"
    elif real_vuln and not detected:
        outcome = "FN"
    elif not real_vuln and detected:
        outcome = "FP"
    else:
        outcome = "TN"

    return {
        "test_name": test_name,
        "category": gt_entry["category"],
        "cwe": target_cwe,
        "real_vuln": real_vuln,
        "detected": detected,
        "outcome": outcome,
        "detected_cwes": " ".join(sorted(detected_cwes)),
        "timed_out": timed_out,
    }


# ── Metrics ───────────────────────────────────────────────────────────────────

def calc_metrics(records: List[dict]) -> dict:
    tp = sum(1 for r in records if r["outcome"] == "TP")
    tn = sum(1 for r in records if r["outcome"] == "TN")
    fp = sum(1 for r in records if r["outcome"] == "FP")
    fn = sum(1 for r in records if r["outcome"] == "FN")
    total = tp + tn + fp + fn

    accuracy  = (tp + tn) / total            if total              else 0.0
    precision = tp / (tp + fp)               if (tp + fp)          else 0.0
    recall    = tp / (tp + fn)               if (tp + fn)          else 0.0
    f1        = (2 * precision * recall
                 / (precision + recall))     if (precision + recall) else 0.0
    fpr       = fp / (fp + tn)               if (fp + tn)          else 0.0

    return {
        "TP": tp, "TN": tn, "FP": fp, "FN": fn, "total": total,
        "accuracy": accuracy, "precision": precision,
        "recall": recall, "f1": f1, "fpr": fpr,
    }


def print_metrics_table(label: str, m: dict) -> None:
    tp, tn, fp, fn = m["TP"], m["TN"], m["FP"], m["FN"]
    print(f"  {label:<22}  "
          f"TP={tp:>4}  TN={tn:>4}  FP={fp:>4}  FN={fn:>4}  "
          f"Acc={m['accuracy']:.3f}  "
          f"Prec={m['precision']:.3f}  "
          f"Rec={m['recall']:.3f}  "
          f"F1={m['f1']:.3f}  "
          f"FPR={m['fpr']:.3f}")


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run ExecSAE against OWASP Benchmark Python and compute metrics.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    testcode_dir = "/mnt/data/hung/tuanna_secure_code_gen/BenchmarkPython/testcode"
    groundtruth_csv = "/mnt/data/hung/tuanna_secure_code_gen/BenchmarkPython/expectedresults-0.1.csv"
    
    parser.add_argument("--workers",    type=int, default=4,
                        help="Parallel workers")
    parser.add_argument("--output",     default="benchmark_results.csv",
                        help="Per-test results output CSV")
    parser.add_argument("--no-dynamic", action="store_true",
                        help="Skip dynamic analysis (faster)")
    parser.add_argument("--resume",     action="store_true",
                        help="Skip tests already in --output file")
    args = parser.parse_args()

    # ── Load ground truth ────────────────────────────────────────────────────
    gt = load_groundtruth(groundtruth_csv)

    dynamic = not args.no_dynamic

    # ── Collect tasks ────────────────────────────────────────────────────────
    tasks = []
    for f in sorted(Path(testcode_dir).glob("BenchmarkTest*.py")):
        name = f.stem
        if name in gt:
            tasks.append((name, str(f), gt[name]))

    print(f"Ground truth entries : {len(gt)}")
    print(f"Test files matched   : {len(tasks)}")
    print(f"Dynamic analysis     : {'yes' if dynamic else 'no'}")
    print(f"Workers              : {args.workers}")
    print()

    # ── Resume: load already-completed records ───────────────────────────────
    done: set = set()
    records: list = []

    CSV_FIELDS = ["test_name", "category", "cwe", "real_vuln",
                  "detected", "outcome", "detected_cwes", "timed_out"]

    if args.resume and Path(args.output).exists():
        with open(args.output, newline="") as fh:
            for row in csv.DictReader(fh):
                # Normalise types read back from CSV strings
                row["real_vuln"] = row["real_vuln"] in ("True", "true", "1")
                row["detected"]  = row["detected"]  in ("True", "true", "1")
                row["timed_out"] = row["timed_out"] in ("True", "true", "1")
                records.append(row)
                done.add(row["test_name"])
        print(f"Resuming: {len(done)} already done, "
              f"{len(tasks) - len(done)} remaining.\n")

    remaining = [(n, f, g) for n, f, g in tasks if n not in done]

    # ── Run in parallel ───────────────────────────────────────────────────────
    completed = len(done)
    total = len(tasks)

    if remaining:
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futures = {
                pool.submit(evaluate_test, name, filepath, gt_entry, dynamic): name
                for name, filepath, gt_entry in remaining
            }
            for future in as_completed(futures):
                rec = future.result()
                records.append(rec)
                completed += 1
                tag = f"[{rec['outcome']}]{'[timeout]' if rec['timed_out'] else ''}"
                print(f"  {completed:>4}/{total}  {rec['test_name']}  "
                      f"{rec['cwe']:<10}  {tag}", flush=True)

        print()

    # ── Write per-test CSV ────────────────────────────────────────────────────
    records.sort(key=lambda r: r["test_name"])
    with open(args.output, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(records)
    print(f"Results saved to: {args.output}\n")

    # ── Metrics ───────────────────────────────────────────────────────────────
    sep = "─" * 120
    print(sep)
    print("  OVERALL + PER-CATEGORY METRICS")
    print(sep)

    overall = calc_metrics(records)
    print_metrics_table("OVERALL", overall)
    print()

    by_cat: Dict[str, list] = defaultdict(list)
    for r in records:
        by_cat[r["category"]].append(r)

    for cat in sorted(by_cat):
        m = calc_metrics(by_cat[cat])
        print_metrics_table(cat, m)

    print(sep)
    timeouts = sum(1 for r in records if str(r.get("timed_out", "")).lower() in ("true","1"))
    if timeouts:
        print(f"  Note: {timeouts} test(s) timed out and were counted as not-detected.")
    print()


if __name__ == "__main__":
    main()
