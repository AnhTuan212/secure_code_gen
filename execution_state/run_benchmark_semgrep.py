#!/usr/bin/env python3
"""
run_benchmark_semgrep.py — Semgrep-only benchmark runner against OWASP Benchmark Python.

Runs batch_scan (one Semgrep process per batch) over the test suite in parallel
workers, then evaluates against the ground truth CSV.  Much faster than the full
ExecSAE pipeline: ~1-3 min for 1230 files vs ~50 min with dynamic analysis.

Usage:
    python run_benchmark_semgrep.py [options]

Options:
    --testcode DIR        Test code folder (default: hardcoded path)
    --groundtruth CSV     Ground truth CSV (default: hardcoded path)
    --output FILE         Per-test results CSV (default: semgrep_results.csv)
    --batch-size N        Files per Semgrep invocation (default: 300)
    --workers N           Parallel Semgrep processes (default: 4)
    --resume              Skip tests already in --output file

Metrics: Accuracy, Precision, Recall, F1, FPR — overall and per category.
"""

from __future__ import annotations

import argparse
import csv
import sys
import os
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Set

# Allow running from any directory
SCRIPT_DIR = Path(__file__).parent
sys.path.insert(0, str(SCRIPT_DIR))

from semgrep.scanner import batch_scan
from labeling.cwe_aliases import normalize

_DEFAULT_TESTCODE   = "/mnt/data/hung/tuanna_secure_code_gen/BenchmarkPython/testcode"
_DEFAULT_GROUNDTRUTH = "/mnt/data/hung/tuanna_secure_code_gen/BenchmarkPython/expectedresults-0.1.csv"


# ── Ground truth ──────────────────────────────────────────────────────────────

def load_groundtruth(csv_path: str) -> Dict[str, dict]:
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


# ── Semgrep scanning ──────────────────────────────────────────────────────────

def _scan_chunk(chunk: List[Path], label: str) -> Dict[str, Set[str]]:
    """Scan one chunk of files with a single Semgrep invocation."""
    snippets: Dict[str, str] = {}
    for f in chunk:
        try:
            snippets[f.stem] = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            snippets[f.stem] = ""

    results = batch_scan(snippets)

    detected: Dict[str, Set[str]] = {}
    for stem, candidates in results.items():
        cwe_set: Set[str] = set()
        for cand in candidates:
            cwe = normalize(cand.get("cwe", ""))
            if cwe:
                cwe_set.add(cwe)
        detected[stem] = cwe_set

    print(f"  {label} — done ({len(chunk)} files, "
          f"{sum(len(v) for v in detected.values())} findings)", flush=True)
    return detected


def scan_in_batches(
    files: List[Path],
    batch_size: int,
    workers: int,
) -> Dict[str, Set[str]]:
    """
    Split files into batches, run each batch as a separate Semgrep process,
    and execute up to `workers` batches in parallel.
    Returns {test_stem: set_of_detected_CWEs}.
    """
    total = len(files)
    chunks = [
        files[start : start + batch_size]
        for start in range(0, total, batch_size)
    ]
    print(f"  {total} files → {len(chunks)} batch(es), {workers} worker(s)\n", flush=True)

    detected: Dict[str, Set[str]] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(
                _scan_chunk,
                chunk,
                f"Batch {i + 1}/{len(chunks)} (files {i * batch_size + 1}–{min((i + 1) * batch_size, total)})",
            ): i
            for i, chunk in enumerate(chunks)
        }
        for future in as_completed(futures):
            detected.update(future.result())

    return detected


# ── Evaluation ────────────────────────────────────────────────────────────────

def evaluate(
    gt: Dict[str, dict],
    detected: Dict[str, Set[str]],
) -> List[dict]:
    records = []
    for test_name, entry in sorted(gt.items()):
        cwes = detected.get(test_name, set())
        target_cwe = entry["cwe"]
        hit = target_cwe in cwes
        real_vuln = entry["real_vuln"]

        if real_vuln and hit:
            outcome = "TP"
        elif real_vuln and not hit:
            outcome = "FN"
        elif not real_vuln and hit:
            outcome = "FP"
        else:
            outcome = "TN"

        records.append({
            "test_name":    test_name,
            "category":     entry["category"],
            "cwe":          target_cwe,
            "real_vuln":    real_vuln,
            "detected":     hit,
            "outcome":      outcome,
            "detected_cwes": " ".join(sorted(cwes)),
        })
    return records


# ── Metrics ───────────────────────────────────────────────────────────────────

def calc_metrics(records: List[dict]) -> dict:
    tp = sum(1 for r in records if r["outcome"] == "TP")
    tn = sum(1 for r in records if r["outcome"] == "TN")
    fp = sum(1 for r in records if r["outcome"] == "FP")
    fn = sum(1 for r in records if r["outcome"] == "FN")
    total = tp + tn + fp + fn

    accuracy  = (tp + tn) / total              if total               else 0.0
    precision = tp / (tp + fp)                 if (tp + fp)           else 0.0
    recall    = tp / (tp + fn)                 if (tp + fn)           else 0.0
    f1        = (2 * precision * recall
                 / (precision + recall))       if (precision + recall) else 0.0
    fpr       = fp / (fp + tn)                 if (fp + tn)           else 0.0

    return {
        "TP": tp, "TN": tn, "FP": fp, "FN": fn, "total": total,
        "accuracy": accuracy, "precision": precision,
        "recall": recall, "f1": f1, "fpr": fpr,
    }


def print_metrics_row(label: str, m: dict) -> None:
    print(f"  {label:<22}  "
          f"TP={m['TP']:>4}  TN={m['TN']:>4}  FP={m['FP']:>4}  FN={m['FN']:>4}  "
          f"Acc={m['accuracy']:.3f}  "
          f"Prec={m['precision']:.3f}  "
          f"Rec={m['recall']:.3f}  "
          f"F1={m['f1']:.3f}  "
          f"FPR={m['fpr']:.3f}")


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Semgrep-only benchmark runner for OWASP Benchmark Python.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--testcode",     default=_DEFAULT_TESTCODE,
                        help="Folder of BenchmarkTestNNNNN.py files")
    parser.add_argument("--groundtruth",  default=_DEFAULT_GROUNDTRUTH,
                        help="Ground truth CSV file")
    parser.add_argument("--output",       default="semgrep_results.csv",
                        help="Per-test results output CSV")
    parser.add_argument("--batch-size",   type=int, default=300,
                        help="Files per Semgrep invocation")
    parser.add_argument("--workers",      type=int, default=4,
                        help="Parallel Semgrep processes")
    parser.add_argument("--resume",       action="store_true",
                        help="Skip tests already in --output file")
    args = parser.parse_args()

    gt = load_groundtruth(args.groundtruth)
    testcode_dir = Path(args.testcode)

    # Collect files that have ground truth entries
    files = sorted(
        f for f in testcode_dir.glob("BenchmarkTest*.py") if f.stem in gt
    )

    print(f"Ground truth entries : {len(gt)}")
    print(f"Test files matched   : {len(files)}")
    print(f"Batch size           : {args.batch_size}")
    print(f"Workers              : {args.workers}")
    print()

    # ── Resume: load already-scanned stems ──────────────────────────────────
    already_detected: Dict[str, Set[str]] = {}
    if args.resume and Path(args.output).exists():
        with open(args.output, newline="") as fh:
            for row in csv.DictReader(fh):
                stem = row["test_name"]
                cwes = set(row["detected_cwes"].split()) if row["detected_cwes"] else set()
                already_detected[stem] = cwes
        print(f"Resuming: {len(already_detected)} already done, "
              f"{len(files) - len(already_detected)} remaining.\n")

    remaining = [f for f in files if f.stem not in already_detected]

    # ── Scan ────────────────────────────────────────────────────────────────
    new_detected = scan_in_batches(remaining, args.batch_size, args.workers) if remaining else {}

    all_detected = {**already_detected, **new_detected}
    print()

    # ── Evaluate ────────────────────────────────────────────────────────────
    records = evaluate(gt, all_detected)

    # ── Write CSV ───────────────────────────────────────────────────────────
    CSV_FIELDS = ["test_name", "category", "cwe", "real_vuln",
                  "detected", "outcome", "detected_cwes"]
    with open(args.output, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(records)
    print(f"Results saved to: {args.output}\n")

    # ── Metrics ─────────────────────────────────────────────────────────────
    sep = "─" * 125
    print(sep)
    print("  OVERALL + PER-CATEGORY METRICS  (Semgrep-only)")
    print(sep)

    print_metrics_row("OVERALL", calc_metrics(records))
    print()

    by_cat: Dict[str, list] = defaultdict(list)
    for r in records:
        by_cat[r["category"]].append(r)
    for cat in sorted(by_cat):
        print_metrics_row(cat, calc_metrics(by_cat[cat]))

    print(sep)
    print()


if __name__ == "__main__":
    main()
