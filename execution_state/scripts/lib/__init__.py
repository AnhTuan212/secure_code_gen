"""Helpers shared between scripts/run_semgrep_baseline.py and scripts/evaluate.py.

Modules:
    cwe        — CWE alias normalization & extraction
    rules      — per-language rule discovery (LANG_CONFIG, get_rule_files)
    semgrep    — subprocess wrapper around `semgrep scan`
    output     — per-file JSON dumping (one <basename>.json per scanned file)
    benchmark  — TP/TN/FP/FN classification, metrics, reporting
"""
