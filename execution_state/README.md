# Semgrep CWE detector for Python

A pure-Semgrep ruleset that detects 20+ CWE classes in Python code. Runs as
a single `semgrep scan` invocation — no custom analysis pipeline, no
runtime instrumentation.

Evaluated on **OWASP BenchmarkPython** (1230 tests):

| Metric | Value |
|---|---|
| TP | 177 |
| TN | 739 |
| FP | 39 |
| FN | 275 |
| Accuracy | 0.745 |
| Precision | 0.819 |
| Recall | 0.392 |
| F1 | 0.530 |
| FPR | 0.050 |

---

## Layout

```
execution_state/
├── rules/                              # 7 Semgrep rule files
│   ├── execsae_custom.yaml             # CWE-185, 290, 807
│   ├── execsae_intrinsic.yaml          # CWE-328, 330  (weak hash/RNG)
│   ├── execsae_taint_injection.yaml    # CWE-22, 78, 89, 94, 502, 611, 676, 918
│   ├── execsae_taint_authz.yaml        # CWE-90, 501, 601, 643
│   ├── execsae_taint_xss.yaml          # CWE-79
│   ├── execsae_metadata.yaml           # CWE-759, 798
│   ├── execsae_cookie.yaml             # CWE-614
│   └── README.md                       # rule-by-rule details
├── scripts/
│   ├── run_semgrep_baseline.py         # per-file CWE labeller
│   └── evaluate.py                     # benchmark runner with TP/TN/FP/FN metrics
├── requirements.txt
└── README.md                           # this file
```

## CWE coverage

| CWE | Mode | What it detects |
|---|---|---|
| 22 | taint | path traversal |
| 78 | taint | OS command injection (`shell=True`) |
| 79 | taint | XSS (Markup, Response, route returns) |
| 89 | taint | SQL injection |
| 90 | taint | LDAP injection |
| 94 | taint | code injection (eval/exec/Jinja2) |
| 185 | structural | catastrophic regex (ReDoS) |
| 290 | structural | auth bypass |
| 328 | intrinsic | weak hash (md5/sha1/etc.) |
| 330 | intrinsic | weak RNG (random.random etc.) |
| 501 | taint | trust-boundary violation (input → session) |
| 502 | taint | insecure deserialization |
| 601 | taint | open redirect |
| 611 | taint | XXE |
| 614 | structural | insecure cookie (`secure=False` or missing) |
| 643 | taint | XPath injection |
| 676 | taint | dangerous function (`os.exec*`/`spawn*`) |
| 759 | structural | one-way hash without salt |
| 798 | structural | hardcoded credentials |
| 807 | structural | untrusted input in security decision |
| 918 | taint | SSRF |

## Forfeited CWEs (require runtime execution)

| CWE | Why this ruleset can't detect it |
|---|---|
| 120 | needs runtime `dst_size < src_length` |
| 369 | needs runtime divisor value |
| 401 | needs runtime "still open at end of execution" |
| 667 | needs runtime "still held at end of execution" |
| 772 | needs runtime "missing release after use" |

## Install

```bash
pip install -r requirements.txt
```

## Usage

### Scan a single file

```bash
python scripts/run_semgrep_baseline.py path/to/file.py
# →  path/to/file.py    Labels: CWE-22 CWE-89 ...
```

### Scan a directory

```bash
python scripts/run_semgrep_baseline.py path/to/code/
```

### Run on the OWASP benchmark

```bash
python scripts/evaluate.py \
  /path/to/BenchmarkPython/testcode \
  /path/to/BenchmarkPython/expectedresults-0.1.csv \
  --jobs 16
```

Prints overall and per-category TP/TN/FP/FN, plus precision / recall / F1
per category.

### Run Semgrep directly (no wrapper)

```bash
semgrep scan \
  --config rules/execsae_custom.yaml \
  --config rules/execsae_intrinsic.yaml \
  --config rules/execsae_taint_injection.yaml \
  --config rules/execsae_taint_authz.yaml \
  --config rules/execsae_taint_xss.yaml \
  --config rules/execsae_metadata.yaml \
  --config rules/execsae_cookie.yaml \
  path/to/code/
```

## Rule details

See [rules/README.md](rules/README.md) for the rule-by-rule design, the
parameter-as-taint convention, and verifier-to-Semgrep translations.
