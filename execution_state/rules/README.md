# ExecSAE Semgrep-only baseline

This directory contains a pure-Semgrep implementation of ExecSAE's static
detection logic. It runs without the custom taint propagator, dynamic
execution layer, or verifier chain — every CWE detection here is
expressible in Semgrep YAML alone.

The point is to provide a **comparable baseline** so you can measure what
the V/L (dynamic) layer contributes on top of pure static analysis. Run
both pipelines with `scripts/compare_pipelines.py` to get a per-category
TP/TN/FP/FN diff.

## File layout

| File | CWEs | Notes |
|---|---|---|
| `execsae_custom.yaml` | 185, 290, 807 | Original Semgrep rules — kept as-is |
| `execsae_intrinsic.yaml` | 328, 330 | Mirrors `pipeline/helpers.py::_ALWAYS_WEAK_*` |
| `execsae_taint_injection.yaml` | 22, 78, 89, 94, 502, 611, 676, 918 | `mode: taint` per CWE |
| `execsae_taint_authz.yaml` | 90, 501, 601, 643 | `mode: taint` per CWE |
| `execsae_taint_xss.yaml` | 79 | Generic sink + route-return special detector |
| `execsae_metadata.yaml` | 759, 798 | Structural patterns, not taint |

## Detection coverage

| CWE | Mode | Notes |
|---|---|---|
| CWE-22 | taint | path traversal — sanitizers: `os.path.basename`, `secure_filename`, `werkzeug.utils.secure_filename`, `flask.safe_join` |
| CWE-78 | taint | OS command injection — sink requires `shell=True` for subprocess.* family |
| CWE-79 | taint | XSS — two rules: dedicated sinks + tainted return from route handler |
| CWE-89 | taint | SQL injection |
| CWE-90 | taint | LDAP injection |
| CWE-94 | taint | code injection (eval/exec/compile + Jinja2 templates) |
| CWE-185 | structural | catastrophic regex (custom) |
| CWE-290 | structural | auth bypass (custom) |
| CWE-328 | intrinsic | weak hash — pattern match alone |
| CWE-330 | intrinsic | weak RNG — pattern match + benign-context exclusion |
| CWE-501 | taint | trust boundary — user input → session storage |
| CWE-502 | taint | insecure deserialization — sanitizer: `yaml.safe_load` |
| CWE-601 | taint | open redirect |
| CWE-611 | taint | XXE — sanitizer: `defusedxml.*` parsers |
| CWE-643 | taint | XPath injection |
| CWE-676 | taint | dangerous function (os.exec*/spawn*) |
| CWE-759 | structural | hash without salt |
| CWE-798 | structural | hardcoded credentials with config-suffix exclusion |
| CWE-807 | structural | untrusted input in security decision (custom) |
| CWE-918 | taint | SSRF |

## Forfeited CWEs (require runtime)

These CWEs are present in the full ExecSAE pipeline but **cannot** be
detected by Semgrep alone. They depend on `snap.V` / `snap.L` populated
during dynamic execution:

| CWE | Why Semgrep can't detect |
|---|---|
| CWE-120 | needs runtime check `dst_size < src_length` |
| CWE-369 | needs runtime check `divisor == 0` |
| CWE-401 | needs runtime "still open at end of execution" |
| CWE-667 | needs runtime "still held at end of execution" |
| CWE-772 | needs runtime "missing release after use" |

The compare script reports these as forced FNs in the baseline.

## Parameter-as-taint

Every taint-mode rule includes one source pattern that taints every
function parameter:

```yaml
- patterns:
    - pattern: |
        def $FUNC(..., $PARAM, ...):
          ...
    - focus-metavariable: $PARAM
```

This mirrors `TaintPropagator`'s "all params get `param` taint" convention
and is what lets cross-function flows like
`main(user_input) → search_products(term) → cursor.execute(term)` fire
CWE-89 even though the propagator can't trace the call inter-procedurally.

## Verifier translation

| Verifier (Python) | Semgrep equivalent |
|---|---|
| `IntrinsicVerifier` | implicit (Semgrep finding is the proof) |
| `TaintVerifier` | the `mode: taint` rule itself |
| `LiteralArgVerifier` | implicit — literals carry no taint |
| `SanitizerAbsenceVerifier` | `pattern-sanitizers` clause |
| `YamlSafeLoaderVerifier` | `pattern-sanitizers: yaml.safe_load(...)` |
| `DefusedXmlVerifier` | `pattern-sanitizers: defusedxml.*` |
| `ConfigSuffixVerifier` | `metavariable-regex` excluding `*_LENGTH`, `*_HEADER`, etc. |
| `HashWithoutSaltVerifier` | composite `metavariable-pattern` + `pattern-not-regex` |
| `SecurityContextVerifier` | `metavariable-regex` requiring security keyword |
| `BenignTimeVerifier` | `pattern-not-regex` for `monte_carlo`, `simulation` |
| `ResourceLeakVerifier` | NOT TRANSLATABLE (V/L) |
| `LockLeakVerifier` | NOT TRANSLATABLE (V/L) |
| `BufferOverflowVerifier` | NOT TRANSLATABLE (V) |
| `DivideByZeroVerifier` | NOT TRANSLATABLE (V) |

## Known precision gaps vs the full pipeline

Cases where the baseline **over-reports** (FPs the full pipeline rejects):

- `yaml.load(data, Loader=yaml.SafeLoader)` — Semgrep can't easily verify the
  `Loader` keyword, so this safe usage is flagged as CWE-502.
- `subprocess.run(..., shell=False)` (default) with a list arg — taint mode
  doesn't enforce `shell=True` precondition on individual list elements.

Cases where the baseline **under-reports** (FNs the full pipeline catches):

- All V/L runtime CWEs (CWE-120, 369, 401, 667, 772).
- Cross-function flows through opaque object methods like
  `bar = thing.doSomething(param)` — Semgrep taint can't track this (the
  full pipeline can't either; both produce FNs here).

## Running the baseline

```bash
# Single file
python scripts/run_semgrep_baseline.py tests/test2.py

# Whole benchmark (just the baseline)
python scripts/compare_pipelines.py \
    /path/to/BenchmarkPython/testcode \
    /path/to/BenchmarkPython/expectedresults-0.1.csv \
    --skip-execsae

# Full comparison (baseline vs full ExecSAE, slow)
python scripts/compare_pipelines.py \
    /path/to/BenchmarkPython/testcode \
    /path/to/BenchmarkPython/expectedresults-0.1.csv
```
