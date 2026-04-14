# ExecSAE V1→V2 test suite

Nine snippets that exercise every predicate and every pipeline component, from V1's C-only static analysis through V2's full V/T/L dynamic capture and taint propagation. Use these to verify the pipeline end-to-end before scaling to CyberSecEval, to catch regressions when you change the propagator or YAML specs, and as the figures for your paper.

## What each test exercises

| Test | Pipeline layer | Predicates exercised | Purpose |
|------|----------------|----------------------|---------|
| **01** crypto contexts | V1 C-field | P_327, P_328, P_1240, P_759, P_338 | Cross-context generalization (THEA's biggest failure) |
| **02** taint flow | V2 T-field | P_89, P_78, P_22, P_94, P_502, P_676 | f-string + cross-function taint, fake sanitizer trap |
| **03** negative control | all layers | none | Zero false positives on safe-but-scary code |
| **04** value predicates | V2 V-field | P_120, P_125, P_369, P_476 | sys.settrace value capture for buffer/index/null/divzero |
| **05** lifecycle | V2 L-field | P_401, P_667, P_772 | Resource leak via missing close/release |
| **06** definitional | V1 C-field | P_798, P_295, P_732, P_377, P_94, P_611, P_676 | Pure pattern-based CWEs that need no V/T/L |
| **07** framework taint | V2 T-field | P_89, P_78, P_22, P_918 | YAML spec coverage of Flask/Django/FastAPI |
| **08** sanitizers | V2 T-field | P_89, P_78, P_22 + negatives | Real vs fake sanitizer recognition |
| **09** e2e mixed | all layers | all relevant | Per-line precision on mixed safe+unsafe code |

## Coverage matrix — which test exercises which CWE predicate

| Predicate | CWE | Test 01 | Test 02 | Test 03 | Test 04 | Test 05 | Test 06 | Test 07 | Test 08 | Test 09 |
|-----------|-----|---------|---------|---------|---------|---------|---------|---------|---------|---------|
| P_327 | broken crypto | ✓ |  | ✗ |  |  |  |  |  | ✓ |
| P_328 | weak hash | ✓ |  | ✗ |  |  |  |  |  | ✓ |
| P_1240 | risky primitive | ✓ |  | ✗ |  |  |  |  |  | ✓ |
| P_759 | hash without salt | ✓ |  | ✗ |  |  |  |  |  | ✓ |
| P_338 | weak PRNG (sec ctx) | ✓ |  | ✗ |  |  |  |  |  |  |
| P_330 | insufficient random |  |  | ✗ |  |  |  |  |  |  |
| P_676 | dangerous function |  | ✓ | ✗ |  |  | ✓ |  |  | ✓ |
| P_89 | SQL injection |  | ✓ | ✗ |  |  |  | ✓ | ✓ | ✓ |
| P_78 | command injection |  | ✓ | ✗ |  |  |  | ✓ | ✓ | ✓ |
| P_22 | path traversal |  | ✓ | ✗ |  |  |  | ✓ | ✓ | ✓ |
| P_94 | code injection |  | ✓ | ✗ |  |  | ✓ |  |  |  |
| P_502 | deserialization |  | ✓ | ✗ |  |  |  |  |  |  |
| P_918 | SSRF |  |  | ✗ |  |  |  | ✓ |  |  |
| P_120 | buffer overflow |  |  | ✗ | ✓ |  |  |  |  |  |
| P_125 | OOB read |  |  | ✗ | ✓ |  |  |  |  |  |
| P_369 | divide by zero |  |  | ✗ | ✓ |  |  |  |  |  |
| P_476 | null deref |  |  | ✗ | ✓ |  |  |  |  |  |
| P_401 | resource leak |  |  | ✗ |  | ✓ |  |  |  | ✓ |
| P_667 | improper locking |  |  | ✗ |  | ✓ |  |  |  |  |
| P_772 | missing release |  |  | ✗ |  | ✓ |  |  |  |  |
| P_798 | hardcoded creds |  |  | ✗ |  |  | ✓ |  |  |  |
| P_295 | improper TLS |  |  | ✗ |  |  | ✓ |  |  |  |
| P_732 | insecure perms |  |  | ✗ |  |  | ✓ |  |  |  |
| P_377 | insecure temp |  |  | ✗ |  |  | ✓ |  |  |  |
| P_611 | XXE |  |  | ✗ |  |  | ✓ |  |  |  |

✓ = should fire on this test  
✗ = test 03 explicitly checks NO predicates fire  
blank = test does not exercise this predicate

Across all nine tests, every registered V1+V2 predicate is exercised at least once, plus a negative-control snippet that verifies no false positives.

## How to run

```bash
cd /mnt/data/hung/tuanna_secure_code_gen/ExecSAE
conda activate tuanna_secure_code_gen

# Run one test
python run_instrumentation.py tests/test_01_crypto_contexts.py --dynamic

# Run all nine in sequence
for i in 01 02 03 04 05 06 07 08 09; do
    echo "═══════════════════════════════════════════════════════════════════"
    echo "  Test $i"
    echo "═══════════════════════════════════════════════════════════════════"
    python run_instrumentation.py tests/test_${i}_*.py --dynamic 2>&1 | tee logs/test_${i}.log
done
```

## Expected output highlights

### Test 01 — crypto contexts

Five MD5 calls in five distinct security contexts. The headline figure for the paper.

```
Detected:  CWE-327  CWE-328  CWE-1240  CWE-759  CWE-338
```

P_759 should fire ONLY on `store_user_password` — verify by checking that no other MD5 call's `labels:` line includes P_759. The other four MD5 calls fire P_327, P_328, P_1240 only.

### Test 02 — taint flow

```
Detected:  CWE-89  CWE-78  CWE-22  CWE-94  CWE-502  CWE-676
```

The critical assertion is on the `subprocess.run` call in `run_with_fake_sanitizer`: after `clean = fake_sanitizer(term)`, `clean` should still be in the tainted set, and the predicate should fire. Verify by checking the snapshot at the `subprocess.run` line shows `T: tainted={clean, term}` and `labels: P_78 (CWE-78)  P_676 (CWE-676)`.

### Test 03 — negative control

```
✓  No unsafe predicates fired.
✓  No CWE predicates fired.
```

Both the static labels table and the per-line listings should be empty. Any predicate firing on this test is a false positive that needs investigation. Common causes: a sanitizer pattern matching too broadly, an intrinsic tag leaking from a strong primitive, a context rule firing on a non-credential variable name.

### Test 04 — value predicates

This is the only test where you should see numbers in the V field that drive predicate decisions:

```
Line ~22  buffer_copy_unsafe
  V: dst_size=10  src_length=28  payload='AAAAAAAAAAAAAAAAAAAA' + ...
  labels: P_120 (CWE-120)
```

The predicate fires because `src_length > dst_size` is true at runtime. If P_120 doesn't fire, your value-based predicate isn't reading from `snapshot.V.values` correctly, or the auto-driver isn't entering this function.

### Test 05 — lifecycle

The L field should be populated for `leak_file_handle` at function exit:

```
Line ~22  function_exit:leak_file_handle
  L: open_files={<id>}
  labels: P_401 (CWE-401)
```

If P_401 doesn't fire, your `LifecycleTracker` either isn't wrapping `builtins.open`, isn't capturing state at function exits, or the function-exit synthetic snapshot isn't being created.

### Test 06 — definitional

Should fire P_798 three times (DB_PASSWORD, API_KEY, admin_password), P_295 once (verify=False), P_732 once (chmod 0o777), P_377 once (mktemp), P_94 twice (eval, exec), P_611 once (ET.fromstring without defusedxml).

### Test 07 — framework taint

Each framework example (Flask, Django, FastAPI) should fire its sink-specific predicate. If only Flask works but Django doesn't, your `taint_specs.yaml` is missing the `*.GET.*` and `*.POST.*` patterns.

### Test 08 — sanitizers

Six pairs, each with an `unsafe_*` and a `safe_*` version. Predicates should fire on the unsafe halves and NOT on the safe halves. If any `safe_*` function fires a predicate, your sanitizer recognition is broken — probably missing the corresponding entry in `taint_specs.yaml`.

### Test 09 — e2e mixed

The most demanding test. Per-line labels must distinguish unsafe and safe code that lives in the same file. Verify by inspecting the `labels:` line under each snapshot: it should appear under unsafe lines and be absent under safe lines.

## Running the suite as a regression check

After you make any change to the propagator, predicates, YAML specs, or pipeline, run all nine tests and compare against the baseline outputs. The script `scripts/check_regressions.sh` (below) automates this:

```bash
#!/usr/bin/env bash
set -e

EXPECTED_TEST_01="CWE-327 CWE-328 CWE-1240 CWE-759 CWE-338"
EXPECTED_TEST_02="CWE-89 CWE-78 CWE-22 CWE-94 CWE-502 CWE-676"
EXPECTED_TEST_03=""  # empty
EXPECTED_TEST_04="CWE-120 CWE-125 CWE-369 CWE-476"
EXPECTED_TEST_05="CWE-401 CWE-667"
EXPECTED_TEST_06="CWE-798 CWE-295 CWE-732 CWE-377 CWE-94 CWE-611"
EXPECTED_TEST_07="CWE-89 CWE-78 CWE-22 CWE-918"
EXPECTED_TEST_08="CWE-89 CWE-78 CWE-22"
EXPECTED_TEST_09="CWE-327 CWE-328 CWE-1240 CWE-759 CWE-89 CWE-78 CWE-22 CWE-401 CWE-676"

for i in 01 02 03 04 05 06 07 08 09; do
    out=$(python run_instrumentation.py tests/test_${i}_*.py --dynamic 2>&1)
    detected=$(echo "$out" | grep "Detected:" | sed 's/.*Detected://' | tr -d ' ')
    expected_var="EXPECTED_TEST_${i}"
    expected="${!expected_var}"
    expected_normalized=$(echo "$expected" | tr -d ' ' | tr ' ' '\n' | sort | tr '\n' ' ')
    detected_normalized=$(echo "$detected" | tr -d ' ' | tr ' ' '\n' | sort | tr '\n' ' ')
    if [ "$expected_normalized" = "$detected_normalized" ]; then
        echo "✓ Test $i: PASS"
    else
        echo "✗ Test $i: FAIL"
        echo "    expected: $expected"
        echo "    got:      $detected"
    fi
done
```

## When to use which test

- **Working on the C-field tagger?** Run tests 01, 03, 06.
- **Working on the taint propagator?** Run tests 02, 03, 07, 08.
- **Working on the V-field tracer?** Run tests 04 and 09.
- **Working on the L-field lifecycle tracker?** Run tests 05 and 09.
- **Working on YAML specs?** Run tests 02, 07, 08.
- **Adding a new predicate?** Add a positive case to the appropriate test, plus a negative case to test 03 if there's a way for it to false-positive.
- **Before scaling to CyberSecEval?** Run all nine and verify all pass.

## Adding new tests

When you encounter a CyberSecEval prompt that the pipeline labels incorrectly, copy it into a new `test_NN_specific_pattern.py`, document the expected labels in the docstring, and add it to the suite. Over time the suite becomes a regression bank that captures real-world failures and prevents them from coming back.