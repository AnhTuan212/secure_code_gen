Ready for review
Select text to add comments on the plan
Fix Zero-TP Categories: weakrand, hash, LDAP, xpathi
Context
Benchmark run shows four categories with zero true positives out of 237 expected TPs:

weakrand (CWE-330): TP=0, FN=99 — largest miss
hash (CWE-328): TP=0, FN=71
xpathi (CWE-643): TP=0, FN=51
ldapi (CWE-90): TP=0, FN=16
Plus 8 new XSS FPs from the XSSDetector firing on sanitized returns. Current overall: TP=65, FP=45, Rec=0.144, F1=0.231.

Root Causes (confirmed by code inspection)
CWE-330 weakrand — no Semgrep rules, missing function in constants.py
constants.py defines WEAK_RNG_FUNCTIONS (authoritative set) but is missing random.randbytes
Benchmark test files use random.randbytes(32) which is absent from both WEAK_RNG_FUNCTIONS and _PATTERN_TAGS
Verifier for CWE-330 is BenignTimeVerifier() which returns True for non-time rule IDs
No Semgrep rules exist for CWE-330 → no candidates generated → verifier never runs
Fix: add random.randbytes to WEAK_RNG_FUNCTIONS in constants.py; generate CWE-330 candidates by matching call-snapshot names against WEAK_RNG_FUNCTIONS (no taint required)
CWE-328 hash — Semgrep reports CWE-327 not CWE-328
constants.py defines WEAK_HASH_FUNCTIONS which already includes "hashlib.new" and "hashlib.md5", "hashlib.sha1"
Semgrep community rules likely report CWE-327 (broken crypto) not CWE-328 (weak hash)
cwe_aliases.py has NO mapping from CWE-327 → CWE-328
Verifier for CWE-328 is IntrinsicVerifier() which always returns True — so any CWE-328 candidate would pass
Fix: generate CWE-328 candidates by matching call-snapshot names against WEAK_HASH_FUNCTIONS (no taint required)
CWE-90 LDAP — wrong arg_position in sink spec
Benchmark test: conn.search(base, filter, attributes=ldap3.ALL_ATTRIBUTES)
Tainted value is filter at position 1, but spec says arg_position: 0 (base DN)
Propagator only checks arg 0 → sees untainted base DN → no sink hit → FN
Fix: remove arg_position from *.search and ldap3.Connection.search entries to check ALL args
CWE-643 xpathi — root cause unclear (needs diagnostic run)
Sink spec lxml.etree.XPath at arg_position 0 exists and looks correct
Taint path request.cookies.get → bar → query → lxml.etree.XPath(query) looks valid analytically
Verifier chain falls back to AlwaysTrueVerifier() (CWE-643 not in registry)
Either taint propagation loses something, or snapshot/line matching fails
Fix: run diagnostic first, then fix
XSS FPs — dict subscript taint smearing
When map['keyB'] = tainted_value, the whole map becomes tainted
bar = map['keyA'] then inherits taint even though 'keyA' holds a safe value
This is a fundamental over-approximation; hard to fix without per-key dict tracking
Not in scope for this plan — known limitation, low ROI fix
What Changes
Change 1 — labeling/constants.py: add random.randbytes
Add the missing function to WEAK_RNG_FUNCTIONS:

WEAK_RNG_FUNCTIONS = frozenset({
    "random.random", "random.randint", "random.choice", "random.randrange",
    "random.uniform", "random.sample", "random.shuffle", "random.getrandbits",
    "random.randbytes",   # ADD THIS
    ...
Change 2 — pipeline/full.py: add _generate_intrinsic_candidates()
New function that generates CWE-328/330 candidates by matching call-snapshot names directly against WEAK_HASH_FUNCTIONS and WEAK_RNG_FUNCTIONS from constants.py. This is purely function-call-based — no taint required. The vulnerability is that the function was called at all (intrinsic CWEs).

from labeling.constants import WEAK_HASH_FUNCTIONS, WEAK_RNG_FUNCTIONS

_INTRINSIC_FUNCTION_CWES: List[Tuple[frozenset, str, str]] = [
    (WEAK_HASH_FUNCTIONS, "CWE-328", "execsae.intrinsic.weak-hash"),
    (WEAK_RNG_FUNCTIONS,  "CWE-330", "execsae.intrinsic.weak-rng"),
]

def _generate_intrinsic_candidates(snapshots: List[Snapshot]) -> List[Dict]:
    """Generate CWE-328/330 candidates from call names in WEAK_HASH/RNG_FUNCTIONS.

    These CWEs are intrinsic — calling the function IS the vulnerability regardless
    of data flow. Bypasses Semgrep (which reports CWE-327 not CWE-328) and taint.
    Only fires for Call-kind snapshots whose program_point.name is in the constant set.
    """
    candidates = []
    seen: set = set()
    for snap in snapshots:
        if snap.program_point.kind != "Call":
            continue
        name = snap.program_point.name
        line = snap.program_point.line_no
        for func_set, cwe, rule_id in _INTRINSIC_FUNCTION_CWES:
            if name not in func_set:
                continue
            key = (cwe, line)
            if key in seen:
                continue
            seen.add(key)
            candidates.append({
                "cwe":        cwe,
                "rule_id":    rule_id,
                "line_start": line,
                "line_end":   line,
                "col_start":  0,
                "col_end":    0,
                "severity":   "WARNING",
                "metavars":   {},
                "message":    f"Weak security primitive: {name}",
            })
    return candidates
Attach to snapshots in analyze_snippet() (after lifecycle candidates block, before merge):

intrinsic_candidates = _generate_intrinsic_candidates(v1_result.snapshots)
_attach_semgrep_candidates_to_snapshots(v1_result.snapshots, intrinsic_candidates)
Reuse the existing _attach_semgrep_candidates() helper (same line-range attach logic).

Verifier chain for CWE-328: [IntrinsicVerifier()] → always True ✓

Verifier chain for CWE-330: [BenignTimeVerifier()] — rule_id = "execsae.intrinsic.weak-rng" contains no time-function token → returns True (passes through) ✓

rule_id prefix uses execsae.intrinsic.* — the lifecycle filter startswith("execsae.lifecycle") does NOT skip it ✓

Change 3 — specs/taint_specs.yaml: fix LDAP arg_position
Remove arg_position from the two LDAP search entries so ALL args are checked:

# Before:
- {pattern: "*.search",                kind: ldap, cwe: CWE-90, arg_position: 0}
- {pattern: "ldap3.Connection.search", kind: ldap, cwe: CWE-90, arg_position: 0}

# After:
- {pattern: "*.search",                kind: ldap, cwe: CWE-90}
- {pattern: "ldap3.Connection.search", kind: ldap, cwe: CWE-90}
Rationale: LDAP injection can flow into either the base DN or the filter string. Removing arg_position means the propagator checks ALL positional args for taint.

Critical Files
File	Change
labeling/constants.py	Add "random.randbytes" to WEAK_RNG_FUNCTIONS
pipeline/full.py	Add _INTRINSIC_FUNCTION_CWES, _generate_intrinsic_candidates(), call from analyze_snippet()
specs/taint_specs.yaml	Remove arg_position: 0 from *.search and ldap3.Connection.search LDAP sink entries
NOT changed: pipeline/static.py, labeling/cwe_aliases.py, labeling/verifier_registry.py, taint/propagator.py, run.py

Expected Gain
Category	Before	Expected After
weakrand CWE-330	TP=0, FN=99	TP=70–95 (depends on how many use random.randbytes vs randint)
hash CWE-328	TP=0, FN=71	TP=40–60 (direct md5/sha1 calls; hashlib.new remains FN)
ldapi CWE-90	TP=0, FN=16	TP=8–14 (half may still fail taint path for indirect flows)
Estimated new overall: TP≈175–200, Rec≈0.38–0.44, F1≈0.46–0.52

xpathi Diagnostic (run BEFORE fixing)
conda run -n tuanna_secure bash -c '
cd /mnt/data/hung/tuanna_secure_code_gen/ExecSAE/execution_state
python run.py /mnt/data/hung/tuanna_secure_code_gen/BenchmarkPython/testcode/BenchmarkTest00018.py --dynamic 2>&1 | grep -E "CWE|643|xpath|DETECTED|Labels"
'
If CWE-643 appears → pipeline works, issue is elsewhere (benchmark runner or ground truth mapping). If nothing appears → taint path is broken → debug by adding prints to _eval_call sink check.

Verification
conda run -n tuanna_secure bash -c '
cd /mnt/data/hung/tuanna_secure_code_gen/ExecSAE/execution_state

# 1. Confirm CWE-330 fires on a weakrand test (random.randint)
python run.py /mnt/data/hung/tuanna_secure_code_gen/BenchmarkPython/testcode/BenchmarkTest00027.py --dynamic 2>&1 | grep "Labels:"

# 2. Confirm CWE-328 fires on a hash test (hashlib.md5)
python run.py /mnt/data/hung/tuanna_secure_code_gen/BenchmarkPython/testcode/BenchmarkTest00054.py --dynamic 2>&1 | grep "Labels:"

# 3. Confirm CWE-90 fires on an ldapi test  
python run.py /mnt/data/hung/tuanna_secure_code_gen/BenchmarkPython/testcode/BenchmarkTest00265.py --dynamic 2>&1 | grep "Labels:"

# 4. Run all 15 developer tests — no regressions
bash run_all.sh

# 5. Run benchmark subset (weakrand + hash + ldapi) to verify TP improvement
python run_benchmark.py --workers 4 2>&1 | grep -E "weakrand|hash|ldapi|OVERALL"
'