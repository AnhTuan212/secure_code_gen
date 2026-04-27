"""
labeling/verifier_registry.py — Maps each CWE to its verifier chain.

A verifier chain is a list of Verifier instances. ALL must return True for a
Semgrep candidate to become a confirmed label on a snapshot.

Design principles:
  - Intrinsic CWEs: pattern IS the vulnerability → IntrinsicVerifier() (auto-confirm)
  - Taint-required CWEs: need T.sinks_reached evidence → TaintVerifier(cwe)
  - Context-aware CWEs: need C-field checks → custom verifiers
  - V/L-field CWEs: need runtime evidence → V/L verifiers

CWEs not listed fall back to IntrinsicVerifier (if Semgrep finds it, it fires).
"""

from __future__ import annotations

from typing import Dict, List

from labeling.verifiers import (
    BenignTimeVerifier,
    BufferOverflowVerifier,
    ConfigSuffixVerifier,
    DefusedXmlVerifier,
    DivideByZeroVerifier,
    HashWithoutSaltVerifier,
    IntrinsicVerifier,
    LiteralArgVerifier,
    LockLeakVerifier,
    ResourceLeakVerifier,
    SanitizerAbsenceVerifier,
    SecurityContextVerifier,
    TaintVerifier,
    Verifier,
    YamlSafeLoaderVerifier,
)

# ---------------------------------------------------------------------------
# Verifier registry — CWE → chain
# ---------------------------------------------------------------------------

VERIFIER_REGISTRY: Dict[str, List[Verifier]] = {
    # ── Semgrep intrinsic (Semgrep fires, pattern IS the vulnerability) ───
    # Candidate comes from Semgrep; verifier always passes.
    "CWE-327":  [IntrinsicVerifier()],   # broken cryptographic algorithm
    "CWE-1240": [IntrinsicVerifier()],   # use of a risky cryptographic primitive
    "CWE-295":  [IntrinsicVerifier()],   # insecure TLS / cert verification
    "CWE-377":  [IntrinsicVerifier()],   # insecure temporary file
    "CWE-732":  [IntrinsicVerifier()],   # insecure file/directory permissions
    "CWE-347":  [IntrinsicVerifier()],   # improper signature verification (JWT)
    "CWE-290":  [IntrinsicVerifier()],   # auth bypass
    "CWE-862":  [IntrinsicVerifier()],   # missing authorization check
    "CWE-185":  [IntrinsicVerifier()],   # incorrect regex (ReDoS)
    "CWE-807":  [IntrinsicVerifier()],   # untrusted input in security decision

    # ── C-tag intrinsic (candidate from _generate_tag_candidates, NOT Semgrep) ──
    # Calling the function IS the vulnerability; no taint required.
    # Candidate generated from helpers._ALWAYS_WEAK_HASH / _ALWAYS_WEAK_RNG sets.
    "CWE-328":  [IntrinsicVerifier()],   # weak hash (MD5/SHA1)
    "CWE-330":  [BenignTimeVerifier()],  # weak RNG — time-fn calls need security context

    # ── Semgrep + snippet-level context check ─────────────────────────────
    # Candidate comes from Semgrep; verifier reads metavar or snippet text.
    "CWE-798":  [ConfigSuffixVerifier()],    # hardcoded credentials — refutes config-constant names via metavar
    "CWE-759":  [HashWithoutSaltVerifier()], # hash without salt — requires credential metavar + no salt in snippet
    "CWE-338":  [SecurityContextVerifier()], # weak PRNG — requires security keyword in snippet text

    # ── Buffer / memory (CWE-120 uses V-field for runtime confirmation) ───
    "CWE-120":  [BufferOverflowVerifier()],     # buffer overflow (C functions)

    # ── Taint-required CWEs (T.sinks_reached evidence mandatory) ─────────
    "CWE-89":   [TaintVerifier("CWE-89")],                                 # SQL injection
    "CWE-78":   [LiteralArgVerifier(), TaintVerifier("CWE-78")],           # OS command injection
    "CWE-94":   [LiteralArgVerifier(), TaintVerifier("CWE-94")],           # code injection (eval/exec)
    "CWE-22":   [SanitizerAbsenceVerifier(["os.path.basename",
                                           "secure_filename",
                                           "werkzeug"]),
                 TaintVerifier("CWE-22")],                                 # path traversal
    "CWE-502":  [LiteralArgVerifier(), YamlSafeLoaderVerifier(),
                 TaintVerifier("CWE-502")],                                # insecure deserialization
    "CWE-611":  [DefusedXmlVerifier(), LiteralArgVerifier(),
                 TaintVerifier("CWE-611")],                                # XML external entity (XXE)
    "CWE-918":  [LiteralArgVerifier(), TaintVerifier("CWE-918")],          # SSRF
    "CWE-676":  [LiteralArgVerifier(), TaintVerifier("CWE-676")],          # dangerous function (os.exec*)
    "CWE-79":   [TaintVerifier("CWE-79")],                                 # XSS

    # ── L-field CWEs (lifecycle evidence from dynamic tracking) ───────────
    # Note: candidates for these come from _generate_lifecycle_candidates(),
    # NOT from Semgrep — Semgrep can't detect runtime resource leaks.
    "CWE-401":  [ResourceLeakVerifier()],   # resource leak (file not closed)
    "CWE-667":  [LockLeakVerifier()],       # improper locking (lock not released)
    "CWE-772":  [ResourceLeakVerifier()],   # missing release of resource after use

    # ── V-field CWEs (runtime value conditions) ────────────────────────────
    "CWE-369":  [DivideByZeroVerifier()],   # divide by zero
}


def get_chain(cwe: str) -> List[Verifier]:
    """Return the verifier chain for a CWE, defaulting to IntrinsicVerifier."""
    return VERIFIER_REGISTRY.get(cwe, [IntrinsicVerifier()])
