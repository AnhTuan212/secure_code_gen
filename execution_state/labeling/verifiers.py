"""
labeling/verifiers.py — Layer 4: Verifier classes for ExecSAE.

Each verifier takes a Semgrep candidate + snapshot state (C, V, T, L) and the
full snippet, and returns True (candidate confirmed) or False (refuted).

Verifiers are composable: each CWE has a chain in verifier_registry.py. ALL
verifiers in the chain must return True for the candidate to become a label.

Unlike the old predicates, verifiers do NOT do pattern detection — Semgrep
handles that. Verifiers only apply execution-state conditions.

Public API:
    from labeling.verifiers import VERIFIER_REGISTRY
    chain = VERIFIER_REGISTRY.get("CWE-89", [])
    confirmed = all(v.verify(snap, candidate, snippet) for v in chain)
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from typing import Dict, List, Optional, Set

from labeling.snippet import Snippet


# ---------------------------------------------------------------------------
# Shared helper
# ---------------------------------------------------------------------------

def _is_literal(s: str) -> bool:
    """True if s (ast.unparse output) is a provably safe constant.

    f-strings are NOT literals — they contain dynamic interpolation.
    String/bytes/numeric constants are literals.
    """
    s = s.strip()
    if s.startswith(("f'", 'f"', "f'''", 'f"""')):
        return False
    for prefix in ('"', "'", 'b"', "b'", '"""', "'''", 'b"""', "b'''"):
        if s.startswith(prefix):
            return True
    try:
        float(s)
        return True
    except (ValueError, TypeError):
        pass
    return s in ("None", "True", "False")


def _metavar_content(candidate: dict, *names: str) -> Optional[str]:
    """Return the Semgrep metavar content for the first matching name, or None."""
    metavars = candidate.get("metavars", {})
    for name in names:
        if name in metavars:
            return metavars[name].get("content", "")
    return None


# ---------------------------------------------------------------------------
# Verifier base class
# ---------------------------------------------------------------------------

class Verifier(ABC):
    """Base class. All verifiers implement verify()."""

    reads: Set[str] = frozenset()  # which fields used: 'C', 'V', 'T', 'L'

    @abstractmethod
    def verify(self, snap, candidate: dict, snippet: Snippet) -> bool:
        """True = candidate confirmed. False = candidate refuted (false positive)."""
        ...


# ---------------------------------------------------------------------------
# Generic verifiers — reusable across CWEs
# ---------------------------------------------------------------------------

class IntrinsicVerifier(Verifier):
    """Pass-through: the Semgrep pattern IS the vulnerability. Auto-confirm."""
    reads = frozenset()

    def verify(self, snap, candidate: dict, snippet: Snippet) -> bool:
        return True


class TaintVerifier(Verifier):
    """Requires taint evidence: snap.T.sinks_reached must contain this CWE."""
    reads = frozenset({"T"})

    def __init__(self, cwe: str) -> None:
        self.cwe = cwe

    def verify(self, snap, candidate: dict, snippet: Snippet) -> bool:
        t = snap.T
        if t is None or not getattr(t, "populated", False):
            return False
        return any(cwe == self.cwe for (_, cwe, _) in t.sinks_reached)


class LiteralArgVerifier(Verifier):
    """Refutes when the matched expression is a provably safe literal.

    Uses Semgrep metavar content if available, otherwise falls back to
    checking the first argument in snap.C.local_calls.
    """
    reads = frozenset({"C"})

    # Common metavar names used by Semgrep community rules for the "input" arg.
    _METAVAR_NAMES = ("$X", "$ARG", "$INPUT", "$CMD", "$URL", "$DATA",
                      "$QUERY", "$CODE", "$FUNC", "$VALUE", "$PAYLOAD")

    def verify(self, snap, candidate: dict, snippet: Snippet) -> bool:
        content = _metavar_content(candidate, *self._METAVAR_NAMES)
        if content is not None:
            return not _is_literal(content)
        # Fallback: check C-field local_calls args at this snapshot.
        c = snap.C
        if c and hasattr(c, "local_calls"):
            for call in getattr(snippet, "calls", []):
                if call.line_no == snap.program_point.line_no:
                    if call.args and _is_literal(call.args[0]):
                        return False
        return True  # no info → pass through (conservative)


class SanitizerAbsenceVerifier(Verifier):
    """Refutes when a known sanitizer for this CWE is used in the snippet."""
    reads = frozenset({"C"})

    def __init__(self, sanitizer_names: List[str]) -> None:
        self.sanitizers = sanitizer_names

    def verify(self, snap, candidate: dict, snippet: Snippet) -> bool:
        src = snippet.source if snippet else ""
        return not any(s in src for s in self.sanitizers)


class SecurityContextVerifier(Verifier):
    """Requires security-context keywords anywhere in the snippet text."""
    reads = frozenset({"C"})

    KEYWORDS = frozenset({
        "token", "session", "secret", "key", "password", "auth",
        "nonce", "salt", "iv", "csrf", "random_id", "uuid",
        "api_key", "jwt", "cookie", "credential", "sign",
    })

    def verify(self, snap, candidate: dict, snippet: Snippet) -> bool:
        text = snippet.raw_text_lower if snippet else ""
        return any(kw in text for kw in self.KEYWORDS)


# ---------------------------------------------------------------------------
# CWE-specific verifiers
# ---------------------------------------------------------------------------

class ConfigSuffixVerifier(Verifier):
    """CWE-798: refutes hardcoded-credential findings on config-constant names.

    PASSWORD_MIN_LENGTH, API_KEY_HEADER are config constants, not credentials.
    """
    reads = frozenset({"C"})

    _CONFIG_SUFFIX_RE = re.compile(
        r"_(name|header|label|field|param|prefix|suffix|format|template|"
        r"pattern|length|min|max|size|type|expiry|timeout|limit|count|"
        r"seconds|minutes|hours|days|version|url|path|host|port)s?$",
        re.IGNORECASE,
    )

    def verify(self, snap, candidate: dict, snippet: Snippet) -> bool:
        content = _metavar_content(candidate, "$VAR", "$KEY", "$NAME", "$X")
        if content and self._CONFIG_SUFFIX_RE.search(content):
            return False  # config constant, not a real credential
        return True


class YamlSafeLoaderVerifier(Verifier):
    """CWE-502: refutes yaml.load findings when SafeLoader is explicitly used."""
    reads = frozenset({"C"})

    _SAFE_LOADERS = frozenset({
        "SafeLoader", "BaseLoader", "CSafeLoader",
        "yaml.SafeLoader", "yaml.BaseLoader",
    })

    def verify(self, snap, candidate: dict, snippet: Snippet) -> bool:
        if "yaml" not in candidate.get("rule_id", "").lower():
            return True  # not a yaml rule — not our concern
        src = snippet.source if snippet else ""
        return not any(loader in src for loader in self._SAFE_LOADERS)


class DefusedXmlVerifier(Verifier):
    """CWE-611: refutes XXE findings when defusedxml is imported."""
    reads = frozenset({"C"})

    def verify(self, snap, candidate: dict, snippet: Snippet) -> bool:
        src = snippet.source if snippet else ""
        return "defusedxml" not in src.lower()


class HashWithoutSaltVerifier(Verifier):
    """CWE-759: confirms only when the hashed value is credential-related."""
    reads = frozenset({"C"})

    _CREDENTIAL_RE = re.compile(
        r".*(passw|passwd|pwd|secret|credential|priv.?key).*", re.IGNORECASE
    )
    _SALT_RE = re.compile(r"\b(salt|pepper|bcrypt|argon|scrypt)\b", re.IGNORECASE)

    def verify(self, snap, candidate: dict, snippet: Snippet) -> bool:
        content = _metavar_content(candidate, "$X", "$INPUT", "$ARG", "$DATA")
        if content:
            if not self._CREDENTIAL_RE.match(content):
                return False  # not hashing a credential → not CWE-759
            if self._SALT_RE.search(content):
                return False  # salt is present
        src = snippet.source if snippet else ""
        if self._SALT_RE.search(src):
            return False  # salt found elsewhere in snippet
        return True


class BenignTimeVerifier(Verifier):
    """CWE-330: refutes time-function findings unless a security context exists.

    time.time() for benchmarking is NOT CWE-330.
    time.time() used as a token/nonce IS CWE-330.
    """
    reads = frozenset({"C"})

    _TIME_RULE_TOKENS = frozenset({"time.time", "datetime.now", "time.clock",
                                    "time.monotonic", "time.perf_counter"})

    def verify(self, snap, candidate: dict, snippet: Snippet) -> bool:
        rule_id = candidate.get("rule_id", "")
        if any(t in rule_id for t in self._TIME_RULE_TOKENS):
            # Time function in RNG context — only fire when security keyword present.
            return SecurityContextVerifier().verify(snap, candidate, snippet)
        return True  # not a time-function rule → pass through


class ResourceLeakVerifier(Verifier):
    """CWE-401: confirms when open files remain unreleased at function exit."""
    reads = frozenset({"L"})

    def verify(self, snap, candidate: dict, snippet: Snippet) -> bool:
        l = snap.L
        if l is None or not getattr(l, "populated", False):
            return False  # no L data → cannot confirm
        return len(l.open_files) > 0


class LockLeakVerifier(Verifier):
    """CWE-667: confirms when held locks remain unreleased at function exit."""
    reads = frozenset({"L"})

    def verify(self, snap, candidate: dict, snippet: Snippet) -> bool:
        l = snap.L
        if l is None or not getattr(l, "populated", False):
            return False
        return len(l.held_locks) > 0


class BufferOverflowVerifier(Verifier):
    """CWE-120: confirms when dst_size < src_length captured in V field."""
    reads = frozenset({"V"})

    _DST_NAMES = ("dst_size", "dst_len", "buffer_size", "buf_size", "max_len", "n")
    _SRC_NAMES = ("src_length", "src_len", "input_size", "data_len", "len", "size")

    def verify(self, snap, candidate: dict, snippet: Snippet) -> bool:
        v = snap.V
        if v is None or not getattr(v, "populated", False):
            return True  # no V data → pass through (conservative)
        vals = v.values
        dst = next((vals.get(k) for k in self._DST_NAMES if k in vals), None)
        src = next((vals.get(k) for k in self._SRC_NAMES if k in vals), None)
        if dst is not None and src is not None:
            try:
                return int(src) > int(dst)
            except (ValueError, TypeError):
                pass
        return True  # can't determine → conservative pass


class DivideByZeroVerifier(Verifier):
    """CWE-369: confirms when divisor == 0 in V field."""
    reads = frozenset({"V"})

    _DIVISOR_NAMES = ("divisor", "denominator", "denom", "div", "step", "factor")

    def verify(self, snap, candidate: dict, snippet: Snippet) -> bool:
        v = snap.V
        if v is None or not getattr(v, "populated", False):
            return True
        vals = v.values
        for name in self._DIVISOR_NAMES:
            val = vals.get(name)
            if val is not None:
                try:
                    return float(val) == 0.0
                except (ValueError, TypeError):
                    pass
        return True
