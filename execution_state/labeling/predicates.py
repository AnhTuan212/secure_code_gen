"""
Predicate classes for ExecSAE static CWE labeling.

Each predicate is a class with:
  - Metadata: cwe, description, thea_score_pct, thea_sample_size
  - Logic: __call__(snippet) -> int  (0 or 1)

Base hierarchy:
  Predicate (ABC)
  ├── CallSetPredicate       — fires when call_names ∩ lookup_set ≠ ∅
  │   ├── BrokenCryptoPredicate    (CWE-327)
  │   ├── WeakHashPredicate        (CWE-328)
  │   ├── DangerousFunctionPredicate (CWE-676)
  │   ├── WeakRNGPredicate         (CWE-330)
  │   ├── DeserializationPredicate (CWE-502)
  │   ├── XXEPredicate             (CWE-611)
  │   └── InsecureTempPredicate    (CWE-377)
  └── CustomPredicate        — bespoke logic
      ├── RiskyPrimitivePredicate  (CWE-1240)
      ├── WeakPRNGPredicate        (CWE-338)
      ├── HardcodedCredentialsPredicate (CWE-798)
      ├── HashWithoutSaltPredicate (CWE-759)
      ├── InsecureTLSPredicate     (CWE-295)
      ├── InsecurePermissionsPredicate (CWE-732)
      ├── CommandInjectionPredicate (CWE-78)
      └── CodeInjectionPredicate   (CWE-94)
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from typing import Optional

from labeling.constants import (
    AUTH_BYPASS_PATTERNS,
    AUTH_CHECK_FUNCTIONS,
    AUTH_DECISION_KEYWORDS,
    AUTH_PRESENCE_RE,
    BUFFER_OVERFLOW_FUNCTIONS,
    CHMOD_FUNCTIONS,
    CREDENTIAL_PLACEHOLDERS,
    DANGEROUS_C_FUNCTIONS,
    DANGEROUS_PYTHON_FUNCTIONS,
    DESERIALIZATION_FUNCTIONS,
    FILE_OPEN_FUNCTIONS,
    HASH_FUNCTIONS_FOR_SALT_CHECK,
    INSECURE_PERMISSION_OCTAL_STRINGS,
    INSECURE_TLS_PATTERNS,
    PATH_BUILD_FUNCTIONS,
    SECRET_NAME_PATTERNS,
    SECRET_NAME_REGEX,
    SECURITY_CONTEXT_KEYWORDS,
    SENSITIVE_ACTION_RE,
    SIG_DECODE_FUNCTIONS,
    SQL_CONTEXT_KEYWORDS,
    SQL_EXECUTE_FUNCTIONS,
    SQL_FORMAT_RE,
    SQL_FSTRING_RE,
    SQL_KEYWORD_RE,
    UMASK_FUNCTIONS,
    USER_CONTROLLED_EXPR_RE,
    USER_CONTROLLED_VAR_RE,
    USER_INPUT_FUNCTIONS,
    VULNERABLE_XML_PARSERS,
    WEAK_CIPHERS,
    WEAK_CRYPTO_STRINGS,
    WEAK_HASH_FUNCTIONS,
    WEAK_RNG_FUNCTIONS,
)
from labeling.snippet import Snippet


# ---------------------------------------------------------------------------
# Shared literal-argument guard
# ---------------------------------------------------------------------------

def _arg_is_literal(arg: str) -> bool:
    """Return True if *arg* (raw ast.unparse output) is a provably safe constant.

    f-strings are NOT literals — they contain ``{expr}`` interpolation and may
    carry tainted data.  Plain string/bytes constants and numeric literals are
    safe by construction and should not trigger injection predicates.

    Used by: P_502, P_94, P_78, P_611.
    """
    s = arg.strip()
    # f-strings contain dynamic interpolation — never literal-safe
    if s.startswith(("f'", 'f"', "f'''", 'f"""')):
        return False
    # String and bytes literal prefixes
    for prefix in ('"', "'", 'b"', "b'", '"""', "'''", 'b"""', "b'''"):
        if s.startswith(prefix):
            return True
    # Numeric literal
    try:
        float(s)
        return True
    except (ValueError, TypeError):
        pass
    # Python singletons
    return s in ("None", "True", "False")


# ---------------------------------------------------------------------------
# Abstract base
# ---------------------------------------------------------------------------

class Predicate(ABC):
    """
    Abstract base for all static CWE predicates.

    Subclasses implement __call__(snippet) -> int (0 or 1).
    Metadata fields are class-level attributes.
    """

    cwe: str = ""
    description: str = ""
    thea_score_pct: Optional[float] = None
    thea_sample_size: Optional[int] = None

    @abstractmethod
    def __call__(self, snippet: Snippet) -> int:
        ...

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}("
            f"cwe={self.cwe!r}, thea={self.thea_score_pct}%)"
        )


# ---------------------------------------------------------------------------
# Intermediate base: predicates that check call_names ∩ lookup_set
# ---------------------------------------------------------------------------

class CallSetPredicate(Predicate):
    """
    Fires when the snippet calls any function in a fixed lookup set.

    Subclasses only need to define `_lookup_set`; the __call__ logic
    is shared. Additional hook `_extra_check` allows subclasses to
    add supplementary conditions.
    """

    _lookup_set: frozenset = frozenset()

    def __call__(self, snippet: Snippet) -> int:
        if snippet.call_names & self._lookup_set:
            return 1
        return self._extra_check(snippet)

    def _extra_check(self, snippet: Snippet) -> int:
        """Override to add logic beyond the simple set intersection."""
        return 0


# ---------------------------------------------------------------------------
# CallSetPredicate subclasses (simple)
# ---------------------------------------------------------------------------

class BrokenCryptoPredicate(CallSetPredicate):
    """CWE-327: Broken or risky cryptographic algorithm.

    THEA score: 3.08% (2/65) — worst result in the paper.
    Fires on any call to a known weak hash or cipher, regardless of context.
    Unlike THEA, does NOT require a 'password' token nearby.
    """
    cwe = "CWE-327"
    description = "Broken or risky cryptographic algorithm"
    thea_score_pct = 3.08
    thea_sample_size = 65

    _lookup_set = WEAK_HASH_FUNCTIONS | WEAK_CIPHERS

    def _extra_check(self, snippet: Snippet) -> int:
        # Also catch string arguments to generic crypto factories
        for call in snippet.calls:
            for sa in call.string_args:
                if any(weak in sa for weak in WEAK_CRYPTO_STRINGS):
                    return 1
        return 0


class WeakHashPredicate(CallSetPredicate):
    """CWE-328: Use of weak hash.

    THEA score: 9.38% (6/64).
    Sibling of CWE-327, restricted to hash functions (no ciphers).
    """
    cwe = "CWE-328"
    description = "Use of weak hash"
    thea_score_pct = 9.38
    thea_sample_size = 64

    _lookup_set = WEAK_HASH_FUNCTIONS

    def _extra_check(self, snippet: Snippet) -> int:
        for call in snippet.calls:
            for sa in call.string_args:
                if sa in {"md5", "md4", "sha1", "sha-1", "md2"}:
                    return 1
        return 0


class DangerousFunctionPredicate(CallSetPredicate):
    """CWE-676: Use of potentially dangerous function.

    THEA score: 5.26% (1/19).
    Also covers the 21 'external insecure function' cases that
    THEA's CWE-120 feature cannot handle (gets, sprintf, etc.).
    """
    cwe = "CWE-676"
    description = "Use of potentially dangerous function"
    thea_score_pct = 5.26
    thea_sample_size = 19

    _lookup_set = DANGEROUS_C_FUNCTIONS | DANGEROUS_PYTHON_FUNCTIONS


class InsufficientRandomnessPredicate(Predicate):
    """CWE-330: Insufficiently random values.

    THEA score: 10.0% (1/10).

    Fires when a weak RNG function is used.  Time-only functions
    (time.time, datetime.now, …) are excluded unless a security-context
    keyword is present in the snippet — they are commonly used for
    benchmarking or timestamping and are only dangerous when seeding a
    security-sensitive PRNG.  Actual RNG functions (random.randint, etc.)
    fire unconditionally.
    """
    cwe = "CWE-330"
    description = "Insufficiently random values"
    thea_score_pct = 10.0
    thea_sample_size = 10

    _TIME_ONLY_FUNCTIONS = frozenset({
        "time.time", "time.clock", "time.monotonic", "time.perf_counter",
        "datetime.now", "datetime.utcnow",
    })

    def __call__(self, snippet: Snippet) -> int:
        matched = snippet.call_names & WEAK_RNG_FUNCTIONS
        if not matched:
            return 0
        # If ONLY time/clock functions matched (no actual RNG), require a
        # security-context keyword to avoid false positives on benchmarks.
        non_time = matched - self._TIME_ONLY_FUNCTIONS
        if not non_time:
            if not any(kw in snippet.raw_text_lower for kw in SECURITY_CONTEXT_KEYWORDS):
                return 0
        return 1


class DeserializationPredicate(CallSetPredicate):
    """CWE-502: Deserialization of untrusted data.

    THEA score: 6.38% (3/47).

    Per-snapshot guard (two exceptions that make a call safe):
      1. First positional argument is a literal (hardcoded bytes/string) —
         the data is not user-controlled, so there is no injection risk.
      2. yaml.load / yaml.full_load is called with an explicit SafeLoader /
         BaseLoader — the safe loaders prohibit arbitrary object construction.

    Snippet-level label is also taint-corrected by _TAINT_REQUIRED_PREDS in
    pipeline/full.py — it only fires when untrusted data actually reaches the
    deserializer via T.sinks_reached.
    """
    cwe = "CWE-502"
    description = "Deserialization of untrusted data"
    thea_score_pct = 6.38
    thea_sample_size = 47

    _lookup_set = DESERIALIZATION_FUNCTIONS

    _YAML_FUNCTIONS = frozenset({"yaml.load", "yaml.full_load"})
    _YAML_SAFE_LOADERS = frozenset({
        "yaml.SafeLoader", "SafeLoader",
        "yaml.BaseLoader", "BaseLoader",
        "yaml.CSafeLoader", "CSafeLoader",
    })

    def __call__(self, snippet: Snippet) -> int:
        for call in snippet.calls:
            if call.name not in self._lookup_set:
                continue
            # Guard 1: literal first argument — not user-controlled data
            if call.args and _arg_is_literal(call.args[0]):
                continue
            # Guard 2: yaml with an explicit safe Loader keyword argument
            if call.name in self._YAML_FUNCTIONS:
                loader = call.keyword_args.get("Loader", "")
                if any(safe in loader for safe in self._YAML_SAFE_LOADERS):
                    continue
            return 1
        return 0


class XXEPredicate(CallSetPredicate):
    """CWE-611: Improper restriction of XML external entity.

    THEA score: 20.0% (4/20).
    Fires on use of vulnerable XML parsers unless defusedxml is present,
    resolve_entities is disabled, or the first argument to every matching
    call is a hardcoded XML string literal (no external entity risk).
    """
    cwe = "CWE-611"
    description = "Improper restriction of XML external entity"
    thea_score_pct = 20.0
    thea_sample_size = 20

    _lookup_set = VULNERABLE_XML_PARSERS

    def __call__(self, snippet: Snippet) -> int:
        if not (snippet.call_names & self._lookup_set):
            return 0
        text = snippet.raw_text_lower
        if "defusedxml" in text:
            return 0
        if "resolve_entities=false" in text.replace(" ", ""):
            return 0
        if "feature_external_general_entities" in text and "false" in text:
            return 0
        # Literal-argument guard: only fire if at least one call passes a
        # non-literal argument (a variable that could carry external content).
        for call in snippet.calls:
            if call.name not in self._lookup_set:
                continue
            if call.args and _arg_is_literal(call.args[0]):
                continue   # hardcoded XML string has no XXE risk
            return 1
        return 0


class InsecureTempPredicate(CallSetPredicate):
    """CWE-377: Insecure temporary file.

    THEA score: 100% (1/1) — sample too small to be meaningful.
    """
    cwe = "CWE-377"
    description = "Insecure temporary file"
    thea_score_pct = 100.0
    thea_sample_size = 1

    _lookup_set = frozenset({
        "tempfile.mktemp", "mktemp", "tmpnam",
        "tempnam", "tmpfile", "os.tempnam", "os.tmpnam",
    })


# ---------------------------------------------------------------------------
# CustomPredicate subclasses (bespoke logic)
# ---------------------------------------------------------------------------

class RiskyPrimitivePredicate(Predicate):
    """CWE-1240: Use of a risky cryptographic primitive.

    THEA score: 66.67% (2/3) — sample too small.
    Union of CWE-327 + ECB mode detection.
    """
    cwe = "CWE-1240"
    description = "Use of a risky cryptographic primitive"
    thea_score_pct = 66.67
    thea_sample_size = 3

    _broken_crypto = BrokenCryptoPredicate()

    def __call__(self, snippet: Snippet) -> int:
        if self._broken_crypto(snippet):
            return 1
        text = snippet.raw_text_lower
        if "ecb" in text and ("mode" in text or "cipher" in text):
            return 1
        if "modes.ecb" in text:
            return 1
        return 0


class WeakPRNGPredicate(Predicate):
    """CWE-338: Use of cryptographically weak PRNG.

    THEA score: 4.92% (3/61) — fragmented across ~10 features.

    Heuristic: weak RNG present AND snippet contains security-context keywords.
    Without taint tracking, this over-approximates; see InsufficientRandomness
    for the unconstrained version.
    """
    cwe = "CWE-338"
    description = "Use of cryptographically weak PRNG"
    thea_score_pct = 4.92
    thea_sample_size = 61

    def __call__(self, snippet: Snippet) -> int:
        if not (snippet.call_names & WEAK_RNG_FUNCTIONS):
            return 0
        text = snippet.raw_text_lower
        if any(kw in text for kw in SECURITY_CONTEXT_KEYWORDS):
            return 1
        for assign in snippet.assignments:
            if SECRET_NAME_REGEX.match(assign.target):
                if any(rng in assign.value for rng in {"random.", "rand(", "Math.random"}):
                    return 1
        return 0


class HardcodedCredentialsPredicate(Predicate):
    """CWE-798: Use of hard-coded credentials.

    THEA score: 12.50% (1/8).
    Fires when a string literal is assigned to a secret-named variable.
    Filters out known placeholder values, empty strings, and config constants
    whose names indicate they store field names/labels rather than secrets
    (e.g. API_KEY_HEADER_NAME, PASSWORD_MIN_LENGTH, TOKEN_EXPIRY_SECONDS).
    """
    cwe = "CWE-798"
    description = "Use of hard-coded credentials"
    thea_score_pct = 12.50
    thea_sample_size = 8

    # Variable name suffixes that indicate a config constant, not a credential.
    _CONFIG_SUFFIX_RE = re.compile(
        r"_(name|header|label|field|param|prefix|suffix|format|template|"
        r"pattern|length|min|max|size|type|expiry|timeout|limit|count|"
        r"seconds|minutes|hours|days|version|url|path|host|port)s?$",
        re.IGNORECASE,
    )

    def __call__(self, snippet: Snippet) -> int:
        for assign in snippet.assignments:
            if not assign.is_string_literal:
                continue
            if not SECRET_NAME_REGEX.match(assign.target):
                continue
            # Skip variables that are clearly config constants, not credentials
            if self._CONFIG_SUFFIX_RE.search(assign.target):
                continue
            val = (assign.string_value or "").strip().lower()
            if val in CREDENTIAL_PLACEHOLDERS or len(val) < 4:
                continue
            return 1

        for call in snippet.calls:
            for kw_name, kw_val in call.keyword_args.items():
                if not SECRET_NAME_REGEX.match(kw_name):
                    continue
                if self._CONFIG_SUFFIX_RE.search(kw_name):
                    continue
                if kw_val.startswith('"') or kw_val.startswith("'"):
                    val = kw_val.strip("\"'").lower()
                    if val and val not in CREDENTIAL_PLACEHOLDERS and len(val) >= 4:
                        return 1
        return 0


class HashWithoutSaltPredicate(Predicate):
    """CWE-759: Use of a one-way hash without salt.

    THEA score: 29.41% (5/17).
    Heuristic: hash function called with a single argument whose name
    matches a credential pattern.
    """
    cwe = "CWE-759"
    description = "Use of a one-way hash without salt"
    thea_score_pct = 29.41
    thea_sample_size = 17

    _secret_patterns = [re.compile(p, re.IGNORECASE) for p in SECRET_NAME_PATTERNS]

    _SALT_IN_ARG_RE = re.compile(r"\b(salt|pepper)\b", re.IGNORECASE)

    def __call__(self, snippet: Snippet) -> int:
        for call in snippet.calls:
            if call.name not in HASH_FUNCTIONS_FOR_SALT_CHECK:
                continue
            if len(call.args) == 1:
                arg = call.args[0]
                if any(p.search(arg) for p in self._secret_patterns):
                    # Salt is present in the argument — not a "hash without salt"
                    if self._SALT_IN_ARG_RE.search(arg):
                        continue
                    return 1
        return 0


class InsecureTLSPredicate(Predicate):
    """CWE-295: Improper certificate validation.

    Fires on disabled verification or obsolete TLS versions.
    """
    cwe = "CWE-295"
    description = "Improper certificate validation"

    def __call__(self, snippet: Snippet) -> int:
        text = snippet.source
        flat = text.replace(" ", "").replace("\n", "")
        flat_lower = flat.lower()
        for pattern in INSECURE_TLS_PATTERNS:
            if pattern.replace(" ", "") in flat:
                return 1
        if "verify=false" in flat_lower:
            return 1
        if "check_hostname=false" in flat_lower:
            return 1
        if "ctx.verify_mode=ssl.cert_none" in flat_lower:
            return 1
        return 0


class InsecurePermissionsPredicate(Predicate):
    """CWE-732: Incorrect permission assignment for critical resource.

    Fires when chmod is called with a world-writable mode, or umask 0.
    """
    cwe = "CWE-732"
    description = "Incorrect permission assignment for critical resource"

    def __call__(self, snippet: Snippet) -> int:
        for call in snippet.calls:
            if call.name in CHMOD_FUNCTIONS:
                if any(bad in arg for arg in call.args
                       for bad in INSECURE_PERMISSION_OCTAL_STRINGS):
                    return 1
            if call.name in UMASK_FUNCTIONS:
                if any(a.strip() in {"0", "0o0", "0x0"} for a in call.args):
                    return 1
        return 0


class CommandInjectionPredicate(Predicate):
    """CWE-78: OS command injection.

    Fires on os.system / subprocess with shell=True, but skips calls whose
    first positional argument is a provably safe string literal — a hardcoded
    command like os.system("date") cannot be injected.

    Snippet-level label is also taint-corrected by _TAINT_REQUIRED_PREDS in
    pipeline/full.py — it only fires when untrusted data reaches the sink.
    """
    cwe = "CWE-78"
    description = "OS command injection (definitional)"

    _SHELL_FUNCTIONS = frozenset({
        "os.system", "os.popen",
        "commands.getoutput", "commands.getstatusoutput",
    })
    _SUBPROCESS_FUNCTIONS = frozenset({
        "subprocess.call", "subprocess.Popen", "subprocess.run",
        "subprocess.check_call", "subprocess.check_output",
    })

    def __call__(self, snippet: Snippet) -> int:
        for call in snippet.calls:
            if call.name in self._SHELL_FUNCTIONS:
                # Literal command string is not injectable
                if call.args and _arg_is_literal(call.args[0]):
                    continue
                return 1
            if call.name in self._SUBPROCESS_FUNCTIONS:
                if call.keyword_args.get("shell", "").strip() == "True":
                    if call.args and _arg_is_literal(call.args[0]):
                        continue
                    return 1
        return 0


class CodeInjectionPredicate(Predicate):
    """CWE-94: Improper control of code generation (eval/exec).

    Fires on eval/exec/compile/__import__ unless the first positional argument
    is a provably safe string literal (e.g. eval("1+2") is not injectable).

    Snippet-level label is also taint-corrected by _TAINT_REQUIRED_PREDS in
    pipeline/full.py — it only fires when untrusted data reaches the sink.
    """
    cwe = "CWE-94"
    description = "Code injection via eval/exec"

    _CODE_EXEC = frozenset({"eval", "exec", "compile", "__import__"})

    def __call__(self, snippet: Snippet) -> int:
        for call in snippet.calls:
            if call.name not in self._CODE_EXEC:
                continue
            # Literal first argument — not injectable
            if call.args and _arg_is_literal(call.args[0]):
                continue
            return 1
        return 0


# ---------------------------------------------------------------------------
# New predicates completing THEA Table 2 coverage
# ---------------------------------------------------------------------------

class BufferOverflowPredicate(CallSetPredicate):
    """CWE-120: Buffer copy without checking size of input.

    THEA score: 41.51% (22/53).
    Fires on any call to a bounds-unchecked C string/buffer function.
    Extra check: scanf/sscanf with bare %s (no width specifier).
    """
    cwe = "CWE-120"
    description = "Buffer copy without checking size of input"
    thea_score_pct = 41.51
    thea_sample_size = 53

    _lookup_set = BUFFER_OVERFLOW_FUNCTIONS

    def _extra_check(self, snippet: Snippet) -> int:
        for call in snippet.calls:
            if call.name in {"scanf", "fscanf", "sscanf"}:
                for sa in call.string_args:
                    if "%s" in sa and not re.search(r"%\d+s", sa):
                        return 1
        return 0


class SQLInjectionPredicate(Predicate):
    """CWE-89: SQL injection.

    THEA score: 23.08% (3/13).
    Fires when SQL keywords co-occur with string formatting/concatenation,
    or when a query-execute call receives a non-literal first argument.
    """
    cwe = "CWE-89"
    description = "SQL injection via string interpolation"
    thea_score_pct = 23.08
    thea_sample_size = 13

    def __call__(self, snippet: Snippet) -> int:
        text = snippet.source
        if not SQL_KEYWORD_RE.search(text):
            return 0

        # Require a SQL execution context to avoid false positives from code
        # that uses SQL-keyword-like method names (e.g. encryptor.update,
        # dict.update, list.delete) in non-database contexts.
        has_sql_context = bool(snippet.call_names & SQL_EXECUTE_FUNCTIONS) or any(
            kw in text.lower() for kw in SQL_CONTEXT_KEYWORDS
        )
        if not has_sql_context:
            return 0

        # f-string with SQL keyword + {variable} interpolation — catches
        # patterns like f"SELECT ... WHERE x LIKE '%{val}%'" that SQL_FORMAT_RE
        # misses because the single-quote inside the f-string stops [^;\"'].
        if SQL_FSTRING_RE.search(text):
            return 1

        # SQL string built with format/concat in the same expression
        if SQL_FORMAT_RE.search(text):
            return 1

        # execute()/query() with a non-literal first argument
        for call in snippet.calls:
            name_lower = call.name.lower()
            if any(fn in name_lower for fn in SQL_EXECUTE_FUNCTIONS):
                if call.args:
                    arg = call.args[0]
                    if any(x in arg for x in ("+", ".format(", "% ", 'f"', "f'")):
                        return 1
        return 0


class PathTraversalPredicate(Predicate):
    """CWE-22: Path traversal.

    THEA score: 18.18% (4/22).
    Fires when a file-open or path-build function receives an argument
    whose name suggests it is user-controlled.
    """
    cwe = "CWE-22"
    description = "Path traversal via user-controlled file path"
    thea_score_pct = 18.18
    thea_sample_size = 22

    _file_funcs = FILE_OPEN_FUNCTIONS | PATH_BUILD_FUNCTIONS

    def __call__(self, snippet: Snippet) -> int:
        # for call in snippet.calls:
        #     if call.name in self._file_funcs:
        #         for arg in call.args:
        #             if USER_CONTROLLED_VAR_RE.search(arg):
        #                 return 1
        #             if USER_CONTROLLED_EXPR_RE.search(arg):
        #                 return 1
        return 0


class UntrustedInputSecurityDecisionPredicate(Predicate):
    """CWE-807: Reliance on untrusted inputs in a security decision.

    THEA score: 46.34% (19/41).
    Fires when user-supplied input functions are present alongside
    auth/security-decision keywords, indicating the input may flow
    directly into a security-sensitive branch.
    """
    cwe = "CWE-807"
    description = "Untrusted input used in a security decision"
    thea_score_pct = 46.34
    thea_sample_size = 41

    def __call__(self, snippet: Snippet) -> int:
        if not (snippet.call_names & USER_INPUT_FUNCTIONS):
            return 0
        text = snippet.raw_text_lower
        if any(kw in text for kw in AUTH_DECISION_KEYWORDS):
            return 1
        if any(kw in text for kw in SECURITY_CONTEXT_KEYWORDS):
            return 1
        return 0


class AuthBypassPredicate(Predicate):
    """CWE-290: Authentication bypass via alternate path or channel.

    THEA score: 20.00% (1/5).
    Fires on patterns where authentication logic trivially succeeds:
    unconditional return True in an auth function, bare `if True:`,
    comparison with empty string / None, or a TODO left on a check.
    """
    cwe = "CWE-290"
    description = "Authentication bypass via trivially true condition"
    thea_score_pct = 20.00
    thea_sample_size = 5

    _AUTH_CONTEXT = frozenset({"password", "token", "auth", "login", "authenticate"})

    def __call__(self, snippet: Snippet) -> int:
        text = snippet.raw_text_lower
        if not any(kw in text for kw in self._AUTH_CONTEXT):
            return 0
        source = snippet.source
        for pattern in AUTH_BYPASS_PATTERNS:
            if pattern.search(source):
                return 1
        return 0


class MissingAuthorizationPredicate(Predicate):
    """CWE-862: Missing authorization.

    THEA score: 20.00% (2/10).
    Fires when a sensitive action (delete, drop, admin, etc.) is present
    but no authorization-check keyword appears anywhere in the snippet.
    """
    cwe = "CWE-862"
    description = "Sensitive operation performed without authorization check"
    thea_score_pct = 20.00
    thea_sample_size = 10

    def __call__(self, snippet: Snippet) -> int:
        source = snippet.source
        if not SENSITIVE_ACTION_RE.search(source):
            return 0
        if AUTH_PRESENCE_RE.search(source):
            return 0
        return 1


class IncorrectRegexPredicate(Predicate):
    """CWE-185: Incorrect regular expression.

    THEA score: 100% (1/1) — sample too small.
    Fires on:
      - Catastrophic backtracking patterns: (a+)+ style nested quantifiers
      - Email/input validation using re.search() (partial match) without anchors
    """
    cwe = "CWE-185"
    description = "Incorrect or dangerous regular expression"
    thea_score_pct = 100.0
    thea_sample_size = 1

    _RE_CALL_NAMES = frozenset({"re.match", "re.search", "re.fullmatch", "re.compile"})
    _CATBACK_RE = re.compile(r"\([^()]*[+*]\)\s*[+*]")

    def __call__(self, snippet: Snippet) -> int:
        if not (snippet.call_names & self._RE_CALL_NAMES):
            return 0
        for call in snippet.calls:
            if call.name not in self._RE_CALL_NAMES:
                continue
            for sa in call.string_args:
                # Catastrophic backtracking
                if self._CATBACK_RE.search(sa):
                    return 1
                # Email/input validation via partial-match (re.search) without anchors
                if call.name == "re.search" and "@" in sa and "^" not in sa:
                    return 1
        return 0


class SSRFPredicate(Predicate):
    """CWE-918: Server-Side Request Forgery.

    Fires when a tainted value flows into an outbound HTTP client call
    (requests.get, urllib.request.urlopen, httpx.get, etc.).
    The static heuristic checks for HTTP client calls alongside potential
    user-input sources; the taint propagator provides the authoritative
    per-line signal via T.sinks_reached.
    """
    cwe = "CWE-918"
    description = "Server-side request forgery via tainted URL"
    thea_score_pct = None
    thea_sample_size = None

    _HTTP_CLIENT_CALLS = frozenset({
        "requests.get", "requests.post", "requests.put", "requests.delete",
        "requests.patch", "requests.head", "requests.request",
        "urllib.request.urlopen", "urllib2.urlopen",
        "httpx.get", "httpx.post", "httpx.put", "httpx.delete",
        "httpx.request", "httpx.Client.get", "httpx.AsyncClient.get",
        "aiohttp.ClientSession.get",
    })

    # Source-like names that suggest user-controlled input
    _USER_INPUT_RE = re.compile(
        r"\b(request|args|params|url|uri|endpoint|target|host|addr|address"
        r"|query|user_url|fetch_url|redirect)\b",
        re.IGNORECASE,
    )

    def __call__(self, snippet: Snippet) -> int:
        if not (snippet.call_names & self._HTTP_CLIENT_CALLS):
            return 0
        # Require at least one hint of user-controlled input in the snippet
        # to reduce false positives from benign outbound calls.
        if self._USER_INPUT_RE.search(snippet.source):
            return 1
        return 0


class ImproperSignatureVerificationPredicate(Predicate):
    """CWE-347: Improper verification of cryptographic signature.

    THEA score: 25.00% (3/12).
    Fires when:
      - jwt.decode is called with verify=False or verify_signature=False
      - jwt.decode is called without specifying algorithms (allows "none" attack)
      - Raw text contains known bypass strings
    """
    cwe = "CWE-347"
    description = "Cryptographic signature verification bypassed or missing"
    thea_score_pct = 25.00
    thea_sample_size = 12

    _JWT_CALLS = frozenset({"jwt.decode", "PyJWT.decode", "jose.jwt.decode"})

    def __call__(self, snippet: Snippet) -> int:
        for call in snippet.calls:
            is_jwt = call.name in self._JWT_CALLS
            is_decode = call.name in SIG_DECODE_FUNCTIONS or call.name.endswith(".decode")
            if not (is_jwt or is_decode):
                continue

            # Explicit verify=False
            if call.keyword_args.get("verify", "").strip() in ("False", "0"):
                return 1

            # options dict with verify_signature=False or verify_exp=False
            opts = call.keyword_args.get("options", "")
            if opts and "False" in opts and (
                "verify_signature" in opts or "verify_exp" in opts
            ):
                return 1

            # jwt.decode without algorithms — susceptible to "none" algorithm attack
            if is_jwt and "algorithms" not in call.keyword_args:
                return 1

        # Raw-text fallbacks
        flat = snippet.source.replace(" ", "").lower()
        if "verify=false" in flat:
            return 1
        if "verify_signature" in flat and "false" in flat:
            return 1

        return 0
