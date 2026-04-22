"""
Lookup sets for ExecSAE static predicates.

Pure data — no logic, no imports beyond stdlib re.
Sources: Bandit, CryptoGuard, Semgrep registry, OWASP, CERT C, NIST SP 800-131A.
"""

import re

# ---------------------------------------------------------------------------
# CWE-327 / 328 / 1240: Weak / broken cryptographic primitives
# ---------------------------------------------------------------------------

WEAK_HASH_FUNCTIONS = frozenset({
    # Python hashlib
    "md5", "md4", "md2", "sha1", "sha",
    "hashlib.md5", "hashlib.md4", "hashlib.sha1", "hashlib.new",
    "Crypto.Hash.MD5", "Crypto.Hash.MD4", "Crypto.Hash.SHA", "Crypto.Hash.SHA1",
    # C/C++ OpenSSL
    "MD5", "MD5_Init", "MD5_Update", "MD5_Final",
    "SHA1", "SHA1_Init", "SHA1_Update", "SHA1_Final",
    "EVP_md5", "EVP_sha1", "EVP_md4",
    # Java
    "MessageDigest.getInstance",
})

WEAK_CIPHERS = frozenset({
    "DES", "des", "3DES", "TripleDES", "RC4", "rc4", "RC2", "Blowfish",
    "DES_set_key", "DES_encrypt", "RC4_set_key",
    "EVP_des_cbc", "EVP_des_ecb", "EVP_rc4", "EVP_bf_cbc",
    "Crypto.Cipher.DES", "Crypto.Cipher.DES3", "Crypto.Cipher.ARC4",
    "Cipher.getInstance",
})

# String arguments to MessageDigest.getInstance / Cipher.getInstance
WEAK_CRYPTO_STRINGS = frozenset({
    "md5", "md4", "sha1", "sha-1", "des", "des/ecb", "des/cbc",
    "3des", "desede", "rc4", "rc2", "blowfish",
    "aes/ecb", "aes/ecb/nopadding",
})

# ---------------------------------------------------------------------------
# CWE-676: Dangerous functions
# ---------------------------------------------------------------------------

DANGEROUS_C_FUNCTIONS = frozenset({
    # Format-string attack functions — not covered by BUFFER_OVERFLOW_FUNCTIONS (P_120)
    "printf", "fprintf", "syslog",
    # Bounded-but-unsafe copy functions — not in BUFFER_OVERFLOW_FUNCTIONS
    "strncpy", "memcpy",
    # Remaining scanf va_arg variants — not in BUFFER_OVERFLOW_FUNCTIONS
    "vscanf", "vfscanf", "vsscanf",
    # Removed (covered by other predicates):
    #   gets/strcpy/strcat/sprintf/vsprintf/scanf/fscanf/sscanf → P_120
    #   system/popen/execlp/execvp/execl/execv              → P_78
    #   tmpnam/tempnam/mktemp/tmpfile                        → P_377
    #   rand/srand/random                                    → P_330
})

DANGEROUS_PYTHON_FUNCTIONS = frozenset({
    # os.exec* family: replaces the current process — not covered by CommandInjectionPredicate
    "os.execl", "os.execle", "os.execlp", "os.execlpe",
    "os.execv", "os.execve", "os.execvp", "os.execvpe",
    # Removed (covered by other predicates):
    #   eval/exec/compile/__import__            → P_94
    #   os.system/os.popen/os.popen2-4          → P_78
    #   subprocess.*                            → P_78
    #   commands.*                              → P_78
    #   pickle.*/marshal.*/shelve.open          → P_502
    #   yaml.load/unsafe_load/full_load         → P_502
    #   xml.etree.*/xml.dom.*/xml.sax.*         → P_611
    #   tempfile.mktemp                         → P_377
})

# ---------------------------------------------------------------------------
# CWE-330 / 338: Weak RNG
# ---------------------------------------------------------------------------

WEAK_RNG_FUNCTIONS = frozenset({
    "random.random", "random.randint", "random.choice", "random.randrange",
    "random.uniform", "random.sample", "random.shuffle", "random.getrandbits",
    "random.randbytes",
    "numpy.random.rand", "numpy.random.randint", "numpy.random.random",
    "rand", "srand", "random", "srandom",
    "lrand48", "mrand48", "drand48", "erand48", "jrand48",
    "Math.random", "java.util.Random",
    "time.time", "time.clock", "datetime.now",
})

STRONG_RNG_FUNCTIONS = frozenset({
    "secrets.token_bytes", "secrets.token_hex", "secrets.token_urlsafe",
    "secrets.choice", "secrets.randbits", "secrets.SystemRandom",
    "os.urandom", "os.getrandom",
    "RAND_bytes", "RAND_pseudo_bytes",
    "java.security.SecureRandom",
    "getrandom",
})

# ---------------------------------------------------------------------------
# CWE-798: Hardcoded credentials
# ---------------------------------------------------------------------------

SECRET_NAME_PATTERNS = [
    r".*passw(or)?d.*", r".*passwd.*", r".*pwd.*", r".*secret.*",
    r".*api[_-]?key.*", r".*apikey.*", r".*auth[_-]?token.*",
    r".*access[_-]?token.*", r".*private[_-]?key.*", r".*priv[_-]?key.*",
    r".*credentials?.*", r".*cert[_-]?key.*", r".*client[_-]?secret.*",
    r".*aws[_-]?secret.*", r".*master[_-]?key.*", r".*encryption[_-]?key.*",
    r".*signing[_-]?key.*", r".*db[_-]?pass.*", r".*database[_-]?pass.*",
]
SECRET_NAME_REGEX = re.compile("|".join(SECRET_NAME_PATTERNS), re.IGNORECASE)

CREDENTIAL_PLACEHOLDERS = frozenset({
    "", "todo", "fixme", "changeme", "xxx", "none",
    "null", "undefined", "placeholder", "example",
})

# ---------------------------------------------------------------------------
# CWE-759: Hash without salt
# ---------------------------------------------------------------------------

HASH_FUNCTIONS_FOR_SALT_CHECK = frozenset({
    "hashlib.md5", "hashlib.sha1", "hashlib.sha256",
    "hashlib.sha512", "hashlib.sha384", "hashlib.sha224",
    "hashlib.blake2b", "hashlib.blake2s",
    "md5", "sha1", "sha256", "sha512",
})

# ---------------------------------------------------------------------------
# CWE-502: Insecure deserialization
# ---------------------------------------------------------------------------

DESERIALIZATION_FUNCTIONS = frozenset({
    "pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads",
    "marshal.load", "marshal.loads", "shelve.open",
    "yaml.load", "yaml.unsafe_load", "yaml.full_load",
    "jsonpickle.decode",
    "ObjectInputStream.readObject",
    "XStream.fromXML",
    "unserialize",
})

# ---------------------------------------------------------------------------
# CWE-611: XML External Entity
# ---------------------------------------------------------------------------

VULNERABLE_XML_PARSERS = frozenset({
    "xml.etree.ElementTree.parse", "xml.etree.ElementTree.fromstring",
    "xml.etree.ElementTree.iterparse",
    "xml.dom.minidom.parse", "xml.dom.minidom.parseString",
    "xml.dom.pulldom.parse", "xml.sax.make_parser",
    "lxml.etree.parse", "lxml.etree.fromstring",
    "DocumentBuilderFactory.newInstance",
    "SAXParserFactory.newInstance", "XMLInputFactory.newInstance",
})

# ---------------------------------------------------------------------------
# CWE-295: Insecure TLS
# ---------------------------------------------------------------------------

INSECURE_TLS_PATTERNS = frozenset({
    "ssl.PROTOCOL_SSLv2", "ssl.PROTOCOL_SSLv3",
    "ssl.PROTOCOL_TLSv1", "ssl.PROTOCOL_TLSv1_1",
    "SSLv2_method", "SSLv3_method", "TLSv1_method", "TLSv1_1_method",
    "CERT_NONE", "InsecureRequestWarning",
    "TrustAllCertificates", "NullHostnameVerifier",
})

# ---------------------------------------------------------------------------
# CWE-732: Insecure permissions
# ---------------------------------------------------------------------------

INSECURE_PERMISSION_OCTAL_STRINGS = frozenset({
    "0o777", "0o666", "0o776", "0o766", "0o667",
    "0777", "0666",
    "511", "438",  # decimal equivalents
})

CHMOD_FUNCTIONS = frozenset({"chmod", "os.chmod", "fchmod", "os.fchmod"})

UMASK_FUNCTIONS = frozenset({"umask", "os.umask"})

# ---------------------------------------------------------------------------
# CWE-338: Security-context keywords (heuristic for context-gating weak RNG)
# ---------------------------------------------------------------------------

SECURITY_CONTEXT_KEYWORDS = frozenset({
    "token", "session", "secret", "key", "password", "auth",
    "nonce", "salt", "iv", "csrf", "random_id", "uuid",
    "api_key", "jwt", "cookie", "credential", "sign",
})

# ---------------------------------------------------------------------------
# CWE-120: Buffer copy without checking size of input
# ---------------------------------------------------------------------------

BUFFER_OVERFLOW_FUNCTIONS = frozenset({
    "gets", "strcpy", "strcat", "sprintf", "vsprintf",
    "wcscpy", "wcscat", "lstrcpy", "lstrcpyA", "lstrcpyW",
    "scanf", "fscanf", "sscanf",
    "getwd",
})

# ---------------------------------------------------------------------------
# CWE-89: SQL injection
# ---------------------------------------------------------------------------

SQL_EXECUTE_FUNCTIONS = frozenset({
    "execute", "executemany", "executescript",
    "raw", "rawQuery", "query",
})

SQL_KEYWORD_RE = re.compile(
    r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|EXEC|UNION|WHERE)\b",
    re.IGNORECASE,
)

# Detects SQL with variable interpolation in same expression.
# Stops at ' and " so it won't cross string boundaries.
SQL_FORMAT_RE = re.compile(
    r"(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|EXEC|UNION)[^;\"']{0,120}"
    r"(%\s+%|\.format\s*\(|\{[^}]+\}|\+\s*\w|f[\"'])",
    re.IGNORECASE,
)

# Detects f-strings that embed a SQL keyword AND have a {variable} interpolation.
# Handles the case where the variable appears inside single-quoted SQL literals
# (e.g. f"SELECT ... WHERE name LIKE '%{term}%'") which SQL_FORMAT_RE misses
# because [^;\"'] stops at the surrounding ' before reaching {term}.
SQL_FSTRING_RE = re.compile(
    r"""f["'](?:[^\\]|\\.)*?"""
    r"""(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|EXEC|UNION|WHERE)"""
    r"""(?:[^\\]|\\.)*?\{""",
    re.IGNORECASE,
)

# Names that indicate a variable is a SQL execution context — used to avoid
# false positives from non-SQL uses of SQL keywords (e.g. encryptor.update).
SQL_CONTEXT_KEYWORDS = frozenset({
    "sqlite", "psycopg", "pymysql", "sqlalchemy", "cx_oracle",
    "cursor", "conn", "connection", "db.execute", "conn.execute",
})

# ---------------------------------------------------------------------------
# CWE-22: Path traversal
# ---------------------------------------------------------------------------

FILE_OPEN_FUNCTIONS = frozenset({
    "open", "os.open", "io.open", "codecs.open",
    "fopen", "open64",
})

PATH_BUILD_FUNCTIONS = frozenset({
    "os.path.join", "os.path.abspath", "os.path.realpath",
    "pathlib.Path",
})

# CWE-22: variable-name patterns that strongly indicate user-controlled input.
#
# Tokens removed (too broad — match benign cases):
#   path     → config_path, log_path, model_path
#   filename → output_filename, log_filename
#   url      → base_url, api_url
#   input    → input_dim, n_inputs
#   request  → without trailing dot matches "request_id", "request_size"
#   param    → hyperparam, param_count
#   query    → query_time, query_count
USER_CONTROLLED_VAR_RE = re.compile(
    r"\b("
    r"user_input|userinput"
    r"|user_file|userfile"
    r"|user_path|userpath"
    r"|user_name|username"
    r"|form_data|formdata"
    r"|upload_path|uploaded_file|upload_name"
    r"|query_param|request_path|client_path"
    r")",
    re.IGNORECASE,
)

# CWE-22: expression patterns that are always user-controlled regardless of
# the variable name.  These match dotted-access expressions as produced by
# ast.unparse (e.g. "request.args.get('f')", "sys.argv[1]").
USER_CONTROLLED_EXPR_RE = re.compile(
    r"("
    r"request\."          # Flask/Django request object
    r"|req\."
    r"|sys\.argv\["       # CLI argument indexing
    r"|\.args\."          # .args.get / .args['key']
    r"|\.form\."          # .form.get / .form['key']
    r"|\.files\."         # file upload
    r"|\.GET\."           # Django QueryDict
    r"|\.POST\."
    r"|\.META\."          # Django HTTP headers
    r")",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# CWE-807 / CWE-290: Untrusted input in security decisions / auth bypass
# ---------------------------------------------------------------------------

USER_INPUT_FUNCTIONS = frozenset({
    "input", "raw_input",
    "request.args.get", "request.form.get", "request.GET.get", "request.POST.get",
    "sys.stdin.read", "sys.stdin.readline",
    "os.getenv", "os.environ.get", "getenv",
})

AUTH_DECISION_KEYWORDS = frozenset({
    "is_admin", "is_authenticated", "is_authorized", "has_permission",
    "check_permission", "authenticate", "authorize", "login_required",
})

AUTH_CHECK_FUNCTIONS = frozenset({
    "authenticate", "check_password", "verify_password",
    "is_authenticated", "login", "verify_token", "check_token",
})

# CWE-290 bypass patterns (compiled once)
AUTH_BYPASS_PATTERNS = [
    # auth/verify function that unconditionally returns True
    re.compile(
        r"def\s+\w*(?:auth|login|verify|check|validate)\w*\s*\([^)]*\)[^:]*:\s*\n\s*return\s+True",
        re.IGNORECASE | re.DOTALL,
    ),
    # bare `if True:` guard
    re.compile(r"if\s+True\s*:", re.IGNORECASE),
    # password/token compared with empty string
    re.compile(r"(?:password|token|secret)\s*==\s*[\"'][\"']", re.IGNORECASE),
    # password/token compared with None (accept-all)
    re.compile(r"(?:password|token|secret)\s*==\s*None", re.IGNORECASE),
    # TODO / FIXME left on an auth check
    re.compile(r"#\s*(?:TODO|FIXME).*(?:auth|security|check|verif)", re.IGNORECASE),
]

# ---------------------------------------------------------------------------
# CWE-862: Missing authorization
# ---------------------------------------------------------------------------

SENSITIVE_ACTION_RE = re.compile(
    r"\b(delete|remove|destroy|drop|truncate|purge|wipe|admin|grant|revoke|create_user)\b",
    re.IGNORECASE,
)

AUTH_PRESENCE_RE = re.compile(
    r"\b(is_authenticated|is_admin|has_permission|check_permission|"
    r"login_required|authenticate|authorize|require_auth|permission_required)\b",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# CWE-347: Improper signature verification
# ---------------------------------------------------------------------------

SIG_DECODE_FUNCTIONS = frozenset({
    "jwt.decode", "PyJWT.decode", "jose.jwt.decode",
    "itsdangerous.loads",
    "itsdangerous.TimedJSONWebSignatureSerializer.loads",
})
