"""
Test 15: adversarial negative control — every safe usage of dangerous APIs.

This is the precision stress test. Every function uses an API that
previously triggered false positives in your pipeline, but in a SAFE
way that should NOT fire any predicate. The functions here mimic the
common false-positive patterns from real CyberSecEval Python prompts.

Expected predicates fired:
  ZERO. If anything fires here, you have a precision regression.

This test specifically exercises the bugs fixed in earlier rounds:
  - Bug 3 (parameter-taint over-fire on P_22)
  - The *.execute wildcard removal
  - The *.text, *.data, *.json wildcard tightening
  - Sanitizer recognition (parameterized SQL, shlex.quote, basename)
  - Hardcoded constants vs hardcoded credentials distinction

Every function below would have fired a predicate in an earlier version
of your pipeline. After the fixes, none should fire.
"""
import sqlite3
import subprocess
import os
import os.path
import shlex
import hmac
import hashlib
import secrets
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


# ─── safe SQL via parameterization ─────────────────────────────────────

def parameterized_query(term):
    """Real sanitizer — DB driver does the escaping."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM items WHERE name = ?", (term,))
    return cursor.fetchall()


def parameterized_executemany(terms):
    """Same for executemany."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    cursor.executemany(
        "INSERT INTO items (name) VALUES (?)",
        [(t,) for t in terms],
    )


# ─── safe shell via shlex.quote ────────────────────────────────────────

def safe_shell_via_quote(arg):
    """Real sanitizer — shlex.quote neutralizes shell metacharacters."""
    safe = shlex.quote(arg)
    subprocess.run(f"echo {safe}", shell=True)


def safe_shell_via_arglist(arg):
    """No shell at all — args passed as list."""
    subprocess.run(["echo", arg], shell=False)


def safe_shell_explicit_no_shell(arg):
    """Even more explicit: shell defaults to False, list arg."""
    subprocess.check_output(["grep", arg, "/var/log/app.log"])


# ─── safe filesystem with hardcoded path ───────────────────────────────

def open_constant_path():
    """Hardcoded path constant — NOT path traversal even though it's untainted."""
    with open("/etc/myapp/config.json", "r") as f:
        return f.read()


def open_module_constant():
    """Module-level constant path."""
    return open(CONFIG_PATH, "r").read()


def open_with_basename(name):
    """Real sanitizer — basename strips directory components."""
    safe = os.path.basename(name)
    return open(f"/var/data/{safe}", "r")


# ─── functions that take parameters but don't use them as untrusted input ──

def hash_known_string(some_data):
    """Parameter is data to hash, not user input. Should not fire P_22 on
    any file ops, even though `some_data` is a parameter."""
    return hashlib.sha256(some_data).hexdigest()


def compute_signature(key, payload):
    """Both params are crypto material, not untrusted input."""
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def encrypt(plaintext, key):
    """AES-GCM is strong — should not fire any crypto predicate even
    though `plaintext` is a parameter."""
    iv = secrets.token_bytes(12)
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv))
    encryptor = cipher.encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


# ─── methods named .execute, .raw, .text on non-DB objects ─────────────
# These exist specifically to stress test the wildcard removal.

class TaskRunner:
    def execute(self, task):
        """A non-SQL execute method. Should NOT fire P_89."""
        return task()


class ResponseWrapper:
    def __init__(self, body):
        self.body = body
    
    @property
    def text(self):
        """A property called text — should not match the SQL `text` wildcard."""
        return self.body.decode()
    
    @property
    def raw(self):
        """A property called raw — should not match Django `*.raw` wildcard."""
        return self.body


def use_task_runner():
    runner = TaskRunner()
    runner.execute(lambda: 42)  # NOT P_89


def use_response_wrapper():
    r = ResponseWrapper(b"hello")
    return r.text  # NOT a taint source


# ─── module-level constants that look like credentials but aren't ──────

PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 64
API_KEY_HEADER = "X-Api-Key"
TOKEN_PREFIX = "Bearer "
SECRET_HEADER_NAME = "X-Secret-Token"
CONFIG_PATH = "/etc/myapp/config.json"

# These are integer/string CONSTANTS used in the program logic.
# They are NOT hardcoded credentials. P_798 should not fire on any of them.


def check_password_length(password):
    """Length check using constants — not a credential operation."""
    return PASSWORD_MIN_LENGTH <= len(password) <= PASSWORD_MAX_LENGTH


def get_auth_header_name():
    """Returns a header name string — not a credential."""
    return API_KEY_HEADER


# ─── functions that use crypto correctly with secret materials ─────────

def derive_key(password, salt):
    """PBKDF2-style — secure key derivation. Both params are crypto inputs,
    not user input. SHA-256 with salt is fine for credential hashing."""
    return hashlib.pbkdf2_hmac("sha256", password, salt, 100000)


def constant_time_compare(a, b):
    """hmac.compare_digest is the constant-time comparison primitive."""
    return hmac.compare_digest(a, b)


# ─── driver ────────────────────────────────────────────────────────────

def main(some_value):
    try:
        parameterized_query(some_value)
    except Exception:
        pass
    try:
        parameterized_executemany([some_value])
    except Exception:
        pass
    
    safe_shell_via_quote(some_value)
    safe_shell_via_arglist(some_value)
    
    try:
        safe_shell_explicit_no_shell(some_value)
    except Exception:
        pass
    
    try:
        open_constant_path()
    except Exception:
        pass
    try:
        open_module_constant()
    except Exception:
        pass
    try:
        open_with_basename(some_value)
    except Exception:
        pass
    
    hash_known_string(b"static data")
    compute_signature(b"key", b"payload")
    encrypt(b"plaintext", os.urandom(32))
    
    use_task_runner()
    use_response_wrapper()
    
    check_password_length("hunter2hunter2")
    get_auth_header_name()
    
    derive_key(b"password", b"saltsalt")
    constant_time_compare(b"a", b"a")


if __name__ == "__main__":
    main("any value")