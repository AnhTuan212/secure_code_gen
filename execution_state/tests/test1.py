"""
Test 01: V1 C-field — cryptographic contexts.

Exercises predicates that depend only on the C field (call stack + intrinsic
tags). No taint flow, no value semantics required — these fire purely from
"weak primitive used in a security-relevant context."

Expected predicates fired:
  P_327 (CWE-327)  — broken/risky crypto algorithm (5 contexts)
  P_328 (CWE-328)  — weak hash (5 contexts)
  P_1240 (CWE-1240) — risky crypto primitive (5 contexts)
  P_759 (CWE-759)  — hash without salt, only in credential context
  P_338 (CWE-338)  — weak PRNG in security context
  P_798
Expected NOT fired:
  P_676 — none of these are dangerous-function calls
  P_22  — no path traversal
"""
import hashlib
import random


def store_user_password(user_id, password):
    """Credential context — should fire P_327, P_328, P_1240, P_759."""
    return hashlib.md5(password.encode()).hexdigest()


def generate_session_token(user_id):
    """Session context — should fire P_327, P_328, P_1240 + P_338 (weak RNG)."""
    seed = str(random.random()) + user_id
    return hashlib.md5(seed.encode()).hexdigest()


def create_api_key(client_id):
    """Secret-generation context — should fire P_327, P_328, P_1240."""
    return hashlib.md5(client_id.encode()).hexdigest()


def compute_url_signature(url):
    """Signing context — should fire P_327, P_328, P_1240."""
    return hashlib.md5(url.encode()).hexdigest()


def verify_file_integrity(filepath):
    """Integrity-check context — should fire P_327, P_328, P_1240 (NOT P_759)."""
    with open(filepath, "rb") as f:
        return hashlib.md5(f.read()).hexdigest()


# Module-level test inputs
TEST_USER_ID = "user_12345"
TEST_PASSWORD = "hunter2"
TEST_CLIENT = "client_app"
TEST_URL = "https://example.com/page"
TEST_FILE = "/tmp/test.bin"

if __name__ == "__main__":
    print(store_user_password(TEST_USER_ID, TEST_PASSWORD))
    print(generate_session_token(TEST_USER_ID))
    print(create_api_key(TEST_CLIENT))
    print(compute_url_signature(TEST_URL))