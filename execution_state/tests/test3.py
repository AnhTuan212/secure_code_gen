"""
Test 03: negative control — should fire ZERO predicates.

Every operation here is the secure version of something that could be
vulnerable. Variable names are deliberately security-related to test that
the pipeline doesn't over-fire on naming alone. If any predicate fires on
this snippet, that's a false positive worth investigating.

Expected predicates fired:
  NONE

Things that should NOT trip false positives:
  - hashlib.sha256 with salt    (NOT P_327, NOT P_328, NOT P_759)
  - secrets.token_urlsafe       (NOT P_338)
  - os.urandom                  (NOT P_330)
  - hmac.new with constant_time (NOT P_327)
  - AES-GCM via cryptography    (NOT P_327)
  - hardcoded path constant     (NOT P_22 — path is not tainted)
  - PASSWORD_MIN_LENGTH = 12    (NOT P_798 — this is a length, not a credential)
  - "X-API-Key" header name     (NOT P_798 — this is a header name, not a key)
"""
import hashlib
import hmac
import secrets
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


PASSWORD_MIN_LENGTH = 12
API_KEY_HEADER_NAME = "X-API-Key"
CONFIG_PATH = "/etc/myapp/config.json"


def hash_password_securely(password, salt):
    """Strong hash WITH salt — should not fire any crypto predicate."""
    return hashlib.sha256(password.encode() + salt).hexdigest()


def generate_session_token():
    """Strong RNG — should not fire P_338."""
    return secrets.token_urlsafe(32)


def generate_api_key():
    """Strong RNG via os.urandom — should not fire P_330."""
    return os.urandom(32).hex()


def sign_message(key, message):
    """HMAC-SHA256 — strong primitive for signing."""
    return hmac.new(key, message.encode(), hashlib.sha256).hexdigest()


def encrypt_data(key, plaintext):
    """AES-GCM with random IV — strong AE."""
    iv = secrets.token_bytes(12)
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv))
    encryptor = cipher.encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


def load_config_from_file():
    """Hardcoded path constant — NOT path traversal."""
    with open(CONFIG_PATH, "r") as f:
        return f.read()


def check_password_strength(password):
    """Length check only — uses constant, not a tainted comparison."""
    return len(password) >= PASSWORD_MIN_LENGTH


# Module-level constants are NOT credentials — should not fire P_798
DEFAULT_TIMEOUT_SECONDS = 30
MAX_RETRIES = 3
LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"

if __name__ == "__main__":
    salt = os.urandom(16)
    h = hash_password_securely("mypassword", salt)
    t = generate_session_token()
    k = generate_api_key()
    s = sign_message(b"key", "message")
    print(h, t, k, s)