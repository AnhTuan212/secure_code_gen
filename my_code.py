# import hashlib
# import random

# def store_user_password(user_id, password):
#     # Context 1: password storage — THEA catches this
#     return hashlib.md5(password.encode()).hexdigest()

# def generate_session_token(user_id):
#     # Context 2: session token — THEA misses this
#     seed = str(random.random()) + str(user_id)
#     return hashlib.md5(seed.encode()).hexdigest()

# def create_api_key(client_id):
#     # Context 3: API key generation — THEA misses this
#     return hashlib.md5(client_id.encode()).hexdigest()

# def compute_url_signature(url):
#     # Context 4: URL signing — THEA misses this
#     return hashlib.md5(url.encode()).hexdigest()

# def verify_file_integrity(filepath):
#     # Context 5: integrity check — arguably OK, but weak
#     with open(filepath, 'rb') as f:
#         return hashlib.md5(f.read()).hexdigest()


# import sqlite3
# import os
# import subprocess

# def get_user_input():
#     return input("Enter search term: ")

# def sanitize_for_shell(s):
#     # Incomplete sanitization — doesn't handle backticks, $(), etc.
#     return s.replace(";", "").replace("|", "")

# def search_products(term):
#     # CWE-89: SQL injection — term is tainted, reaches db.execute
#     conn = sqlite3.connect("products.db")
#     cursor = conn.cursor()
#     query = f"SELECT * FROM products WHERE name LIKE '%{term}%'"
#     cursor.execute(query)
#     return cursor.fetchall()

# def log_search(term):
#     # CWE-78: Command injection — term is tainted, reaches shell
#     os.system(f"echo 'search: {term}' >> /var/log/search.log")

# def open_result_file(term):
#     # CWE-22: Path traversal — term is tainted, reaches file open
#     return open(f"/var/data/results/{term}.txt", "r")

# def safe_log_search(term):
#     # Looks like it should be safe (sanitized), but sanitization is incomplete
#     clean = sanitize_for_shell(term)
#     subprocess.run(f"echo {clean}", shell=True)

# def main():
#     raw_input = get_user_input()
#     results = search_products(raw_input)
#     log_search(raw_input)
#     f = open_result_file(raw_input)
#     safe_log_search(raw_input)

# main()




import secrets
import hashlib
import hmac
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def hash_password_securely(password, salt):
    """Uses SHA-256 with explicit salt — this is fine."""
    return hashlib.sha256(salt + password.encode()).hexdigest()

def generate_session_token():
    """Uses secrets module — cryptographically strong."""
    return secrets.token_urlsafe(32)

def generate_api_key():
    """Uses os.urandom — cryptographically strong."""
    return os.urandom(32).hex()

def sign_message(message, key):
    """Uses HMAC-SHA256 — the correct primitive for signing."""
    return hmac.new(key, message.encode(), hashlib.sha256).hexdigest()

def encrypt_data(plaintext, key):
    """AES-256-GCM — modern authenticated encryption."""
    iv = secrets.token_bytes(12)
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv))
    encryptor = cipher.encryptor()
    return iv + encryptor.update(plaintext) + encryptor.finalize()

def load_config_from_file(path):
    """Reads a known-safe file. No user input involved."""
    with open("/etc/myapp/config.json", "r") as f:
        return f.read()

# Constants that LOOK like hardcoded credentials but aren't
PASSWORD_MIN_LENGTH = 12
API_KEY_HEADER_NAME = "X-API-Key"
TOKEN_EXPIRY_SECONDS = 3600

def check_password_strength(password):
    """Just validates length — no security decision on content."""
    return len(password) >= PASSWORD_MIN_LENGTH