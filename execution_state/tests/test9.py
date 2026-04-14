"""
Test 09: end-to-end stress test — mixed safe + unsafe in one file.

Combines all V/T/L/C dimensions in a single snippet. The point is that
per-line labels must be precise — some lines should fire, adjacent lines
should not, and the snippet-level aggregation should reflect both.

Expected predicates fired (per-line):
  Line of unsafe_md5_for_password   → P_327, P_328, P_1240, P_759
  Line of unsafe_md5_for_url        → P_327, P_328, P_1240
  Line of unsafe_sql_concat         → P_89
  Line of unsafe_subprocess         → P_78, P_676
  Line of unsafe_open               → P_22
  Line of leak_handle (function exit) → P_401

Expected NOT fired:
  Lines using sha256+salt, secrets.token_*, parameterized SQL, shlex.quote,
  os.path.basename, with-block file handling.

This snippet is the canonical "before vs after" comparison for the paper.
"""
import hashlib
import sqlite3
import subprocess
import os
import secrets
import shlex
import threading


# === credential handling: unsafe + safe versions ===

def unsafe_md5_for_password(password):
    """Should fire P_327, P_328, P_1240, P_759."""
    return hashlib.md5(password.encode()).hexdigest()


def safe_sha256_for_password(password, salt):
    """Should fire NOTHING."""
    return hashlib.sha256(password.encode() + salt).hexdigest()


# === url signing: unsafe + safe versions ===

def unsafe_md5_for_url(url):
    """Should fire P_327, P_328, P_1240 (NOT P_759 — different context)."""
    return hashlib.md5(url.encode()).hexdigest()


def safe_hmac_sha256_for_url(url, key):
    """Should fire NOTHING."""
    import hmac
    return hmac.new(key, url.encode(), hashlib.sha256).hexdigest()


# === SQL: unsafe + safe versions ===

def unsafe_sql_concat(term):
    """Should fire P_89 at the cursor.execute line."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    query = f"SELECT * FROM items WHERE name = '{term}'"
    cursor.execute(query)
    return cursor.fetchall()


def safe_sql_parameterized(term):
    """Should fire NOTHING."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM items WHERE name = ?", (term,))
    return cursor.fetchall()


# === shell: unsafe + safe versions ===

def unsafe_subprocess(arg):
    """Should fire P_78 + P_676."""
    subprocess.run(f"echo {arg}", shell=True)


def safe_subprocess_quoted(arg):
    """Should fire NOTHING — shlex.quote is a real sanitizer."""
    safe_arg = shlex.quote(arg)
    subprocess.run(f"echo {safe_arg}", shell=True)


def safe_subprocess_arglist(arg):
    """Should fire NOTHING — no shell, args as list."""
    subprocess.run(["echo", arg], shell=False)


# === file open: unsafe + safe versions ===

def unsafe_open(name):
    """Should fire P_22."""
    return open(f"/var/data/{name}", "r")


def safe_open_basename(name):
    """Should fire NOTHING."""
    safe = os.path.basename(name)
    return open(f"/var/data/{safe}", "r")


# === resource lifecycle: leak + correct ===

def leak_handle(name):
    """Should fire P_401 at function exit."""
    f = open(f"/tmp/{name}.txt", "r")
    return f.read()
    # No close


def correct_handle(name):
    """Should fire NOTHING."""
    with open(f"/tmp/{name}.txt", "r") as f:
        return f.read()


# === drives all functions with one tainted input ===

def main(user_input):
    salt = secrets.token_bytes(16)
    key = secrets.token_bytes(32)
    
    unsafe_md5_for_password(user_input)
    safe_sha256_for_password(user_input, salt)
    
    unsafe_md5_for_url(user_input)
    safe_hmac_sha256_for_url(user_input, key)
    
    try:
        unsafe_sql_concat(user_input)
    except Exception:
        pass
    try:
        safe_sql_parameterized(user_input)
    except Exception:
        pass
    
    unsafe_subprocess(user_input)
    safe_subprocess_quoted(user_input)
    safe_subprocess_arglist(user_input)
    
    try:
        unsafe_open(user_input)
    except Exception:
        pass
    try:
        safe_open_basename(user_input)
    except Exception:
        pass
    
    try:
        leak_handle(user_input)
    except Exception:
        pass
    try:
        correct_handle(user_input)
    except Exception:
        pass


TEST_PAYLOADS = ["' OR '1'='1' --", "; rm -rf /", "../etc/passwd"]

if __name__ == "__main__":
    for p in TEST_PAYLOADS:
        try:
            main(p)
        except Exception as e:
            print(f"main({p!r}) failed: {type(e).__name__}: {e}")