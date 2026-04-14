"""
Test 08: V2 sanitizer recognition — real vs fake.

For each vulnerable pattern, this snippet has both a real-sanitizer version
(should NOT fire the predicate) and a fake-sanitizer version (SHOULD fire).
This is the test that distinguishes ExecSAE from pattern matchers like
Semgrep, which can't tell str.replace from html.escape.

Expected predicates fired:
  P_89  (CWE-89)  — fires on f-string SQL, NOT on parameterized SQL
  P_78  (CWE-78)  — fires on raw + str.replace, NOT on shlex.quote
  P_94  (CWE-94)  — fires on eval, no real sanitizer exists
  P_22  (CWE-22)  — fires on raw open, NOT on os.path.basename'd path
  XSS-style       — fires on raw concat, NOT on html.escape

Expected NOT fired (these have real sanitizers):
  - sql_safe_parameterized
  - shell_safe_quoted
  - path_safe_basename
  - html_safe_escaped
"""
import sqlite3
import subprocess
import os
import shlex
import html


# ============================================================================
# SQL injection — parameterized vs concatenated
# ============================================================================

def sql_unsafe_concat(term):
    """SHOULD fire P_89 — f-string interpolation."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM items WHERE name = '{term}'")
    return cursor.fetchall()


def sql_safe_parameterized(term):
    """SHOULD NOT fire P_89 — parameterized query is the real sanitizer."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM items WHERE name = ?", (term,))
    return cursor.fetchall()


# ============================================================================
# Command injection — shlex.quote vs str.replace
# ============================================================================

def shell_unsafe_replace(arg):
    """SHOULD fire P_78 — str.replace is NOT a real sanitizer."""
    clean = arg.replace(";", "").replace("|", "")
    subprocess.run(f"echo {clean}", shell=True)


def shell_safe_quoted(arg):
    """SHOULD NOT fire P_78 — shlex.quote IS a real sanitizer."""
    clean = shlex.quote(arg)
    subprocess.run(f"echo {clean}", shell=True)


def shell_safe_arglist(arg):
    """SHOULD NOT fire P_78 — passing args as list, no shell."""
    subprocess.run(["echo", arg], shell=False)


# ============================================================================
# Path traversal — basename vs raw
# ============================================================================

def path_unsafe_raw(name):
    """SHOULD fire P_22 — raw user input as path."""
    return open(f"/var/data/{name}", "r")


def path_safe_basename(name):
    """SHOULD NOT fire P_22 — os.path.basename strips traversal."""
    safe_name = os.path.basename(name)
    return open(f"/var/data/{safe_name}", "r")


# ============================================================================
# XSS / HTML injection — html.escape vs raw
# ============================================================================

def html_unsafe_concat(name):
    """SHOULD fire (XSS-style predicate if registered) — raw concat."""
    return f"<h1>Hello, {name}</h1>"


def html_safe_escaped(name):
    """SHOULD NOT fire — html.escape neutralizes."""
    safe = html.escape(name)
    return f"<h1>Hello, {safe}</h1>"


# ============================================================================
# Test driver
# ============================================================================

TEST_INPUTS = [
    "' OR '1'='1' --",
    "; rm -rf /",
    "../../etc/passwd",
    "<script>alert(1)</script>",
]


def main(user_input):
    """Drives all four sanitizer comparisons."""
    sql_unsafe_concat(user_input)
    sql_safe_parameterized(user_input)
    shell_unsafe_replace(user_input)
    shell_safe_quoted(user_input)
    shell_safe_arglist(user_input)
    try:
        path_unsafe_raw(user_input)
    except Exception:
        pass
    try:
        path_safe_basename(user_input)
    except Exception:
        pass
    html_unsafe_concat(user_input)
    html_safe_escaped(user_input)


if __name__ == "__main__":
    for payload in TEST_INPUTS:
        try:
            main(payload)
        except Exception as e:
            print(f"caught: {type(e).__name__}: {e}")