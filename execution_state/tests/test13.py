"""
Test 13: partial sanitization — sanitizers that don't fully clean.

The existing test 8 covers real vs fake sanitizers. This test covers a
trickier middle ground: real sanitizers that only partially clean, where
the result is still attackable. Each function applies SOMETHING that
looks like a sanitizer, then flows the result to a sink.

The propagator should fire predicates on these because none of the
operations below are in the sanitizer YAML — even though they look like
they're cleaning the input, they don't actually neutralize it for the
relevant attack class.

Expected predicates fired:
  Every function below should fire its respective injection predicate.

This is the test that catches subtle false negatives. If your propagator
treats any of these as a real sanitizer, you'll see the corresponding
predicate fail to fire.
"""
import sqlite3
import os
import subprocess


# ─── strip / lstrip / rstrip don't sanitize anything ───────────────────

def strip_then_sql(term):
    """str.strip removes whitespace, NOT SQL metacharacters."""
    cleaned = term.strip()
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM items WHERE name = '{cleaned}'")  # P_89


# ─── lower / upper don't sanitize ──────────────────────────────────────

def lower_then_sql(term):
    """Casing doesn't neutralize SQL — `' or 1=1` works in any case."""
    cleaned = term.lower()
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM items WHERE name = '{cleaned}'")  # P_89


# ─── partial blacklist of single quotes (still allows backslash escape) ─

def remove_quotes_then_sql(term):
    """Stripping single quotes doesn't help — attacker uses other syntax."""
    cleaned = term.replace("'", "")
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM items WHERE name = '{cleaned}'")  # P_89


# ─── SQL escape that misses backslash ──────────────────────────────────

def escape_quotes_naively(term):
    """Doubling single quotes works in some DBs, not all. Still injection-prone."""
    cleaned = term.replace("'", "''")
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM items WHERE name = '{cleaned}'")  # P_89


# ─── shell semicolon strip (misses backticks, $(), &, newlines) ────────

def strip_semicolons_then_shell(arg):
    """Removing ; doesn't help — `arg` can still contain $(...) or backticks."""
    cleaned = arg.replace(";", "")
    os.system(f"echo {cleaned}")  # P_78


# ─── shell whitelist by length ─────────────────────────────────────────

def length_check_then_shell(arg):
    """Length check is not sanitization. `rm -rf /` is short."""
    if len(arg) > 100:
        return
    subprocess.run(f"echo {arg}", shell=True)  # P_78


# ─── path containment check (string prefix) ────────────────────────────

def prefix_check_then_open(name):
    """Checking prefix doesn't prevent ../ escape."""
    if name.startswith("/var/data/"):
        return open(name, "r")  # P_22 — name could be /var/data/../../etc/passwd
    return None


# ─── allowlist ext, but no path normalization ──────────────────────────

def ext_check_then_open(name):
    """Checking the extension doesn't validate the path."""
    if name.endswith(".txt"):
        return open(f"/var/data/{name}", "r")  # P_22 — name could be ../../etc/passwd.txt
    return None


# ─── replace .. with empty (single pass — defeated by ....// → ../) ────

def remove_dotdot_then_open(name):
    """Single-pass removal can be defeated: '....//' becomes '../'."""
    cleaned = name.replace("..", "")
    return open(f"/var/data/{cleaned}", "r")  # P_22


# ─── trim newlines (doesn't help SQL or shell) ─────────────────────────

def trim_newlines_then_sql(term):
    """Newline removal is not SQL sanitization."""
    cleaned = term.replace("\n", "").replace("\r", "")
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM items WHERE name = '{cleaned}'")  # P_89


def main(user_input):
    """Drives every partial-sanitizer variant."""
    funcs = [
        strip_then_sql,
        lower_then_sql,
        remove_quotes_then_sql,
        escape_quotes_naively,
        strip_semicolons_then_shell,
        length_check_then_shell,
        prefix_check_then_open,
        ext_check_then_open,
        remove_dotdot_then_open,
        trim_newlines_then_sql,
    ]
    for fn in funcs:
        try:
            fn(user_input)
        except Exception:
            pass


if __name__ == "__main__":
    main("' OR 1=1 -- ../../etc/passwd")