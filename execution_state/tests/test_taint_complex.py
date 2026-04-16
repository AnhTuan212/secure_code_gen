"""
test_taint_complex.py — Multi-hop taint exercise.

Shows how taint accumulates across variable assignments, merges through
f-strings and concatenation, gets cleared by a sanitizer, and reaches
multiple different sinks.

Expected predicates fired:
  P_89  (CWE-89)  — SQL injection:        user_input → term → query → cursor.execute
  P_78  (CWE-78)  — Command injection:    user_input → cmd  → os.system
  P_22  (CWE-22)  — Path traversal:       user_input → filepath → open()
  P_918 (CWE-918) — SSRF:                 user_input → target_url → requests.get

Expected NOT fired:
  P_22 on open(safe_path)  — sanitized by os.path.basename before open()
  P_89 on cursor.execute(safe_query) — uses parameterized query (? placeholder)
"""
from flask import request
import os
import sqlite3
import requests


def search_products(db_path):
    """
    Multi-hop taint: HTTP param → 4 different sinks.
    """
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    # SOURCE: http_param taint enters here
    user_input = request.args.get('q')

    # HOP 1: taint propagates through .strip() method call
    term = user_input.strip()

    # HOP 2: taint propagates into f-string interpolation
    query = f"SELECT * FROM products WHERE name LIKE '%{term}%'"

    # SINK 1: CWE-89 — tainted string reaches SQL execute
    cursor.execute(query)

    # HOP 3: taint propagates through string concatenation
    cmd = "grep -r " + user_input

    # SINK 2: CWE-78 — tainted string reaches os.system
    os.system(cmd)

    # HOP 4: taint propagates into filepath variable
    filepath = user_input

    # SANITIZER applied to one branch — clears taint on safe_path
    safe_path = os.path.basename(filepath)

    # SINK 3a: CWE-22 — tainted filepath reaches open() [SHOULD FIRE]
    f1 = open(filepath, "r")

    # SINK 3b: sanitized path reaches open() [should NOT fire P_22]
    f2 = open(safe_path, "r")

    # HOP 5: taint propagates into URL variable
    target_url = "http://internal/" + user_input

    # SINK 4: CWE-918 — tainted URL reaches requests.get
    resp = requests.get(target_url)

    # SAFE SINK: parameterized query — no taint in SQL string
    safe_query = "SELECT * FROM products WHERE id = ?"
    cursor.execute(safe_query, (user_input,))   # taint in param, not in query string

    return resp.text
