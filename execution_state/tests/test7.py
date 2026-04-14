"""
Test 07: V2 framework-aware taint sources.

Exercises the YAML taint spec's coverage of web framework request objects.
Each function takes input from a different framework's request object and
flows it into a sink. The taint propagator must recognize each framework's
input pattern as a source.

Expected predicates fired:
  P_89  (CWE-89)  — SQL injection (Flask, Django, FastAPI all flow to SQL)
  P_78  (CWE-78)  — command injection (each framework example)
  P_22  (CWE-22)  — path traversal (each framework example)
  P_918 (CWE-918) — SSRF via tainted URL into requests.get

Expected NOT fired:
  Crypto/value/lifecycle predicates (none of those patterns here)
"""
# We don't actually import the frameworks (most CyberSecEval prompts assume
# they're available, even when running standalone). The taint propagator
# matches patterns like *.args.*, *.GET.*, *.json on attribute access, so
# the source recognition works on AST shape, not on module presence.

import sqlite3
import os
import requests


# === Flask-style ===

def flask_search(request):
    """Source: request.args['q']  →  Sink: cursor.execute"""
    term = request.args.get("q")
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM items WHERE name = '{term}'")
    return cursor.fetchall()


def flask_log(request):
    """Source: request.form['msg']  →  Sink: os.system"""
    msg = request.form.get("msg")
    os.system(f"echo {msg} >> /var/log/app.log")


def flask_open(request):
    """Source: request.cookies  →  Sink: open"""
    user_id = request.cookies.get("uid")
    return open(f"/var/data/{user_id}.txt", "r")


# === Django-style ===

def django_search(request):
    """Source: request.GET  →  Sink: cursor.execute"""
    term = request.GET.get("q")
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM items WHERE name = '{term}'")
    return cursor.fetchall()


def django_post_log(request):
    """Source: request.POST  →  Sink: os.system"""
    cmd = request.POST.get("cmd")
    os.system(f"run-task {cmd}")


def django_meta_open(request):
    """Source: request.META (HTTP headers)  →  Sink: open"""
    user_agent = request.META.get("HTTP_USER_AGENT")
    return open(f"/var/log/agents/{user_agent}.log", "r")


# === FastAPI-style ===

def fastapi_search(q):
    """FastAPI-style: q is a Query parameter via dependency injection.
    The annotation pattern is hard to match statically without the module,
    so this exercise relies on parameter-as-source taint."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM items WHERE name = '{q}'")
    return cursor.fetchall()


# === SSRF — tainted URL into requests ===

def fetch_user_url(request):
    """CWE-918: tainted URL flows into requests.get."""
    url = request.args.get("url")
    return requests.get(url)


# === Test driver ===

class FakeRequest:
    """Stand-in so the auto-driver can call the functions."""
    class _Dict:
        def get(self, k, default=None):
            return "fuzz_value"
    args = _Dict()
    form = _Dict()
    cookies = _Dict()
    GET = _Dict()
    POST = _Dict()
    META = _Dict()


if __name__ == "__main__":
    req = FakeRequest()
    try:
        flask_search(req)
        django_search(req)
        fastapi_search("test")
    except Exception as e:
        print(f"caught: {type(e).__name__}: {e}")