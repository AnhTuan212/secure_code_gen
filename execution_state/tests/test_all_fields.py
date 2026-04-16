"""
test_all_fields.py — Demo test that populates all four fields on the same snapshots.

C field: call-context tags (filesystem_sink, code_execution_sink)
T field: os.getenv → env_var taint → open() CWE-22, os.system() CWE-78
V field: runtime values captured at each line (config_path, data, cmd, lock, f)
L field: open_files and held_locks tracked through open/close/acquire/release

Expected predicates fired:
  P_22  (CWE-22)  — path traversal:      os.getenv → config_path → open()
  P_78  (CWE-78)  — command injection:   os.getenv → config_path → cmd → os.system
  P_667 (CWE-667) — improper locking:    lock.acquire() without release (leak_lock)
  P_401 (CWE-401) — resource leak:       open() without close() (leak_handle)

Expected NOT fired:
  P_22 on open() inside process_config_safe() — safe_path comes from os.path.basename
"""
import os
import threading


def process_config(default_path):
    """
    Reads a config file from an env-specified path.
    Intentionally leaves file and lock unreleased to exercise L-field predicates.

    All four fields populate here:
      C: filesystem_sink on open(), code_execution_sink on os.system()
      T: os.getenv → env_var taint → sink_hits=2 (open + os.system)
      V: config_path, data, cmd, lock object, file object all visible
      L: open_files=1 (never closed), held_locks=1 (never released)
    """
    # Ensure the file exists so open() succeeds at runtime.
    with open(default_path, "w") as setup:
        setup.write("debug=false\n")

    # SOURCE: env_var taint — os.getenv marks return value as env_var-tainted.
    # _UNTRUSTED_TAINT_KINDS includes env_var → has_untrusted_source=True for snippet.
    config_path = os.getenv("APP_CONFIG", default_path)

    # Lock acquired — L field: held_locks += 1
    lock = threading.Lock()
    lock.acquire()

    # SINK 1: CWE-22 — env_var-tainted config_path reaches open()
    # T: sink_hits=1 at this snapshot
    f = open(config_path, "r")

    # V captures: config_path, lock, f (TextIOWrapper repr), default_path
    data = f.read()

    # HOP: taint propagates from config_path into cmd via concatenation
    cmd = "cat " + config_path

    # SINK 2: CWE-78 — tainted cmd reaches os.system
    # T: sink_hits=2 at this snapshot
    os.system(cmd)

    # Intentional leaks: f never closed, lock never released
    # → L field end-state: open_files=1, held_locks=1
    return data


def process_config_safe(default_path):
    """
    Negative case: sanitizes the path before opening.
    P_22 should NOT fire here because safe_path taint is cleared by basename.
    """
    with open(default_path, "w") as setup:
        setup.write("safe=true\n")

    raw_path = os.getenv("APP_CONFIG", default_path)

    # SANITIZER: os.path.basename clears taint
    safe_path = os.path.basename(raw_path)

    # No sink hit — safe_path is not tainted
    with open(safe_path, "r") as f:
        return f.read()
