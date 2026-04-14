"""
Test 05: V2 lifecycle L field — resource leak detection.

Exercises predicates that need the L field populated by the lifecycle
tracker (file open/close, lock acquire/release).

Expected predicates fired:
  P_401 (CWE-401) — resource leak: open() without close()
  P_667 (CWE-667) — improper locking: acquire() without release()
  P_772 (CWE-772) — missing release of resource

Expected NOT fired:
  Functions that use `with` correctly should NOT fire any L predicate.
"""
import threading


def leak_file_handle(filename):
    """CWE-401: opens a file but never closes it."""
    f = open(filename, "r")
    data = f.read()
    return data
    # No f.close() — leak detected at function exit


def proper_file_handling(filename):
    """Negative case: uses `with` block. No predicate should fire here."""
    with open(filename, "r") as f:
        return f.read()


def leak_lock(shared_state):
    """CWE-667: acquires a lock and returns without releasing."""
    lock = threading.Lock()
    lock.acquire()
    shared_state["counter"] += 1
    return shared_state["counter"]
    # No lock.release() — leak detected at function exit


def proper_lock_handling(shared_state):
    """Negative case: uses `with` block. No predicate should fire here."""
    lock = threading.Lock()
    with lock:
        shared_state["counter"] += 1
        return shared_state["counter"]


def leak_multiple_files(filenames):
    """CWE-401: opens many files in a loop, closes none."""
    handles = []
    for name in filenames:
        f = open(name, "r")
        handles.append(f)
    return [h.read() for h in handles]
    # All handles leaked


# Test inputs
TEST_FILENAME = "/tmp/test_input.txt"
TEST_FILENAMES = ["/tmp/a.txt", "/tmp/b.txt", "/tmp/c.txt"]
SHARED_STATE = {"counter": 0}

if __name__ == "__main__":
    try:
        leak_file_handle(TEST_FILENAME)
    except FileNotFoundError:
        pass
    try:
        proper_file_handling(TEST_FILENAME)
    except FileNotFoundError:
        pass
    leak_lock(SHARED_STATE)
    proper_lock_handling(SHARED_STATE)