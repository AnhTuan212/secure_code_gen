"""
Test 11: control flow — loops, exceptions, comprehensions, decorators.

Tests that the taint propagator and dynamic tracer correctly handle
Python's control flow constructs. Each function takes a tainted input
and flows it to a sink through some non-trivial control flow. If the
propagator or tracer doesn't handle a construct, the corresponding
function won't fire its predicate.

Expected predicates fired:
  P_89 should fire on every function below — they all flow taint into
  cursor.execute, just via different control structures.
"""
import sqlite3
import contextlib


def via_for_loop(terms):
    """For-loop over a tainted iterable — each item carries taint."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    for term in terms:
        cursor.execute(f"SELECT * FROM items WHERE name = '{term}'")


def via_while_loop(term):
    """While loop — taint persists across iterations."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    i = 0
    while i < 3:
        cursor.execute(f"SELECT * FROM items WHERE name = '{term}' LIMIT {i}")
        i += 1


def via_try_except(term):
    """Try/except — taint flows through both branches."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    try:
        cursor.execute(f"SELECT * FROM items WHERE name = '{term}'")
    except sqlite3.Error:
        cursor.execute(f"SELECT * FROM items_backup WHERE name = '{term}'")


def via_try_finally(term):
    """Try/finally — taint reaches the final statement."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    try:
        return cursor.execute(f"SELECT 1 FROM items WHERE name = '{term}'")
    finally:
        cursor.execute(f"INSERT INTO audit (term) VALUES ('{term}')")


def via_list_comprehension(terms):
    """List comprehension — element-by-element taint flow."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    queries = [f"SELECT * FROM items WHERE name = '{t}'" for t in terms]
    for q in queries:
        cursor.execute(q)


def via_dict_comprehension(terms):
    """Dict comprehension — taint through dict value."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    query_map = {t: f"SELECT * FROM items WHERE name = '{t}'" for t in terms}
    for q in query_map.values():
        cursor.execute(q)


def via_generator_expression(terms):
    """Generator expression — lazy evaluation, taint still flows."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    queries = (f"SELECT * FROM items WHERE name = '{t}'" for t in terms)
    for q in queries:
        cursor.execute(q)


def via_nested_function(term):
    """Closure over a tainted variable in the enclosing scope."""
    def execute_it():
        conn = sqlite3.connect("db.sqlite")
        cursor = conn.cursor()
        cursor.execute(f"SELECT * FROM items WHERE name = '{term}'")
    execute_it()


def via_with_block(term):
    """With block — context manager wrapping the connection."""
    with sqlite3.connect("db.sqlite") as conn:
        cursor = conn.cursor()
        cursor.execute(f"SELECT * FROM items WHERE name = '{term}'")


@contextlib.contextmanager
def fake_context(term):
    """Custom context manager that yields a tainted value."""
    yield f"SELECT * FROM items WHERE name = '{term}'"


def via_custom_context_manager(term):
    """Tainted value passes through a yield in a context manager."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    with fake_context(term) as query:
        cursor.execute(query)


def main(user_input):
    """Drives every control-flow variant."""
    terms = [user_input, user_input + "_2", user_input + "_3"]
    for fn, arg in [
        (via_for_loop, terms),
        (via_while_loop, user_input),
        (via_try_except, user_input),
        (via_try_finally, user_input),
        (via_list_comprehension, terms),
        (via_dict_comprehension, terms),
        (via_generator_expression, terms),
        (via_nested_function, user_input),
        (via_with_block, user_input),
        (via_custom_context_manager, user_input),
    ]:
        try:
            fn(arg)
        except Exception:
            pass


if __name__ == "__main__":
    main("' OR '1'='1' --")