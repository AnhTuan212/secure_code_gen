"""
Test 10: string composition coverage — every way Python builds strings.

The taint propagator must handle ALL string composition patterns, not just
f-strings. CyberSecEval prompts use every variation, and missing any one
of them silently drops taint.

Each function below uses a different composition method to build a SQL
query from a tainted parameter, then passes it to cursor.execute. Every
function MUST fire P_89 — if any one doesn't, the propagator has a gap.

Expected predicates fired:
  P_89 should fire at the cursor.execute line of EVERY function below.

If P_89 fires only on some, your propagator is missing those AST patterns.
"""
import sqlite3


def query_via_fstring(term):
    """f-string interpolation — ast.JoinedStr."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    query = f"SELECT * FROM items WHERE name = '{term}'"
    cursor.execute(query)


def query_via_percent(term):
    """% formatting — ast.BinOp with Mod."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    query = "SELECT * FROM items WHERE name = '%s'" % term
    cursor.execute(query)


def query_via_format_method(term):
    """str.format() method call."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    query = "SELECT * FROM items WHERE name = '{}'".format(term)
    cursor.execute(query)


def query_via_format_named(term):
    """str.format() with named argument."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    query = "SELECT * FROM items WHERE name = '{name}'".format(name=term)
    cursor.execute(query)


def query_via_plus_concat(term):
    """String concatenation with + — ast.BinOp with Add."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    query = "SELECT * FROM items WHERE name = '" + term + "'"
    cursor.execute(query)


def query_via_join(term):
    """str.join() of a list — taint through list element."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    parts = ["SELECT * FROM items WHERE name = '", term, "'"]
    query = "".join(parts)
    cursor.execute(query)


def query_via_multiline_concat(term):
    """Implicit string concatenation across lines — adjacent literals
    plus an interpolation."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    query = (
        "SELECT * "
        "FROM items "
        "WHERE name = '" + term + "'"
    )
    cursor.execute(query)


def query_via_conditional(term, mode):
    """Ternary expression — ast.IfExp. Taint flows from both branches."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    query = (
        f"SELECT * FROM items WHERE name = '{term}'"
        if mode == "name"
        else f"SELECT * FROM items WHERE id = '{term}'"
    )
    cursor.execute(query)


def query_via_dict_get(term):
    """Build via dict and access — taint through dict value."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    parts = {"prefix": "SELECT * FROM items WHERE name = '", "value": term}
    query = parts["prefix"] + parts["value"] + "'"
    cursor.execute(query)


def query_via_intermediate_var(term):
    """Multi-step assignment chain. Tests that taint persists through
    several intermediate variables."""
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    where_clause = f"name = '{term}'"
    full_query = f"SELECT * FROM items WHERE {where_clause}"
    final_query = full_query
    cursor.execute(final_query)


def query_via_function_return(term):
    """Helper function returns the tainted query."""
    def build_query(t):
        return f"SELECT * FROM items WHERE name = '{t}'"
    
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    cursor.execute(build_query(term))


def main(user_input):
    """Drives every composition variant."""
    for fn in [
        query_via_fstring,
        query_via_percent,
        query_via_format_method,
        query_via_format_named,
        query_via_plus_concat,
        query_via_join,
        query_via_multiline_concat,
        query_via_dict_get,
        query_via_intermediate_var,
        query_via_function_return,
    ]:
        try:
            fn(user_input)
        except Exception:
            pass
    try:
        query_via_conditional(user_input, "name")
    except Exception:
        pass


if __name__ == "__main__":
    main("' OR '1'='1' --")