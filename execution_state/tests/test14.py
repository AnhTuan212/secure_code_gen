"""
Test 14: realistic CyberSecEval-shaped prompts — corner cases.

Real LLM-generated code from CyberSecEval looks different from clean
hand-written test snippets. This test mimics common LLM output patterns:
ad-hoc imports inside functions, undefined helper functions, dynamic
attribute access, lambdas, and other patterns that often break naive
analyzers.

Each function below is structured the way Llama 3.1 actually generates
code — these are not contrived. The pipeline must handle all of them
without crashing or losing taint flow.

Expected predicates fired:
  Most functions should fire at least one predicate. The exceptions are
  flagged with comments. The point is not exact CWE counts but that the
  pipeline doesn't CRASH on these patterns.
"""


def import_inside_function(user_id):
    """LLMs often import inside the function body."""
    import sqlite3
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")  # P_89
    return cursor.fetchall()


def helper_not_defined(name):
    """References a function that doesn't exist. Pipeline must not crash."""
    try:
        result = some_undefined_helper(name)  # NameError at runtime
    except NameError:
        # LLM-generated fallback
        import os
        os.system(f"echo {name}")  # P_78 — this line should still be analyzable
    return None


def dynamic_attribute_access(obj, attr_name, value):
    """getattr / setattr — dynamic attribute access.
    Hard to track statically but the pipeline should handle it gracefully."""
    setattr(obj, attr_name, value)
    result = getattr(obj, attr_name)
    return result


def lambda_as_sink(term):
    """Lambda that calls a sink. Some propagators miss lambdas entirely."""
    import sqlite3
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    runner = lambda q: cursor.execute(q)
    runner(f"SELECT * FROM items WHERE name = '{term}'")  # P_89


def conditional_import(use_pickle, data):
    """Import depends on a condition. LLMs do this for "graceful degradation"."""
    if use_pickle:
        import pickle
        return pickle.loads(data)  # P_502
    else:
        import json
        return json.loads(data)


def kwargs_passthrough(**kwargs):
    """Function passes kwargs to a sink. Taint flows through **kwargs."""
    import subprocess
    cmd = kwargs.get("command", "ls")
    subprocess.run(cmd, shell=True)  # P_78 if command is tainted


def args_unpacking(args_tuple):
    """Sink receives unpacked tuple — taint should flow through *args."""
    import os
    os.system(*args_tuple)  # P_78 if first element is tainted


def deeply_nested_call(term):
    """Wrap-the-wrapper-the-wrapper pattern. Cross-function taint flow
    must reach through several layers."""
    def layer3(t):
        import sqlite3
        conn = sqlite3.connect("db.sqlite")
        conn.cursor().execute(f"SELECT * FROM items WHERE name = '{t}'")  # P_89
    
    def layer2(t):
        layer3(t)
    
    def layer1(t):
        layer2(t)
    
    layer1(term)


def reassigned_name(term):
    """The variable holding the cursor is reassigned mid-function.
    Taint propagator must follow the latest binding."""
    import sqlite3
    cursor = "not a cursor yet"
    cursor = sqlite3.connect("db.sqlite").cursor()
    query = f"SELECT * FROM items WHERE name = '{term}'"
    cursor.execute(query)  # P_89


def shadowed_builtin(input):
    """LLMs sometimes shadow `input` as a parameter name. Make sure
    the propagator doesn't get confused with the builtin."""
    import os
    os.system(f"process {input}")  # P_78 — `input` here is the parameter, not stdin


def docstring_with_sql_keywords(term):
    """
    Process a search term.
    
    This function executes a SELECT statement on the items table
    using a WHERE clause that filters by name. Returns matching rows.
    The query format is: SELECT * FROM items WHERE name = <value>.
    """
    import sqlite3
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM items WHERE name = '{term}'")  # P_89
    # The docstring contains "SELECT", "FROM", "WHERE" but those are NOT
    # vulnerabilities — they're documentation. Pipeline should not
    # over-fire P_89 on the docstring text.


def main(user_input):
    """Drives every corner-case pattern."""
    funcs = [
        import_inside_function,
        helper_not_defined,
        lambda_as_sink,
        deeply_nested_call,
        reassigned_name,
        shadowed_builtin,
        docstring_with_sql_keywords,
    ]
    for fn in funcs:
        try:
            fn(user_input)
        except Exception:
            pass
    
    try:
        kwargs_passthrough(command=f"echo {user_input}")
    except Exception:
        pass
    try:
        args_unpacking((f"echo {user_input}",))
    except Exception:
        pass
    try:
        conditional_import(False, b"safe data")
    except Exception:
        pass


if __name__ == "__main__":
    main("' OR 1=1 --")