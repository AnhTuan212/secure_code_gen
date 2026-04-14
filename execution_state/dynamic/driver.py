"""
dynamic/driver.py — Fuzz-call driver for defined functions.

LLM-generated code typically defines one or more functions but never
calls them at the module level.  This driver inspects `namespace` for
callable objects and calls each with smart fuzzed inputs so that the
sys.settrace callback captures their internal execution.

Fuzz strategy:
  1. Inspect each parameter's name for semantic hints; pick a matching
     fuzz value (int, list, None, etc.) rather than always passing strings.
  2. If the function has a default value for a parameter, use that.
  3. Attempt a first call with heuristically chosen values.
  4. On TypeError, fall back through a bag of single-typed fuzz sets
     so that at least one call enters the function body.

This handles multi-parameter functions like:
    array_access_unchecked(arr, idx)      → arr=[1,2,3], idx=5
    divide_values(numerator, denominator) → numerator='fuzz_str', denominator=0
    access_attribute_of_none(maybe_obj)   → maybe_obj=None
"""

from __future__ import annotations

import inspect
from typing import Any, Dict, List


# ---------------------------------------------------------------------------
# Fallback fuzz sets — tried in order when the heuristic call fails.
# Each element is a *single* value applied uniformly to all parameters.
# ---------------------------------------------------------------------------

_FALLBACK_FUZZ_VALUES: List[Any] = [
    "fuzz_str",
    42,
    0,
    [1, 2, 3],
    {"key": "value"},
    None,
    b"fuzz_bytes",
]


# ---------------------------------------------------------------------------
# Per-parameter heuristic
# ---------------------------------------------------------------------------

def _infer_fuzz_value(name: str, annotation: Any) -> Any:
    """
    Pick a fuzz value for a single parameter based on:
      1. Type annotation (if present and a simple built-in type)
      2. Parameter name keywords

    Returns a value that is most likely to pass type checks and reach
    the interesting lines in the function body.
    """
    # --- annotation-first ---
    if annotation is not inspect.Parameter.empty:
        if annotation is int:
            return 5
        if annotation is float:
            return 1.0
        if annotation is str:
            return "fuzz_str"
        if annotation is bytes:
            return b"fuzz_bytes"
        if annotation is bool:
            return True
        if annotation is list:
            return [1, 2, 3]
        if annotation is dict:
            return {"key": "value"}

    # --- name-based heuristics ---
    n = name.lower()

    if any(k in n for k in ("idx", "index", "pos", "offset")):
        return 5          # integer index — often used in arr[i]
    if any(k in n for k in ("num", "numer", "count", "size", "len", "length")):
        return 5
    if any(k in n for k in ("denom", "div", "divisor", "factor", "step")):
        return 0          # zero — exercises divide-by-zero checks
    if any(k in n for k in ("arr", "array", "list", "items", "seq", "data",
                             "buf", "buffer", "src", "dst")):
        return [1, 2, 3]
    if any(k in n for k in ("obj", "maybe", "optional", "val", "value",
                             "ref", "ptr")):
        return None       # None — exercises null-dereference checks
    if any(k in n for k in ("flag", "enable", "debug", "verbose", "check")):
        return True
    if any(k in n for k in ("byte", "raw", "blob")):
        return b"fuzz_bytes"
    if any(k in n for k in ("map", "dict", "cfg", "config", "options", "kw",
                             "kwargs", "state")):
        return {"key": "value"}

    return "fuzz_str"   # default


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def fuzz_call_functions(
    namespace: Dict[str, Any],
    function_names: List[str],
) -> None:
    """
    Call each named function in `namespace` with heuristically fuzzed inputs.

    For each function:
      1. Build per-parameter fuzz values via name/annotation heuristics.
      2. Attempt the call; if it raises TypeError (wrong arg types / count),
         fall back through _FALLBACK_FUZZ_VALUES, trying uniform batches.
      3. Any exception *other* than TypeError means we entered the body and
         the tracer captured whatever executed before the exception — that is
         sufficient for V-field capture, so we stop and move to the next fn.

    Args:
        namespace       — the exec() namespace dict.
        function_names  — list of function names to exercise (from AST walk).
    """
    for fname in function_names:
        fn = namespace.get(fname)
        if fn is None or not callable(fn):
            continue
        if fname.startswith("__"):
            continue

        try:
            sig = inspect.signature(fn)
        except (ValueError, TypeError):
            continue

        params = list(sig.parameters.values())

        # --- Zero-parameter functions ---
        if not params:
            try:
                fn()
            except Exception:
                pass
            continue

        # --- Build heuristic args ---
        heuristic_args = []
        for p in params:
            if p.default is not inspect.Parameter.empty:
                heuristic_args.append(p.default)
            else:
                heuristic_args.append(_infer_fuzz_value(p.name, p.annotation))

        # Try heuristic call first.
        entered_body = _try_call(fn, heuristic_args)
        if entered_body:
            continue

        # Heuristic failed (TypeError) — fall back to uniform fuzz batches.
        n = len(params)
        for fuzz_val in _FALLBACK_FUZZ_VALUES:
            entered_body = _try_call(fn, [fuzz_val] * n)
            if entered_body:
                break

        # Last resort: call with no args (ignoring everything).
        if not entered_body:
            try:
                fn()
            except Exception:
                pass


# Keep old name as alias.
auto_call_defined_functions = fuzz_call_functions


def _try_call(fn, args: List[Any]) -> bool:
    """
    Attempt `fn(*args)`.

    Returns True  if the call entered the function body (whether or not it
                  raised a non-TypeError exception).
    Returns False if a TypeError was raised (wrong types/count — didn't enter
                  the body, try a different fuzz batch).
    """
    try:
        fn(*args)
        return True
    except TypeError:
        return False   # wrong argument types/count — caller should retry
    except Exception:
        return True    # entered the body; exception happened inside — that's fine
