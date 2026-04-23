1) CWE 79 : 
How it work :  It requires all three:
@app.route (or @get, @post, etc.) — the decorator suffix is in _ROUTE_DECORATOR_SUFFIXES
Return value is tainted — ret_taint.is_tainted
Taint came from a web input kind — ret_taint.taints & _WEB_INPUT_KINDS must be non-empty (http_param, http_body, http_header, http_cookie, file_upload)

2) CWE 320 and CWE 330 :
How it work : Fire by C tags ( just using function is dangerous and fire )
# pipeline/full.py  _TAG_INTRINSIC
_TAG_INTRINSIC = [
    ("weak_rng_source",       WEAK_RNG_FUNCTIONS,  "CWE-330", ...),   # ← 3xx
    ("weak_crypto_primitive", WEAK_HASH_FUNCTIONS, "CWE-328", ...),   # ← 3xx
]
(Function about static should transfer to static.py if too much)