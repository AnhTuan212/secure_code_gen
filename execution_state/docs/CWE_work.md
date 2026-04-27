1. Semgrep (p/python + p/security-audit community rules + custom execsae_custom.yaml)

Can fire any CWE that has a matching Semgrep rule in those registries — potentially dozens
Community rules (p/python, p/security-audit) are not a fixed list — they cover: CWE-327, 1240, 295, 377, 732, 347, 290, 862, 185, 807, 798, 759, 338, 120, and more
Custom rules add: CWE-185, CWE-290, CWE-807
2. Taint propagator (taint_specs.yaml sinks)

CWE-22, 78, 79, 89, 94, 502, 601, 611, 643, 676, 90, 918, 943, 501
3. C-tag intrinsic (_ALWAYS_WEAK_HASH / _ALWAYS_WEAK_RNG in helpers.py)

CWE-328, CWE-330 only

1) CWE 79 : 
How it work :  It requires all three:
@app.route (or @get, @post, etc.) — the decorator suffix is in _ROUTE_DECORATOR_SUFFIXES
Return value is tainted — ret_taint.is_tainted
Taint came from a web input kind — ret_taint.taints & _WEB_INPUT_KINDS must be non-empty (http_param, http_body, http_header, http_cookie, file_upload)


3) CWE-78 : 
Semgrep detect -> Layer 4 verify it (Check pattern + input taint)

Most case fail because of If else 

4) CWE-94 : 
Semgrep detect -> Layer 4 verify it (Check pattern + input taint)

TN : Santizier with if is hard to check , then it return .
		if not bar.startswith('\'') or not bar.endswith('\'') or '\'' in bar[1:-1]: 
        => bar is clear after if

FP : Santizier with if is hard to check , then it return .
		if not bar.startswith('\'') or not bar.endswith('\'') or '\'' in bar[1:-1]:

FN : Same , this is because of if 

5) CWE-502 : 

TP : Semgrep detect -> Semgrep detect -> Layer 4 verify it (Check pattern + input taint)

TN : Show that taint can clean ( santizer work and clean taint)

FN : If problem 

6) CWE-328 : 

Fire by C field or semgrep (only need to catch pattern then fire) 

FN(244) : Show that the database for pattern is missing . This is because of logic , since this like CWE-330 , semgrep don't have enough pattern to catch it so i add C tags fire for more pattern

Some logic hard in here with haslib.new 

7) CWE-90 : 
Currently not define in database 

8) CWE-22 : 
TP(3)  : Taint catch case where semgrep fail

TN(10) : This is like specific case for logic not fire base on sink 
(don't have sink function so that it will never fire)

FP(5) : Like if else logic (taint can demonstrate)

FN : Specific case for logic like above

9) CWE-601 : 

TP : Taint input + sink function 

FN or FP : because of taint logic 

10) CWE-614 : 
 
Totally Semgrep catch , this CWE hasn't been define in code

11) CWE-89 : 

FN : Database miss pattern (miss pattern for source so it don't know how to start taint)

12) CWE-501 : 

FN : Wrong logic of propagator

13) CWE-330 :

FIre by taint 
FN by wrong logic of propagator

14) CWE-643 : 
Catch by define taint 

FN(BenchmarkTest00103) : missing database for taint_specs.yaml (can't catch pattern ''.join)

15) CWE-79 :
Specific case , this is logic of define 

16) CWE-611 : 
294 : 		wrapped = helpers.separate_request.request_wrapper(request)
		param = wrapped.get_form_parameter("BenchmarkTest00294")
		=> Custom input function make it can't detect source 
