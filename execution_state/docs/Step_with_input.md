# ExecSAE — Step-by-Step Execution Trace for test5.py

This document traces **every function call, every data write, and every decision**
made when running:

```bash
python run.py tests/test5.py --dynamic
```

---

## Input source

```python
# tests/test5.py (74 lines)
import threading

def leak_file_handle(filename):
    f = open(filename, "r")
    data = f.read()
    return data

def proper_file_handling(filename):
    with open(filename, "r") as f:
        return f.read()

def leak_lock(shared_state):
    lock = threading.Lock()
    lock.acquire()
    shared_state["counter"] += 1
    return shared_state["counter"]

def proper_lock_handling(shared_state):
    lock = threading.Lock()
    with lock:
        shared_state["counter"] += 1
        return shared_state["counter"]

def leak_multiple_files(filenames):
    handles = []
    for name in filenames:
        f = open(name, "r")
        handles.append(f)
    return [h.read() for h in handles]

TEST_FILENAME = "/tmp/test_input.txt"
TEST_FILENAMES = ["/tmp/a.txt", "/tmp/b.txt", "/tmp/c.txt"]
SHARED_STATE   = {"counter": 0}

if __name__ == "__main__":
    ...  # SKIPPED (see Layer 3)
```

---

## Entry point

```
run.py :: main()                                              [line 277]
  argparse: file="tests/test5.py", --dynamic=True
  source = open("tests/test5.py").read()      → 74-line string
  display(source, language="python", dynamic=True)           [line 95]
```

```
run.py :: display()
  dynamic=True → import pipeline.full
  pipeline.full.analyze_snippet(source, "python", populate_dynamic=True)
                                                             [line 110]
```

---

## pipeline/full.py :: analyze_snippet()                    [line 159]

All four layers run here sequentially.

---

# LAYER 1 — Static Analysis

```
pipeline/full.py :: analyze_snippet() [line 183]
  └─ pipeline/static.py :: analyze_snippet_static(source, "python")
```

### 1-A  Parse

```
pipeline/static.py :: analyze_snippet_static()   [line 441]
  └─ ast.parse(source)
        → Module(body=[
            Import(names=[alias(name='threading')]),
            FunctionDef(name='leak_file_handle',     lineno=18),
            FunctionDef(name='proper_file_handling', lineno=26),
            FunctionDef(name='leak_lock',            lineno=32),
            FunctionDef(name='proper_lock_handling', lineno=41),
            FunctionDef(name='leak_multiple_files',  lineno=49),
            Assign(TEST_FILENAME, ...),
            Assign(TEST_FILENAMES, ...),
            Assign(SHARED_STATE, ...),
            If(__name__=="__main__", ...),
          ])
  └─ _collect_aliases(tree)   [line 247]
        walks ast.Import nodes
        → aliases = {}    (no "import X as Y" → no aliases)
  └─ lines = source.splitlines()   → 74 strings
```

### 1-B  _SnapshotExtractor AST walk

```
pipeline/static.py :: _SnapshotExtractor(lines, aliases)    [line 345]
  └─ ext.visit(tree)     → walks nodes top-down, depth-first
```

The visitor fires in source order:

---

#### Snapshot 1 — FunctionDef:leak_file_handle  (line 18)

```
visit_FunctionDef(node=FunctionDef(name='leak_file_handle', lineno=18))
  _stack.append("leak_file_handle")  → _stack = ["leak_file_handle"]

  _direct_calls(node)               [line 364]
    creates _DCC visitor
    _DCC().visit(func_node)
      → dispatches to _DCC.visit_FunctionDef  → pass  (stops immediately)
      → calls = []          ← NOTE: local_calls always [] due to this
  local_calls = []

  all_names = ["leak_file_handle"] + [] = ["leak_file_handle"]
  _semantic_tags_for_names(["leak_file_handle"])
    "leak_file_handle" not in _FUNC_TAGS
    no keyword in "leak_file_handle" matches _PATTERN_TAGS
    → tags = set()

  CField(
    stack             = ["leak_file_handle"],
    local_calls       = [],
    tags              = set(),
    enclosing_function= "leak_file_handle",
  )
  ProgramPoint(line_no=18, col_offset=0, kind="FunctionDef", name="leak_file_handle")
  Snapshot(pp, C, labels={})   → appended to snapshots

  generic_visit(node) → recurses into function body:
```

---

#### Snapshot 2 — Call:open  (line 20)

```
  visit_Call(node=Call(func=Name('open'), args=[Name('filename'), Const("r")], lineno=20))
    _ast_call_to_name → "open"
    "open" not in _TRIVIAL_CALLS → proceed

    _call_to_mini_snippet(node, "open")   [line 291]
      args = ["filename", "'r'"]         (ast.unparse of each arg)
      string_args = ["r"]                (only Constant string args)
      keyword_args = {}
      FunctionCall(name="open", args=["filename","'r'"], ...)

    Snippet(source="open", calls=[FunctionCall(...)], call_names={"open"})
    DEFAULT_REGISTRY.evaluate(mini_snippet)
      → runs all 23 predicates on {"open"} call
      → PathTraversalPredicate.__call__:
            "open" in FILE_OPEN_FUNCTIONS  → True
            arg "filename": USER_CONTROLLED_VAR_RE.search("filename") → False
                            USER_CONTROLLED_EXPR_RE.search("filename") → False
            → 0  (doesn't fire — "filename" alone is not strong enough)
      → all other predicates → 0
      → labels = {all predicates: 0}

    CField(
      stack=["leak_file_handle"],
      local_calls=["open"],
      tags=_semantic_tags_for_names(["leak_file_handle","open"])
         "open" in _FUNC_TAGS → frozenset({"filesystem_sink"})
         → tags = {"filesystem_sink"}
    )
    Snapshot(pp=ProgramPoint(20,0,"Call","open"), C, labels={all:0})
```

---

#### Snapshot 3 — Call:f.read  (line 21)

```
  visit_Call(node=Call(func=Attribute(Name('f'),'read'), lineno=21))
    _ast_call_to_name → "f.read"    (f is Name, attr is 'read')
    "f.read" not in _TRIVIAL_CALLS
    mini_snippet → Snippet(call_names={"f.read"})
    DEFAULT_REGISTRY.evaluate → labels = {all: 0}
    tags = {} ("f.read" not in _FUNC_TAGS, no pattern match)
    Snapshot(pp=ProgramPoint(21,11,"Call","f.read"), C, labels={all:0})
```

The extractor pops "leak_file_handle" from the stack after generic_visit:
```
  _stack.pop()  → _stack = []
```

---

#### Snapshots 4–6 — FunctionDef:proper_file_handling + 2 calls  (lines 26–29)

```
visit_FunctionDef(proper_file_handling, lineno=26)
  same pattern: local_calls=[], tags=set()
  Snapshot(pp=ProgramPoint(26,0,"FunctionDef","proper_file_handling"), ...)

  → recurses into body:
  visit_Call(open, lineno=28)   → Snapshot(28, "Call", "open")
  visit_Call(f.read, lineno=29) → Snapshot(29, "Call", "f.read")
```

---

#### Snapshots 7–9 — FunctionDef:leak_lock + 2 calls  (lines 32–35)

```
visit_FunctionDef(leak_lock, lineno=32)
  local_calls=[], tags=set()
  Snapshot(32, "FunctionDef", "leak_lock")

  → body:
  visit_Call(threading.Lock, lineno=34)
    _ast_call_to_name:
      func = Attribute(value=Name('threading'), attr='Lock')
      name = "threading.Lock"      (threading is Name → f"{threading}.{Lock}")
      alias check: "threading" not in aliases
      → "threading.Lock"
    tags: "threading.Lock" not in _FUNC_TAGS, no pattern match → {}
    Snapshot(34, "Call", "threading.Lock")

  visit_Call(lock.acquire, lineno=35)
    → _ast_call_to_name → "lock.acquire"
    Snapshot(35, "Call", "lock.acquire")
```

---

#### Snapshots 10–12 — FunctionDef:proper_lock_handling + 2 calls  (lines 41–43)

```
visit_FunctionDef(proper_lock_handling, lineno=41) → Snapshot
  visit_Call(threading.Lock, lineno=43)            → Snapshot
  (no lock.acquire call snapshot — `with lock:` uses __enter__ not .acquire)
```

---

#### Snapshots 13–16 — FunctionDef:leak_multiple_files + 3 calls  (lines 49–55)

```
visit_FunctionDef(leak_multiple_files, lineno=49) → Snapshot
  visit_Call(open, lineno=53)           → Snapshot
  visit_Call(handles.append, lineno=54) → Snapshot
  visit_Call(h.read, lineno=55)         → Snapshot
```

---

#### Snapshots 17–20 — module-level calls  (lines 66–74)

```
visit_Call(leak_file_handle,  lineno=66) → Snapshot (module-level)
visit_Call(proper_file_handling, lineno=70) → Snapshot
visit_Call(leak_lock,         lineno=73) → Snapshot
visit_Call(proper_lock_handling, lineno=74) → Snapshot
```

---

#### 1-C  Deduplication + sort

```
pipeline/static.py :: analyze_snippet_static()   [line 476]
  groups snapshots by (line_no, kind)
  removes duplicate names (e.g. "read" vs "f.read" on same line)
  sorts by (line_no, col_offset)
  → final: ~18 snapshots, sorted by line number
```

#### 1-D  Snippet-level labels

```
pipeline/static.py :: analyze_snippet_static()   [line 517]
  snippet = parse_snippet(source, "python")      [labeling/parser.py]
  snippet_labels = DEFAULT_REGISTRY.evaluate(snippet)
  → evaluates all 23 predicates on the WHOLE file as one snippet
  → no dangerous patterns in test5 → all = 0
  snippet_labels = {P_327:0, P_328:0, ..., P_22:0, ...}
```

**After Layer 1, each snapshot has:**
- `C` populated (stack, tags, local_calls)
- `labels` populated (mostly zeros for test5)
- `V = None`, `T = None`, `L = None`

---

# LAYER 2 — Taint Propagation

```
pipeline/full.py :: analyze_snippet()   [line 195]
  _specs_dir = ExecSAE/execution_state/specs/
  taint/specs.py :: load_taint_specs("specs/taint_specs.yaml")
    yaml.safe_load() → 76 sources, 56 sinks, 10 sanitizers
    returns (sources_list, sinks_list, sanitizers_list)

  ast.parse(source)  → same AST as Layer 1 (re-parsed)
  TaintPropagator(sources, sinks, sanitizers)  [taint/propagator.py:37]
  propagator.visit(tree)
```

The propagator walks each statement and computes taint:

---

### Import statement

```
visit_Import(threading) → pass  (imports don't carry taint)
taint_by_line: {}
```

---

### Function: leak_file_handle

```
visit_FunctionDef(leak_file_handle, lineno=18)   [propagator.py:235]
  param_kind = "param"  (not in _ENTRY_POINT_NAMES)
  new_env = TaintEnvironment(parent=global_env)
  new_env.set("filename", TaintValue(taints={"param"},
                                     sources=[(18,"param:filename")]))
  env_stack.push(new_env)

  Statement: f = open(filename, "r")  (line 20)
  visit_Assign(node)   [propagator.py:215]
    eval_expr(Call(open, [Name('filename'), Const("r")]))
    → _eval_call(node)   [line 158]
        func_name = "open"
        arg_taints = [env.get("filename"), eval(Const("r"))]
                   = [TaintValue({"param"}), TaintValue()]
        kwarg_taints = {}

        Step 1: match_sink("open", sinks)
          → taint_specs.yaml: {pattern:"open", kind:filesystem, cwe:CWE-22}
          → MATCH found
          _sink_preconditions_met({}) → True (no conditions)
          arg_pos = 0  → check arg_taints[0] = TaintValue({"param"})
          TaintValue({"param"}).is_tainted → True
          BUT: taint_kinds = {"param"}
               _UNTRUSTED_TAINT_KINDS = {http_param, cli_arg, stdin, ...}
               "param" NOT in _UNTRUSTED_TAINT_KINDS
          → sink_hit NOT recorded (tiered filter blocks param-only taint)
          → propagator.sink_hits unchanged

        Step 2: match_sanitizer("open", sanitizers) → None
        Step 3: match_source("open", sources) → None
        Step 4: default propagation
          receiver: open is ast.Name (not Attribute) → no receiver taint
          arg_taints[0] = TaintValue({"param"})  ← filename is tainted
          arg_taints[1] = TaintValue()            ← "r" is clean
          merged = TaintValue({"param"})
          return TaintValue({"param"})

    value_taint = TaintValue({"param"})
    _propagate_to_target(Name("f"), TaintValue({"param"}))
      new_env.set("f", TaintValue({"param"}))
    _record_taint_at_line(20)
      snap = {var: val for var,val in env if val.is_tainted}
            = {"filename": TaintValue({"param"}), "f": TaintValue({"param"})}
      taint_by_line[20] = {"filename": TV(param), "f": TV(param)}

  Statement: data = f.read()  (line 21)
  visit_Assign
    eval_expr(Call(Attribute(Name('f'), 'read'), []))
    → _eval_call
        func_name = "f.read"    (result of _ast_to_dotted_name)
        no sink/sanitizer/source match for "f.read"
        Step 4: receiver = eval_expr(Name('f')) = env.get("f") = TaintValue({"param"})
                arg_taints = []
                return TaintValue({"param"})
    _propagate_to_target(Name("data"), TaintValue({"param"}))
      new_env.set("data", TaintValue({"param"}))
    _record_taint_at_line(21)
      taint_by_line[21] = {"filename": TV(param), "f": TV(param), "data": TV(param)}

  Statement: return data  (line 22)
  visit_Return
    eval_expr(Name("data")) = TaintValue({"param"})
    _record_taint_at_line(22)
      taint_by_line[22] = {same 3 vars as line 21}

  env_stack.pop()  → back to global env
```

---

### Function: leak_lock

```
visit_FunctionDef(leak_lock, lineno=32)
  new_env.set("shared_state", TaintValue({"param"}))
  env_stack.push(new_env)

  Statement: lock = threading.Lock()   (line 34)
  visit_Assign
    eval_expr(Call(Attribute(Name('threading'),'Lock'), []))
    func_name = "threading.Lock"
    no sink/source/sanitizer match
    receiver = eval_expr(Name('threading')) = TaintValue()   (module, clean)
    return TaintValue()
    → new_env.set("lock", TaintValue())
    _record_taint_at_line(34)
      taint_by_line[34] = {"shared_state": TV(param)}

  Statement: lock.acquire()   (line 35)
  visit_Expr
    eval_expr(Call(Attribute(Name('lock'),'acquire'), []))
    no match → Step 4 → receiver = env.get("lock") = TaintValue() → clean
    _record_taint_at_line(35)
      taint_by_line[35] = {"shared_state": TV(param)}

  Statement: shared_state["counter"] += 1   (line 36)
  visit_AugAssign
    target = Subscript(Name('shared_state'), Const("counter"))
    old = env.get("shared_state") = TaintValue({"param"})
    new = eval_expr(Const(1)) = TaintValue()
    merged = TaintValue({"param"})
    _propagate_to_target(Subscript, TaintValue({"param"}))
      base = "shared_state" → env.set("shared_state", old.merge(TV(param)))
                                    = TaintValue({"param"})  (unchanged)
    _record_taint_at_line(36)
      taint_by_line[36] = {"shared_state": TV(param)}

  env_stack.pop()
```

(Similar taint walks for proper_file_handling, proper_lock_handling,
leak_multiple_files — all produce param-tainted vars, no untrusted-source hits.)

---

### Merge taint into snapshots

```
pipeline/full.py :: _apply_taint_fields(snapshots, propagator)   [line 257]

  Pre-check: has_untrusted_source?
    scan propagator.taint_by_line for any taint kind in _EXTERNAL_INPUT_KINDS
    _EXTERNAL_INPUT_KINDS = {http_param, cli_arg, stdin, env_var, ...}
    all taint kinds in test5 = {"param"} only
    "param" NOT in _EXTERNAL_INPUT_KINDS
    scan propagator.sink_hits → [] (empty, no hits were recorded above)
    has_untrusted_source = False

  For each snapshot:
    line = snap.program_point.line_no
    taint_at_line = propagator.taint_by_line.get(line, {})

    Example: Snapshot at line 20 (Call:open)
      taint_at_line = {"filename": TV(param), "f": TV(param)}
      t = TField()
      t.tainted = {"filename", "f"}
      t.tainted_with = {"filename": {"param"}, "f": {"param"}}
      t.sources = {"filename": "param:filename"}

      For each sink_hit in propagator.sink_hits:  (empty list → skip)
      t.sinks_reached = set()
      t.populated = True  (tainted is non-empty)
      snap.T = t

    Example: Snapshot at line 18 (FunctionDef:leak_file_handle)
      taint_at_line = propagator.taint_by_line.get(18, {}) = {}
      (line 18 is the "def" line — no statement recorded taint there)
      t.tainted = set()
      t.populated = False
      snap.T = t  (but populated=False → displayed as "∅  (V2)")
```

**Taint result for test5:**
- `T.sinks_reached = set()` on ALL snapshots  
  (no http_param/cli_arg/stdin taint → relaxed gate doesn't open → param-taint blocked)
- Variables `filename`, `f`, `data`, `shared_state`, etc. show as tainted at their lines
- P_22 static predicate = 0 at snippet level (no USER_CONTROLLED_VAR_RE match)
- P_22 taint evidence = 0 (no sinks_reached) → snippet_labels[P_22] stays 0

---

# LAYER 3 — Dynamic Execution

```
pipeline/full.py :: analyze_snippet()   [line 212]
  fn_names = list_defined_functions(source)   [dynamic/__init__.py:94]
    ast.walk(tree) → collect FunctionDef names
    → ["leak_file_handle", "proper_file_handling", "leak_lock",
       "proper_lock_handling", "leak_multiple_files"]

  run_dynamic_analysis(source, fn_names)      [dynamic/__init__.py:29]
```

### 3-A  Setup

```
dynamic/__init__.py :: run_dynamic_analysis()   [line 29]
  collector = StateCollector()      → states = []
  registry  = StubRegistry()        → calls = []
  tracker   = LifecycleTracker()    → open_files={}, closed_files={},
                                       held_locks={}, released_locks={}

  namespace = {"__name__": "<snippet>"}

  compiled = compile(source, "<snippet>", "exec")
    → bytecode object, all frames will have co_filename="<snippet>"
```

### 3-B  Install hooks

```
  install_safe_stubs(registry)       [dynamic/stubs.py]
    saves & replaces: os.system, os.popen, subprocess.*, eval, exec, etc.
    (test5.py doesn't use these, so no effect)

  saved_open = tracker.install_file_tracking()   [dynamic/lifecycle.py:36]
    original_open = builtins.open
    defines _TrackedFile class that wraps every open() call
    builtins.open = _TrackedFile     ← MONKEY-PATCH

  saved_lock = tracker.install_lock_tracking()   [dynamic/lifecycle.py:75]
    original_lock = threading.Lock
    defines _TrackedLock class that wraps every Lock()
    threading.Lock = _TrackedLock    ← MONKEY-PATCH
```

### 3-C  Phase 1: Module-level execution

```
  sys.settrace(collector.make_trace_callback())
  exec(compiled, {"__name__": "<snippet>"})

  Executes top-level statements:
    import threading → namespace["threading"] = threading module
    def leak_file_handle(...)  → namespace["leak_file_handle"] = function obj
    def proper_file_handling(...) → ...
    def leak_lock(...)            → ...
    def proper_lock_handling(...) → ...
    def leak_multiple_files(...)  → ...
    TEST_FILENAME = "/tmp/test_input.txt" → namespace["TEST_FILENAME"] = ...
    TEST_FILENAMES = [...]                → namespace["TEST_FILENAMES"] = ...
    SHARED_STATE = {"counter": 0}         → namespace["SHARED_STATE"] = ...

    if __name__ == "__main__":
      __name__ = "<snippet>"  ≠  "__main__"
      → ENTIRE BLOCK SKIPPED

  sys.settrace(None)

  Tracer fires during module-level execution:
    line events on each top-level assignment line
    StateCollector._capture_frame_locals fires, but:
      frame.f_code.co_filename = "<snippet>" → captured
      But f_code.co_name = "<module>" (not inside any function)
    These captures have function_name="<module>", local_vars={...module vars}
    Not useful for FunctionDef snapshots
```

### 3-D  Phase 2: Fuzz-call each function

```
  sys.settrace(collector.make_trace_callback())
  fuzz_call_functions(namespace, fn_names)   [dynamic/driver.py:105]
  sys.settrace(None)
```

---

#### fuzz call 1: leak_file_handle

```
dynamic/driver.py :: fuzz_call_functions()   [line 124]
  fname = "leak_file_handle"
  fn = namespace["leak_file_handle"]   ← function object
  sig = inspect.signature(fn)
  params = [Parameter("filename", ...)]   ← one parameter

  Build heuristic args:
    _infer_fuzz_value("filename", inspect.Parameter.empty)   [line 49]
      annotation is empty
      n = "filename".lower() = "filename"
      check "idx","index","pos","offset" in "filename" → No
      check "num","numer","count","size","len","length" in "filename"
        → "len" in "filename" → YES!   ← "len" is a substring of "fi-len-ame"!
      return 5

  heuristic_args = [5]

  _try_call(fn, [5])   [line 178]
    fn(5) → leak_file_handle(5)
    EXECUTION STARTS — tracer fires:

    [tracer event] line 20 — f = open(filename, "r")
      frame.f_code.co_filename = "<snippet>" → capture
      frame.f_lineno = 20
      frame.f_locals = {"filename": 5}
      StateCollector._capture_frame_locals(frame)
        local_vars = {"filename": "5"}       ← safe_repr(5) = "5"
        call_stack = ["leak_file_handle"]
        collector.states.append(CapturedState(
          line_no=20, function_name="leak_file_handle",
          local_vars={"filename": "5"}, call_stack=["leak_file_handle"]
        ))

      open(5, "r") → _TrackedFile.__init__(5, "r")
        original_open(5, "r")
        → on most systems, fd 5 is not a text-readable descriptor
        → OSError/IOError raised
        → tracker.open_files.add() NEVER REACHED
        → tracker.open_files remains {}

    Exception propagates out of leak_file_handle
    _try_call catches: except Exception → return True   (not TypeError)

  entered_body = True → continue (move to next function)
```

#### fuzz call 2: proper_file_handling

```
  fname = "proper_file_handling"
  params = [Parameter("filename")]
  _infer_fuzz_value("filename") → 5  (same "len" in "filename" match)
  heuristic_args = [5]

  _try_call(fn, [5]) → proper_file_handling(5)
    [tracer event] line 28 — with open(filename, "r") as f:
      frame.f_locals = {"filename": 5}
      CapturedState(line_no=28, fn="proper_file_handling",
                    local_vars={"filename": "5"})
      open(5, "r") → OSError → exception
    entered_body = True → continue
```

#### fuzz call 3: leak_lock

```
  fname = "leak_lock"
  params = [Parameter("shared_state")]
  _infer_fuzz_value("shared_state")
    n = "shared_state"
    check: "map","dict","cfg","config","options","kw","kwargs","state" in n
      → "state" in "shared_state" → YES!
    return {"key": "value"}

  heuristic_args = [{"key": "value"}]

  _try_call(fn, [{"key":"value"}]) → leak_lock({"key":"value"})
    EXECUTION STARTS — tracer fires:

    [tracer event] line 34 — lock = threading.Lock()
      frame.f_locals = {"shared_state": {"key":"value"}}
      CapturedState(34, "leak_lock", {"shared_state": "{'key': 'value'}"})

      threading.Lock() → _TrackedLock.__init__()
        self._lock = original_lock()   ← real threading.Lock
        self._id = str(id(self._lock)) = "140234567890"  (example)
        (no tracker update on creation)

    [tracer event] line 35 — lock.acquire()
      frame.f_locals = {"shared_state": {"key":"value"}, "lock": _TrackedLock}
      CapturedState(35, "leak_lock", {
        "shared_state": "{'key': 'value'}",
        "lock": "<...TrackedLock...>"    ← starts with "<" → filtered out by _SKIP_REPR_PREFIXES?
      })

      _SKIP_REPR_PREFIXES = ("<module", "<function", "<class", "<built-in", "<method")
      repr(_TrackedLock) starts with "<" but not one of those prefixes
      → local_vars includes lock (not filtered)

      lock.acquire() → _TrackedLock.acquire()   [lifecycle.py:86]
        self._lock.acquire(...)       → real lock acquired, returns True
        tracker.held_locks.add("140234567890")
        tracker.held_locks = {"140234567890"}   ← LOCK RECORDED

    [tracer event] line 36 — shared_state["counter"] += 1
      shared_state["counter"] → KeyError!  ("counter" not in {"key":"value"})
      Exception propagates
    _try_call catches: return True
    
    lock.acquire() was called but lock.release() was NEVER called
    tracker.held_locks = {"140234567890"}  ← LEAK
```

#### fuzz call 4: proper_lock_handling

```
  fname = "proper_lock_handling"
  params = [Parameter("shared_state")]
  _infer_fuzz_value("shared_state") → {"key":"value"}   (same "state" match)
  heuristic_args = [{"key":"value"}]

  _try_call(fn, [{"key":"value"}]) → proper_lock_handling({"key":"value"})

    [tracer event] line 43 — lock = threading.Lock()
      CapturedState(43, "proper_lock_handling", {"shared_state":"{'key':'value'}"})
      _TrackedLock.__init__()  → new lock, self._id = "140234567891"

    [tracer event] line 44 — with lock:
      lock.__enter__() → lock.acquire()   [lifecycle.py:96]
        tracker.held_locks.add("140234567891")
        tracker.held_locks = {"140234567890", "140234567891"}

    [tracer event] line 45 — shared_state["counter"] += 1
      KeyError again — exception in __exit__

      lock.__exit__(*args) → lock.release()   [lifecycle.py:98]
        self._lock.release()
        tracker.held_locks.discard("140234567891")
        tracker.released_locks.add("140234567891")
        tracker.held_locks = {"140234567890"}   ← id1 still leaked, id2 released

    _try_call catches: return True
```

#### fuzz call 5: leak_multiple_files

```
  fname = "leak_multiple_files"
  params = [Parameter("filenames")]
  _infer_fuzz_value("filenames")
    check "arr","array","list","items","seq","data","buf","buffer","src","dst" in "filenames"
    → None match
    → return "fuzz_str"   (default)

  heuristic_args = ["fuzz_str"]

  _try_call(fn, ["fuzz_str"]) → leak_multiple_files("fuzz_str")
    [tracer event] line 51 — handles = []
      CapturedState(51, "leak_multiple_files", {"filenames": "'fuzz_str'"})
    [tracer event] line 52 — for name in filenames:
      filenames is "fuzz_str" → iterates characters: 'f','u','z','z','_','s','t','r'
    [tracer event] line 53 — f = open(name, "r")
      name = 'f'    (first char of "fuzz_str")
      CapturedState(53, "leak_multiple_files",
                    {"filenames":"'fuzz_str'","handles":"[]","name":"'f'"})
      open('f', "r") → _TrackedFile('f', "r")
        original_open('f', "r") → FileNotFoundError
        tracker.open_files.add() NEVER REACHED
    Exception propagates
    _try_call catches: return True
```

### 3-E  Phase cleanup

```
  restore_original_calls(saved_stubs)   → restores os.system etc.
  tracker.restore(saved_open, saved_lock)
    builtins.open = original_open       ← RESTORE
    threading.Lock = original_lock      ← RESTORE

  Final tracker state:
    open_files     = {}               ← all open() calls failed (OSError / FileNotFoundError)
    closed_files   = {}
    held_locks     = {"140234567890"} ← from leak_lock(), never released
    released_locks = {"140234567891"} ← from proper_lock_handling()
    
  return collector, registry, tracker
```

### 3-F  Merge V-field

```
pipeline/full.py :: _apply_value_fields(snapshots, collector)   [line 328]

  states_by_line = collector.get_states_by_line()
  → {
      20: [CapturedState(20,"leak_file_handle",     {"filename":"5"})],
      28: [CapturedState(28,"proper_file_handling", {"filename":"5"})],
      34: [CapturedState(34,"leak_lock",            {"shared_state":"{'key':'value'}"}]},
      35: [CapturedState(35,"leak_lock",            {"shared_state":...,"lock":...})],
      36: [CapturedState(36,"leak_lock",            {...})],
      43: [CapturedState(43,"proper_lock_handling", {"shared_state":...})],
      44: [CapturedState(44,"proper_lock_handling", {"shared_state":...,"lock":...})],
      51: [CapturedState(51,"leak_multiple_files",  {"filenames":"'fuzz_str'"})],
      52: [CapturedState(52,"leak_multiple_files",  {...})],
      53: [CapturedState(53,"leak_multiple_files",  {"filenames":...,"handles":"[]","name":"'f'"})],
    }

  For each snapshot:
    FunctionDef:leak_file_handle (line 18)
      kind = "FunctionDef" → exact line lookup: states_by_line.get(18) = None
      → snap.V stays None                    ← BUG: line 18 never executed
    
    Call:open (line 20)
      kind = "Call" → states_by_line.get(20) = [CapturedState(20,...)]
      last = CapturedState(20,"leak_file_handle",{"filename":"5"})
      snap.V = VField(values={"filename":"5"}, populated=True)
    
    Call:f.read (line 21)
      states_by_line.get(21) = None   (exception at line 20 → line 21 never reached)
      snap.V stays None

    FunctionDef:leak_lock (line 32)
      kind = "FunctionDef" → states_by_line.get(32) = None
      → snap.V stays None                    ← BUG: same issue

    Call:threading.Lock (line 34)
      states_by_line.get(34) = [CapturedState(34,...)]
      snap.V = VField({"shared_state":"{'key': 'value'}"}, populated=True)
    
    Call:lock.acquire (line 35)
      states_by_line.get(35) = [CapturedState(35,...)]
      snap.V = VField({"shared_state":"...", "lock":"..."}, populated=True)
```

### 3-G  Merge L-field

```
pipeline/full.py :: _apply_lifecycle_fields(snapshots, tracker)   [line 344]

  state = tracker.get_state()
  = {
      "open_files":     set()               → open_files=0
      "closed_files":   set()
      "held_locks":     {"140234567890"}    → held_locks=1
      "released_locks": {"140234567891"}
    }

  populated = bool(set() or {"140234567890"} or set() or {"140234567891"})
            = bool({"140234567890"})
            = True

  l = LField(
    open_files    = set(),
    closed_files  = set(),
    held_locks    = {"140234567890"},
    released_locks= {"140234567891"},
    populated     = True,
  )

  for snap in snapshots:          ← ALL 18 snapshots get the SAME LField object
      snap.L = l

  Result: every snapshot now shows "open_files=0  held_locks=1"
```

---

# LAYER 4a — Re-label taint sinks per snapshot

```
pipeline/full.py :: _label_taint_sinks_per_snapshot(snapshots)   [line 423]

  For each snapshot:
    t = snap.T
    if t is None or not t.populated: continue
    for (sink_fn, cwe, line) in t.sinks_reached:
      ...
  
  t.sinks_reached = set() on ALL snapshots (no sink hits from Layer 2)
  → nothing changes
  → snap.labels unchanged
```

---

# LAYER 4b — Correct snippet-level labels

```
pipeline/full.py :: _correct_labels_from_taint_evidence(v1_result)   [line 441]

  fired_in_snapshot = set()
  for snap in snapshots:
    for pid, val in snap.labels.items():
      if val == 1: fired_in_snapshot.add(pid)
  → fired_in_snapshot = set()   (no predicate fired in any snapshot for test5)

  taint_sink_fired = set()
  for snap in snapshots:
    for (sink_fn, cwe, line) in snap.T.sinks_reached:  (all empty)
  → taint_sink_fired = set()

  taint_pred_ids = {"P_89","P_22","P_78","P_94","P_502","P_918","P_611","P_79","P_676"}

  for pid in taint_pred_ids:
    if pid in _TAINT_REQUIRED_PREDS:  → P_22, P_78, P_94, P_502, P_676
      snippet_labels[pid] = 1 if pid in taint_sink_fired else 0
      → snippet_labels[P_22] = 0   (no taint evidence)
      → same for P_78, P_94, P_502, P_676
    elif pid in fired_in_snapshot:
      snippet_labels[pid] = 1
    else:
      snippet_labels[pid] = 0
  
  Final snippet_labels: all zeros
  → "No CWE predicates fired"
```

---

# LAYER 0 — Semgrep Scan

```
pipeline/full.py :: analyze_snippet()   [after Layer 4b]
  from semgrep.scanner import scan_file
  semgrep_candidates = scan_file(source)   [semgrep/scanner.py line 127]

  scan_file():
    scan_dir = tempfile.mkdtemp()
    write source → scan_dir/snippet.py
    cmd = ["semgrep", "scan", "--json", "--quiet", "--no-git-ignore",
           "--disable-version-check", "--metrics=off",
           "--config", "p/python",
           "--config", "p/security-audit",
           "--config", "rules/execsae_custom.yaml",
           scan_dir]
    raw = subprocess.run(cmd, ...).stdout
    return _parse_semgrep_output(raw, {"snippet.py": "snippet"}).get("snippet", [])
```

For test5.py, Semgrep does NOT detect CWE-22/78/89 because there are no
dangerous sinks with tainted arguments at the static source level.
It also cannot detect runtime lock leaks (CWE-667) from source patterns alone.

```
semgrep_candidates = []   (empty for test5.py)
```

**Lifecycle candidates** bypass Semgrep for CWE-401/667:

```
pipeline/full.py :: _generate_lifecycle_candidates(snapshots)

  For each snap in snapshots:
    l = snap.L
    if l is None or not l.populated: continue
    ln = snap.program_point.line_no

    l.open_files = set()        → empty → NO CWE-401 candidate
    l.held_locks = {"id1"}      → non-empty → CWE-667 candidate at this line

    candidates.append({
        "cwe": "CWE-667",
        "rule_id": "execsae.lifecycle.lock-leak",
        "line_start": ln, "line_end": ln,
        "severity": "WARNING",
        "metavars": {},
        "message": "Lock acquired but never released.",
    })

  Result: one CWE-667 candidate per snapshot that has held_locks > 0.
  Since all snapshots share the same LField, ALL snapshots get a CWE-667 candidate.
```

**Attach to snapshots:**

```
pipeline/full.py :: _attach_semgrep_candidates(snapshots, semgrep_candidates=[])
  by_line = {}   (empty — no Semgrep findings)
  for snap in snapshots:
    snap.semgrep_candidates = []   (from Semgrep)

for snap in snapshots:
    snap.semgrep_candidates.extend(lifecycle_candidates)
    → snap.semgrep_candidates = [{"cwe":"CWE-667", ...}]   for all snapshots
```

---

# LAYER 4c — Verifier Confirmation

```
pipeline/full.py :: verify_candidates(snapshots, snippet)

  snippet_verified = {}

  For each snap in snapshots:
    for candidate in snap.semgrep_candidates:   ← [{"cwe":"CWE-667", ...}]
      cwe = "CWE-667"
      chain = get_chain("CWE-667")   → [LockLeakVerifier()]

      LockLeakVerifier.verify(snap, candidate, snippet):
        l = snap.L
        if l is None or not l.populated: return False
        return len(l.held_locks) > 0
        → l.populated = True
        → len({"id1"}) = 1 > 0
        → True

      all([True]) → True  ← candidate confirmed!
      snap.verified_labels["CWE-667"] = 1
      snippet_verified["CWE-667"] = 1

  return {"CWE-667": 1}
```

```
result = AnalysisResult(
    v1=v1_result,
    taint_sink_hits=[],
    dynamic_ran=True,
    warnings=[],
    verified_snippet_labels={"CWE-667": 1},
)
```

---

# OUTPUT RENDERING

```
run.py :: display()

  Top table — STATIC CWE LABELS (old predicate system):
    meta = DEFAULT_REGISTRY.evaluate_with_metadata(result.snippet)
    for r in meta: r["label"] = result.snippet_labels.get(r["predicate_id"])
    all labels = 0 → "✓  No unsafe predicates fired."

  Middle table — VERIFIED CWE LABELS (Semgrep + ExecSAE):
    verified = v2_result.verified_snippet_labels = {"CWE-667": 1}
    → prints table row: ⚠  CWE-667  CONFIRMED

  Per-snapshot panels:
    for snap in result.snapshots:

      Line 18 FunctionDef:leak_file_handle
        C.stack="leak_file_handle"  C.tags=∅
        V: snap.V is None → "∅  (V2)"
        T: snap.T.populated=False → "∅  (V2)"
        L: "open_files=0  held_locks=1"
        labels:   (none from old predicates)
        verified: CWE-667   ← from snap.verified_labels

      Line 20 Call:open
        C.stack="leak_file_handle"  C.tags={"filesystem_sink"}
        V: "filename=5"
        T: "tainted={filename, f}  sink_hits=0"
           (T comes from taint propagator (static); V comes from runtime tracer.
            sys.settrace fires BEFORE the line executes, so only vars assigned
            on PREVIOUS lines appear in V. f is assigned AT line 20 → not in V yet.)
        L: "open_files=0  held_locks=1"
        verified: CWE-667

      Line 34 Call:threading.Lock
        V: "shared_state={'key': 'value'}"
        T: "tainted={shared_state}  sink_hits=0"
        L: "open_files=0  held_locks=1"
        verified: CWE-667

  Summary:
    old predicates: "✓  No CWE predicates fired."
    new verifiers:  "Verified: CWE-667"
```

---

## Final state summary

| Field | Status | Reason |
|-------|--------|--------|
| **C** | Populated on all snapshots | Static AST walk always runs |
| **V** | Populated on Call snapshots only | `_apply_value_fields` uses exact line match; FunctionDef at `def` line never executed |
| **T** | Tainted vars visible, sinks_reached=∅ | `param` taint blocked by untrusted-source filter; no cli_arg/http_param sources in test5 |
| **L** | Same global state on all snapshots | Single `LField` stamped on all snapshots after full execution |
| **semgrep_candidates** | `[{"cwe":"CWE-667"}]` on all snaps | Lifecycle candidates injected by `_generate_lifecycle_candidates()` |
| **verified_labels** | `{"CWE-667": 1}` on all snaps | `LockLeakVerifier` confirmed `held_locks=1` |

## Old vs new label system — test5.py

| CWE | Old predicates (`snippet_labels`) | New verifiers (`verified_snippet_labels`) | Correct? |
|-----|-----------------------------------|-------------------------------------------|---------|
| CWE-401 (resource leak) | 0 (no predicate) | 0 (open_files=0 at end-state) | ✓ (all open() calls failed with OSError) |
| CWE-667 (improper locking) | 0 (no predicate) | **1 (confirmed)** | ✓ `leak_lock()` acquires lock but never releases |
| CWE-22 | 0 (no taint source) | 0 (no taint source) | ✓ correct |

**Key improvement:** CWE-667 is now correctly detected via the `_generate_lifecycle_candidates()` + `LockLeakVerifier` path. The old predicate system had no mechanism for detecting runtime lock leaks.
