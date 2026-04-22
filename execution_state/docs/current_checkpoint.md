# ExecSAE — Comprehensive Technical Checkpoint

> **Purpose**: This document is a dense technical reference covering the full ExecSAE system — architecture, code structure, data flow, and design decisions. It is intended as an LLM context prompt so any model can understand what has been built without needing to read every source file.

---

## 1. Project Overview

**ExecSAE** (Execution-grounded Sparse Autoencoder for security) is a Python security analysis pipeline that produces authoritative CWE labels for Python code snippets. It extends the THEA baseline by adding multi-layer evidence collection: static AST analysis, shadow taint propagation, runtime V/L capture via `sys.settrace`, and Semgrep pattern matching. All four evidence streams are merged into a final `snippet_labels` dict that drives training-signal generation for a downstream secure-code-generation model.

**Repository root**: `/mnt/data/hung/tuanna_secure_code_gen/ExecSAE/execution_state/`

**Target benchmark**: OWASP Benchmark Python (`/mnt/data/hung/tuanna_secure_code_gen/BenchmarkPython/testcode/`)

---

## 2. High-Level Architecture

```
Source code string
        │
        ├── Layer 0  semgrep/scanner.py       scan_file()
        │              Semgrep YAML rules      → List[semgrep_candidate dicts]
        │
        ├── Layer 1  pipeline/static.py        analyze_snippet_static()
        │              AST visitor             → InstrumentationResult (C-field snapshots)
        │
        ├── Layer 2  taint/propagator.py       TaintPropagator.visit()
        │              Shadow taint            → taint_by_line, sink_hits
        │                                        + special_sinks detectors (XSSDetector)
        │
        ├── Layer 3  dynamic/__init__.py        run_dynamic_analysis()
        │              sys.settrace tracer      → StateCollector (V-field: runtime values)
        │              lifecycle hooks          → LifecycleTracker (L-field: open files, locks)
        │              stub registry            → StubRegistry (dangerous-call intercepts)
        │
        └── Layer 4  pipeline/merger.py         merge()
                       Pass 1: verify Semgrep candidates via verifier chains
                       Pass 2: promote taint sinks from snap.T.sinks_reached
                       Pass 3: promote lifecycle CWEs from L-field candidates
                     pipeline/full.py           Pass 4: direct-label off-snapshot sink hits
                                                → snippet_labels, label_sources
```

**V1 mode** (flag: no `--dynamic`): runs Layer 1 only. Produces C-field snapshots, no labels.

**V2 mode** (flag: `--dynamic`): runs all 5 layers. Produces C + V + T + L fields per snapshot, plus authoritative `snippet_labels`.

---

## 3. Directory Structure

```
execution_state/
├── run.py                    — CLI entry point, rich display
├── run_benchmark.py          — parallel OWASP benchmark runner
├── run_benchmark_semgrep.py  — Semgrep-only benchmark baseline
├── pipeline/
│   ├── static.py             — Layer 1: AST → C-field snapshots (V1)
│   ├── snapshot.py           — VField, TField, LField dataclasses
│   ├── full.py               — V2 orchestrator: all layers → AnalysisResult
│   └── merger.py             — Layer 4: 3-pass merge → snippet_labels
├── taint/
│   ├── propagator.py         — Layer 2: shadow AST taint visitor
│   ├── env.py                — TaintEnvironment (scope-aware variable store)
│   ├── value.py              — TaintValue (set of taint kinds + source provenance)
│   ├── specs.py              — load_taint_specs(), match_source/sink/sanitizer()
│   └── special_sinks/
│       ├── base.py           — SpecialSinkDetector base class
│       ├── xss.py            — XSSDetector: CWE-79 via route-return taint
│       └── __init__.py       — all_detectors() factory
├── dynamic/
│   ├── __init__.py           — run_dynamic_analysis(), list_defined_functions()
│   ├── tracer.py             — StateCollector, make_trace_callback()
│   ├── stubs.py              — StubRegistry: dangerous-call intercepts
│   ├── lifecycle.py          — LifecycleTracker: file/lock resource tracking
│   └── driver.py             — exec() harness with stub + trace setup
├── semgrep/
│   └── scanner.py            — scan_file(), batch_scan()
├── labeling/
│   ├── verifiers.py          — 14 verifier classes
│   ├── verifier_registry.py  — VERIFIER_REGISTRY: CWE → verifier chain
│   ├── cwe_aliases.py        — normalize() CWE ID variants
│   ├── constants.py          — CWE display names
│   └── parser.py             — snippet text utilities
├── specs/
│   └── taint_specs.yaml      — source / sink / sanitizer patterns
├── semgrep_rules/            — custom Semgrep YAML rules
└── tests/
    ├── test1.py … test15.py  — developer regression tests
    ├── test_all_fields.py
    └── test_taint_complex.py
```

---

## 4. Core Data Structures

### 4.1 ProgramPoint
```python
@dataclass
class ProgramPoint:
    line_no:            int
    col_offset:         int
    kind:               str   # "FunctionDef" | "Call" | "stubbed_call"
    name:               str   # function name or call target
```

Snapshots are taken **only** at `FunctionDef` and `Call` AST nodes. This gives ~40 snapshots per typical file rather than one per line. Rationale: function boundaries and call sites are the most semantically meaningful points for security analysis.

### 4.2 CField (Context Field — always populated, Layer 1)
```python
@dataclass
class CField:
    stack:              List[str]        # call stack at this point, e.g. ["module", "login"]
    local_calls:        List[str]        # calls made inside this function
    tags:               Set[str]         # security-relevant tags (see _FUNC_TAGS, _PATTERN_TAGS)
    enclosing_function: Optional[str]
```

**Tag sources** in `pipeline/static.py`:
- `_FUNC_TAGS`: function-name-based tags (`hash_password` → `hash_function`, `encrypt` → `data_encryption`, etc.)
- `_PATTERN_TAGS`: call-target-based tags across ~55 patterns covering crypto, exec, SQL, network, auth, etc.

### 4.3 VField (Value Field — Layer 3, dynamic)
```python
@dataclass
class VField:
    values:    Dict[str, str]   # {var_name: repr(value)} at this line
    populated: bool = False
```
Populated by `StateCollector` via `sys.settrace`. Only the most-recent captured state at each snapshot line is used.

### 4.4 TField (Taint Field — Layer 2, shadow taint)
```python
@dataclass
class TField:
    tainted:      Set[str]             # variable names that are tainted
    tainted_with: Dict[str, Set[str]]  # {var: set of taint kinds}
    sources:      Dict[str, str]       # {var: source description}
    sinks_reached: Set[Tuple[str,str,int]]  # {(sink_fn, cwe, line)}
    populated:    bool = False
```

### 4.5 LField (Lifecycle Field — Layer 3, dynamic)
```python
@dataclass
class LField:
    open_files:     Set[str]   # str(id(handle)) for each unclosed file
    closed_files:   Set[str]
    held_locks:     Set[str]   # str(id(lock)) for each unreleased lock
    released_locks: Set[str]
    populated:      bool = False
```

### 4.6 Snapshot
```python
@dataclass
class Snapshot:
    program_point:       ProgramPoint
    C:                   CField
    V:                   Optional[VField]    = None
    T:                   Optional[TField]    = None
    L:                   Optional[LField]    = None
    semgrep_candidates:  List[Dict]          = field(default_factory=list)
```

### 4.7 InstrumentationResult (V1 output)
```python
@dataclass
class InstrumentationResult:
    snippet:   str
    snapshots: List[Snapshot]
    metadata:  Dict
```

### 4.8 AnalysisResult (V2 output)
```python
@dataclass
class AnalysisResult:
    v1:             InstrumentationResult
    taint_sink_hits: List[Dict]
    dynamic_ran:    bool
    warnings:       List[str]
    snippet_labels: Dict[str, int]   # {cwe: 1} — authoritative final labels
    label_sources:  Dict[str, dict]  # {cwe: {source, rule_id, line, sink_fn}}
```

`label_sources` tracks provenance: `source` is one of `"semgrep"`, `"taint"`, `"dynamic"`.

---

## 5. Layer 1 — Static C-field Analysis (`pipeline/static.py`)

**Entry**: `analyze_snippet_static(source, language) -> InstrumentationResult`

**Visitor**: `_SnapshotExtractor(ast.NodeVisitor)` walks the AST:
- On every `FunctionDef`: records a snapshot with the current call stack, tags computed from the function name, and calls made inside the body via `_collect_local_calls()`.
- On every `Call` node: records a snapshot with tags computed from the call target name.

**Tag computation**:
- `_classify_function_name(name)` → checks `_FUNC_TAGS` dict (e.g., `"encrypt"` → `{"data_encryption"}`)
- `_classify_call_target(dotted_name)` → checks `_PATTERN_TAGS` dict (e.g., `"subprocess.run"` → `{"dangerous_function"}`, `"hashlib.md5"` → `{"weak_crypto_primitive", "hash_function"}`)

This layer runs for both Python and C/C++. C/C++ uses a regex-based AST approximation (no AST parser).

---

## 6. Layer 2 — Shadow Taint Propagation (`taint/propagator.py`)

**Entry**: `TaintPropagator(sources, sinks, sanitizers, detectors=None).visit(tree)`

### 6.1 TaintValue (`taint/value.py`)
```python
@dataclass
class TaintValue:
    taints:  frozenset   # set of taint kind strings
    sources: List[Tuple[int, str]]  # [(line, name)]

    @property
    def is_tainted(self): return bool(self.taints)
    def merge(self, other): return TaintValue(self.taints | other.taints, ...)
```

Taint kinds: `http_param`, `http_body`, `http_header`, `http_cookie`, `file_upload`, `cli_arg`, `env_var`, `stdin`, `file_content`, `param` (generic function parameter).

### 6.2 TaintEnvironment (`taint/env.py`)
Scope-aware dict: `env.get(name)` walks parent chain; `env.set(name, val)` writes to current scope. `env_stack` maintained as a list; function entry pushes, exit pops.

### 6.3 Expression Evaluation (eval_expr dispatch)
The propagator implements `_eval_<NodeType>` for every expression type:
- `_eval_Constant` → clean `TaintValue()`
- `_eval_Name` → `env.get(name)`
- `_eval_Attribute` → checks source patterns via `match_source(dotted_name)`, falls back to base object taint
- `_eval_Subscript` → checks `pattern.[]` source patterns, merges base + slice taint
- `_eval_BinOp` → merge left + right (string concat propagates taint)
- `_eval_JoinedStr` → union taint of all `FormattedValue` interpolations (f-strings)
- `_eval_Call` → `_eval_call()`: sink check → sanitizer check → source check → default arg propagation
- `_eval_IfExp` → merge body + orelse (over-approximate ternary)
- `_eval_BoolOp` → merge all operands
- `_eval_List/Tuple/Set` → merge all elements
- `_eval_Dict` → merge all keys + values
- `_eval_NamedExpr` → walrus operator: evaluate and bind

### 6.4 Call Evaluation (`_eval_call`)
Order of checks:
1. **Sink**: `match_sink(func_name, sinks)`. If matched and `sink_when` precondition met (e.g., `shell=True` kwarg), and a tainted arg flows in → append to `self.sink_hits`.
2. **Sanitizer**: `match_sanitizer(func_name, sanitizers)`. If matched → return clean `TaintValue()` for the call's return value. The sanitizer cleans the RETURN VALUE only; the original variable is unchanged.
3. **Source**: `match_source(func_name, sources)`. If matched → return new `TaintValue(kind=...)`.
4. **Default propagation**: merge taint from all args + receiver object (for method calls like `term.strip()`).

### 6.5 Statement Visitors
- `visit_Assign`: evaluate RHS, propagate to target(s), record at line
- `visit_AugAssign`: merge old value with RHS taint (`x += tainted` preserves both)
- `visit_FunctionDef`: push new scope; mark all parameters with `"param"` or `"cli_arg"` taint kind. Functions named `main`, `run`, `handle`, `handler`, `process`, `execute`, `dispatch`, `entrypoint` get `cli_arg` instead of `param` — this taint kind passes the `_UNTRUSTED_TAINT_KINDS` gate, preventing FP on internal helpers.
- `visit_Return`: evaluate return value; dispatch to each `SpecialSinkDetector.on_return()`
- `visit_If`: sequential — visits body then orelse (no branch-merge; performance decision)
- `visit_For`: propagates iterator taint to loop variable
- `visit_While`: sequential
- `visit_With`: evaluates context manager, binds `as` variable
- `visit_Try`: sequential body → handlers → orelse
- `visit_Match`: uses `_visit_branches()` — proper merge semantics so taint from any case survives

### 6.6 `_visit_branches()` — Merge Semantics
```python
def _visit_branches(self, branches):
    pre = dict(self.env.bindings)
    merged = dict(pre)
    for stmts in branches:
        self.env.bindings = dict(pre)  # reset to pre-branch state
        for stmt in stmts:
            self.visit(stmt)
        for name, val in self.env.bindings.items():
            merged[name] = merged.get(name, TaintValue()).merge(val)
    self.env.bindings = merged
```
Used only for `visit_Match`. NOT applied to `visit_If` — applying it there caused severe performance regression (every `if` statement in 1230 benchmark files copied env bindings twice).

### 6.7 Taint Kind Tiering (in `pipeline/full.py`)

Two tiers control false-positive filtering:

**`_UNTRUSTED_TAINT_KINDS`**: `{http_param, http_body, http_header, file_upload, cli_arg, env_var, stdin, file_content}` — sink hits whose `tainted_with` intersects this set are promoted unconditionally.

**`_EXTERNAL_INPUT_KINDS`**: same minus `file_content` — used for the **relaxed gate**: if ANY variable in the snippet has one of these kinds, `param`-tainted sinks are also promoted. This allows `main(user_input) → search_products(term) → cursor.execute(query)` to fire CWE-89, while `verify_file(filepath) → open(filepath)` does NOT fire CWE-22 (no external input present).

### 6.8 Taint Records
After visiting, the propagator exposes:
- `propagator.taint_by_line: Dict[int, Dict[str, TaintValue]]` — per-line taint state
- `propagator.sink_hits: List[Dict]` — each with `{line, sink_kind, cwe, sink_function, tainted_with, sources}`

---

## 7. Special Sink Detectors (`taint/special_sinks/`)

### 7.1 SpecialSinkDetector Base (`base.py`)
```python
class SpecialSinkDetector:
    def on_enter_function(self, node, propagator): pass
    def on_exit_function(self, node, propagator): pass
    def on_return(self, node, propagator, ret_taint) -> Optional[Dict]: return None
```
All three hooks are called by `TaintPropagator` at the appropriate AST nodes. Returned dicts from `on_return` are appended to `propagator.sink_hits`.

### 7.2 XSSDetector (`xss.py`) — CWE-79
Detects tainted `return` statements from Flask/FastAPI/Django web route handlers.

**Why needed**: The OWASP Benchmark XSS pattern uses `return RESPONSE` (not a function call), so YAML sink patterns (`make_response`, `*.write`, etc.) don't fire. The return sink requires a specialized detector.

**Mechanism**:
- `_route_stack: List[bool]` — pushed `True` on `on_enter_function` when decorator list contains a recognized route decorator suffix (`route`, `get`, `post`, `put`, `delete`, `patch`, `head`, `options`).
- `on_return`: fires if currently inside a route (`_route_stack[-1]`) AND `ret_taint.taints & _WEB_INPUT_KINDS` (`http_param`, `http_body`, `http_header`, `http_cookie`, `file_upload`).
- Returns: `{line, sink_kind: "xss", cwe: "CWE-79", sink_function: "return", tainted_with, sources}`

### 7.3 Adding New Detectors
1. Create `taint/special_sinks/<name>.py` with a class extending `SpecialSinkDetector`.
2. Import it in `taint/special_sinks/__init__.py` and add to `all_detectors()`.
3. No changes needed in `propagator.py` or `pipeline/full.py`.

---

## 8. Taint Specifications (`specs/taint_specs.yaml`)

### 8.1 Sources (produce taint)
Pattern → taint kind mapping using fnmatch wildcards:

| Kind | Examples |
|------|---------|
| `stdin` | `input`, `sys.stdin.read` |
| `cli_arg` | `sys.argv`, `sys.argv.[]` |
| `env_var` | `os.environ.get`, `os.getenv` |
| `http_param` | `*.args.get`, `*.form.get`, `request.args.get`, `*.cookies.get` |
| `http_body` | `*.json`, `*.get_json`, `*.data`, `request.get_json` |
| `http_header` | `*.headers.get`, `request.headers.get` |
| `file_upload` | `*.files.get`, `*.files.[]` |
| `file_content` | `*.read`, `*.readline`, `*.readlines` |

Flask, Django, FastAPI patterns all covered. Also covers direct module-level Flask request aliases (`request.args.get`, etc.).

### 8.2 Sinks (consume taint — records hit)
Each sink has `pattern`, `kind`, `cwe`, optional `arg_position`, optional `sink_when`:

| CWE | Kind | Examples |
|-----|------|---------|
| CWE-89 | sql | `cursor.execute`, `*.execute`, `*.executemany`, `session.execute`, `engine.execute` |
| CWE-78 | shell | `os.system`, `os.popen`, `subprocess.run(shell=True)`, `subprocess.call(shell=True)` |
| CWE-676 | shell | `os.execl`…`os.execvpe`, `os.spawnl`…`os.spawnvpe` |
| CWE-94 | code | `eval`, `exec`, `compile`, `jinja2.Template`, `render_template_string` |
| CWE-22 | filesystem | `open`, `os.open`, `send_file`, `send_from_directory`, `pathlib.Path`, `shutil.*` |
| CWE-502 | deserialize | `pickle.load`, `pickle.loads`, `yaml.load`, `yaml.unsafe_load`, `torch.load`, `joblib.load` |
| CWE-918 | http_client | `requests.get/post`, `urllib.request.urlopen`, `httpx.get`, `aiohttp.*.get` |
| CWE-611 | xml | `xml.etree.ElementTree.parse`, `lxml.etree.parse`, `xml.dom.minidom.parse` |
| CWE-79 | xss | `render_template_string`, `make_response`, `Response`, `HttpResponse`, `*.write` |
| CWE-90 | ldap | `*.search_s`, `*.search_ext_s`, `ldap3.Connection.search` |
| CWE-643 | xpath | `*.xpath`, `*.find`, `*.findall`, `lxml.etree.XPath` |
| CWE-601 | redirect | `redirect`, `flask.redirect`, `HttpResponseRedirect` |

`sink_when` supports:
- `kwarg_equals: {shell: true}` — only fires if `shell=True` is passed
- `kwarg_equals: {allow_pickle: true}` — for `numpy.load`
- `kwarg_present: [_external]` — for `url_for` with `_external` kwarg

### 8.3 Sanitizers (clean taint)
Return a clean `TaintValue()` for the call's return value when matched:
- `shlex.quote`, `shlex.join` — shell injection protection
- `os.path.basename`, `os.path.abspath` — path traversal protection
- `html.escape`, `markupsafe.escape`, `cgi.escape` — XSS protection
- `re.escape` — regex injection protection
- `urllib.parse.quote`, `urllib.parse.quote_plus` — URL encoding
- `bleach.clean` — HTML sanitization
- `sqlite3.escape_string` — SQL escaping

---

## 9. Layer 0 — Semgrep Integration (`semgrep/scanner.py`)

**Entry**: `scan_file(source: str) -> List[Dict]`

Writes source to a temp file, runs `semgrep --config semgrep_rules/ --json` as a subprocess, parses JSON output.

Each returned candidate dict:
```python
{
    "cwe":        "CWE-89",
    "rule_id":    "execsae.injection.sql-injection",
    "line_start": 26,
    "line_end":   26,
    "col_start":  4,
    "col_end":    30,
    "severity":   "ERROR",
    "metavars":   {"$QUERY": {"abstract_content": "..."}},
    "message":    "...",
}
```

`batch_scan(sources: List[str]) -> List[List[Dict]]` — runs all sources in a single Semgrep invocation for performance.

**Candidate attachment** (`pipeline/full.py:_attach_semgrep_candidates`): Maps each candidate to any snapshot whose `line_no` falls in `[line_start, line_end]`. A candidate can appear on multiple snapshots.

**Lifecycle candidates** are NOT from Semgrep — they are generated by `_generate_lifecycle_candidates()` from L-field state and use `rule_id` prefix `execsae.lifecycle.*` to distinguish them in the merger.

---

## 10. Layer 3 — Dynamic Instrumentation (`dynamic/`)

### 10.1 Entry (`dynamic/__init__.py`)
```python
run_dynamic_analysis(source, fn_names) -> (collector, stub_registry, lifecycle_tracker)
```
1. Installs stubs (StubRegistry)
2. Installs lifecycle hooks (LifecycleTracker)
3. Compiles and execs the source in an isolated namespace
4. Attaches `sys.settrace` trace callback (StateCollector)
5. Calls each defined function with mock arguments
6. Restores all hooks

`list_defined_functions(source)` — parses AST to find top-level function names.

### 10.2 StateCollector (`dynamic/tracer.py`)
Attached via `sys.settrace`. On every `"call"` and `"line"` event:
- Captures `frame.f_locals` as `{var: repr(val)}`
- Stores as `CapturedState(line_no, local_vars, func_name, event)`

`get_states_by_line() -> Dict[int, List[CapturedState]]`

Used by `_apply_value_fields()` to populate `snap.V` with the last-captured state at each snapshot line.

### 10.3 StubRegistry (`dynamic/stubs.py`)
Monkey-patches dangerous functions with safe stubs before exec. Each stub records calls to `self.calls` list: `{name, args: [repr(a)], kwargs: {k: repr(v)}, line_no}`. Stubs replaced:
- `subprocess.run`, `subprocess.call`, `subprocess.Popen`, `subprocess.check_output`
- `os.system`, `os.popen`
- `sqlite3.connect`, `cursor.execute`
- `open`, `io.open`, `codecs.open`
- `hashlib.md5`, `hashlib.sha1`, `random.randint`, `random.random`, `random.choice`
- `eval`, `exec`

`_apply_stub_call_sites()` creates synthetic snapshots for stub call lines not already in the snapshot list.

### 10.4 LifecycleTracker (`dynamic/lifecycle.py`)
Monkey-patches `builtins.open` and `threading.Lock`:

**File tracking**: `_TrackedFile` wraps each opened file. On open: `open_files.add(id)`. On `.close()` or `__exit__`: `open_files.discard(id)`, `closed_files.add(id)`.

**Lock tracking**: `_TrackedLock` wraps each lock. On `.acquire()`: `held_locks.add(id)`. On `.release()`: `held_locks.discard(id)`, `released_locks.add(id)`.

`get_state()` returns `{open_files, closed_files, held_locks, released_locks}` — sets of string IDs.

L-field state is the same for ALL snapshots (global end-state), set by `_apply_lifecycle_fields()`.

---

## 11. Layer 4 — Merge and Label

### 11.1 `pipeline/merger.py` — Three-pass merge

**Pass 1 — Semgrep candidates via verifier chains**:
For each snapshot's `semgrep_candidates` (excluding `execsae.lifecycle.*`):
- Normalize CWE ID via `labeling.cwe_aliases.normalize()`
- Get verifier chain via `labeling.verifier_registry.get_chain(cwe)`
- Run ALL verifiers: `all(v.verify(snap, candidate, snippet) for v in chain)`
- If all pass → `snippet_labels[cwe] = 1`, `label_sources[cwe] = {source: "semgrep", ...}`

**Pass 2 — Taint-only CWEs**:
For each snapshot, iterate `snap.T.sinks_reached: Set[(sink_fn, cwe, line)]`:
- If `cwe not in result` → `result[cwe] = 1`, `label_sources[cwe] = {source: "taint", sink_fn, line}`

**Pass 3 — Lifecycle CWEs**:
For each snapshot's `semgrep_candidates` where `rule_id.startswith("execsae.lifecycle")`:
- Run verifier chain (ResourceLeakVerifier or LockLeakVerifier)
- If pass → `result[cwe] = 1`, `label_sources[cwe] = {source: "dynamic", ...}`

### 11.2 `pipeline/full.py` — Pass 4 (off-snapshot direct labeling)

After `_merger_merge()`, handles sink hits from `SpecialSinkDetector.on_return()` that land on lines WITHOUT snapshots (return statements are not snapshot points):

```python
snapshot_lines = {s.program_point.line_no for s in v1_result.snapshots}
for hit in propagator.sink_hits:
    if hit["line"] in snapshot_lines:
        continue  # already handled via T.sinks_reached in Pass 2
    cwe = hit.get("cwe", "")
    if not cwe or cwe in snippet_labels:
        continue
    if hit.get("tainted_with", set()) & _UNTRUSTED_TAINT_KINDS:
        snippet_labels[cwe] = 1
        label_sources[cwe] = {source: "taint", line, sink_fn}
```

This is the primary path for CWE-79 detection: `XSSDetector.on_return()` records hits at `return` statement lines, which are not snapshot lines, so Pass 4 promotes them.

---

## 12. Verifier System (`labeling/verifiers.py`, `labeling/verifier_registry.py`)

### 12.1 Verifier Interface
```python
class Verifier(ABC):
    def verify(self, snap: Snapshot, candidate: Dict, snippet: str) -> bool: ...
```

### 12.2 All 14 Verifier Classes

| Class | Logic |
|-------|-------|
| `AlwaysTrueVerifier` | Returns `True` always — for CWEs where Semgrep finding is sufficient |
| `IntrinsicVerifier` | Checks C-field tags contain any of `required_tags` — confirms the call is security-relevant |
| `TaintVerifier` | Checks `snap.T.sinks_reached` is non-empty OR any variable in `snap.T.tainted_with` has a relevant kind |
| `LiteralArgVerifier` | Checks if a literal string arg is passed at the call site (e.g., `md5("hardcoded_salt")`) |
| `SanitizerAbsenceVerifier` | Checks that no sanitizer call appears in the snippet for the CWE's category |
| `ResourceLeakVerifier` | Checks `snap.L.open_files` is non-empty (file opened but not closed) |
| `LockLeakVerifier` | Checks `snap.L.held_locks` is non-empty (lock acquired but not released) |
| `BufferOverflowVerifier` | Checks V-field for `strcpy`, `sprintf`, `gets` call with a string arg |
| `WeakCryptoVerifier` | Checks `snap.T.tainted_with` or `snap.C.tags` indicates weak hash/cipher |
| `CommandInjectionVerifier` | Checks taint flows to shell sink AND `shell=True` is present |
| `SQLInjectionVerifier` | Checks taint flows to SQL sink AND no parameterized query (no `?` or `%s`) |
| `PathTraversalVerifier` | Checks taint flows to filesystem sink AND no `os.path.abspath`/`basename` sanitizer |
| `DeserializationVerifier` | Checks `snap.C.tags` contains `deserialization_sink` AND taint flows in |
| `XSSVerifier` | Checks taint flows to XSS sink AND no HTML-escape sanitizer |

### 12.3 VERIFIER_REGISTRY (`labeling/verifier_registry.py`)
Maps 26+ CWEs to ordered verifier chains. Key examples:

```python
VERIFIER_REGISTRY = {
    "CWE-89":  [IntrinsicVerifier({"sql_sink"}), TaintVerifier()],
    "CWE-78":  [IntrinsicVerifier({"dangerous_function"}), CommandInjectionVerifier()],
    "CWE-22":  [IntrinsicVerifier({"filesystem_sink"}), TaintVerifier(), SanitizerAbsenceVerifier()],
    "CWE-502": [IntrinsicVerifier({"deserialization_sink"}), AlwaysTrueVerifier()],
    "CWE-79":  [XSSVerifier()],
    "CWE-327": [WeakCryptoVerifier()],
    "CWE-330": [IntrinsicVerifier({"weak_rng_source"}), AlwaysTrueVerifier()],
    "CWE-401": [ResourceLeakVerifier()],
    "CWE-667": [LockLeakVerifier()],
    "CWE-94":  [IntrinsicVerifier({"code_execution_sink"}), TaintVerifier()],
    "CWE-611": [IntrinsicVerifier({"xml_parser"}), AlwaysTrueVerifier()],
    "CWE-601": [TaintVerifier()],
    "CWE-918": [TaintVerifier()],
}
```

All verifiers in a chain must pass (AND logic). `get_chain(cwe)` returns `[AlwaysTrueVerifier()]` for unknown CWEs.

---

## 13. CWE Coverage Summary

The pipeline can detect the following CWEs (via the combination of Semgrep + taint + lifecycle):

| CWE | Name | Primary Detection Path |
|-----|------|----------------------|
| CWE-22 | Path Traversal | Taint → filesystem sink + SanitizerAbsenceVerifier |
| CWE-78 | OS Command Injection | Taint → shell sink (shell=True) |
| CWE-79 | XSS | XSSDetector (tainted return from route) + Pass 4 |
| CWE-89 | SQL Injection | Taint → cursor.execute + TaintVerifier |
| CWE-90 | LDAP Injection | Taint → ldap.search_s |
| CWE-94 | Code Injection | Taint → eval/exec/jinja2.Template |
| CWE-327 | Weak Crypto | Semgrep (hashlib.md5/sha1) + WeakCryptoVerifier |
| CWE-328 | Reversible Hash | Semgrep + IntrinsicVerifier(hash_function) |
| CWE-330 | Weak RNG | Semgrep (random.randint) + IntrinsicVerifier |
| CWE-401 | Resource Leak | LifecycleTracker: open_files non-empty |
| CWE-502 | Deserialization | Semgrep (pickle.loads) + DeserializationVerifier |
| CWE-601 | Open Redirect | Taint → redirect() |
| CWE-611 | XXE | Semgrep (xml.etree.parse) + IntrinsicVerifier |
| CWE-614 | Insecure Cookie | Semgrep + AlwaysTrueVerifier |
| CWE-643 | XPath Injection | Taint → *.xpath |
| CWE-667 | Lock Misuse | LifecycleTracker: held_locks non-empty |
| CWE-676 | Dangerous Function | Taint → os.execl/execv family |
| CWE-918 | SSRF | Taint → requests.get/post |

---

## 14. Display System (`run.py`)

**Entry**: `display(source, language, show_safe_cwes, dynamic)`

Uses `rich` library for terminal output. Two modes:

### 14.1 CWE Label Table (V2 only)
Shows all detected CWEs with provenance, plus REJECTED Semgrep candidates:

```
│    │ CWE     │ Source  │ Detail                 │ Verdict  │
├────┼─────────┼─────────┼────────────────────────┼──────────┤
│ ⚠  │ CWE-89  │ taint   │ line 26  cursor.exec   │ DETECTED │  ← bold red
│ ⚠  │ CWE-79  │ semgrep │ line 42  xss-route     │ DETECTED │  ← bold red
│ –  │ CWE-89  │ semgrep │ line 26  sql-injection  │ REJECTED │  ← dim (verifier failed)
```

REJECTED rows: Semgrep candidates NOT in `snippet_labels` (failed the verifier chain). Deduplicated by `(cwe, rule_id)`. Added to same table as dim rows for visibility.

### 14.2 Per-Snapshot Panels
Each snapshot gets a `rich.Panel` showing:
- **C-field**: call stack, tags, local_calls
- **V-field**: up to 6 meaningful variables (filters out `<module>`, `<function>`, `<built-in>` reprs)
- **T-field**: `tainted={var1, var2}  sink_hits=N`
- **L-field**: `open_files=N  held_locks=N`
- **semgrep**: `✓ CWE-89` (verified — green) or `✗ CWE-89` (rejected — dim red) for each candidate at that line

### 14.3 Summary Line
Plain-text `Labels: CWE-89  CWE-78` — grep-able by benchmark runner via stdout.

---

## 15. Benchmark Evaluation

### 15.1 `run_benchmark.py`
Runs ExecSAE against OWASP Benchmark Python:
- Ground truth from `expectedresults-0.1.csv`: `{test_name: {category, real_vuln, cwe}}`
- Runs `python run.py <file> [--dynamic]` as subprocess per test (120s timeout)
- Parses `Labels:` line from stdout to get detected CWEs
- Computes TP/TN/FP/FN per test; reports overall + per-category metrics (Accuracy, Precision, Recall, F1, FPR)
- Supports `--workers N` (parallel), `--resume` (skip already-done), `--no-dynamic`

### 15.2 `run_benchmark_semgrep.py`
Semgrep-only baseline for comparison. Same CSV parsing and metrics.

### 15.3 Metrics
```
Acc  = (TP+TN)/(TP+TN+FP+FN)
Prec = TP/(TP+FP)
Rec  = TP/(TP+FN)
F1   = 2*Prec*Rec/(Prec+Rec)
FPR  = FP/(FP+TN)
```

---

## 16. Key Design Decisions

### 16.1 Snapshot Only at FunctionDef and Call
Rationale: these are the semantically meaningful points — function boundaries define scope, call sites are where dangerous operations occur. Taking one snapshot per line would produce 10× more data with little added signal. ~40 snapshots per typical OWASP benchmark file.

### 16.2 Taint Kind Tiering (`param` vs `cli_arg` vs `http_param`)
**Problem**: Marking all function parameters as `param`-tainted caused false positives on internal helpers like `verify_file(filepath) → open(filepath)`.

**Solution**: Entry-point functions (`main`, `handle`, etc.) get `cli_arg`; internal functions get `param`. The `_UNTRUSTED_TAINT_KINDS` gate only promotes sinks tainted with `cli_arg`, `http_param`, etc. — not bare `param`. The relaxed gate allows `param`-tainted sinks only when the snippet also has an untrusted source somewhere.

### 16.3 SpecialSinkDetector Plugin System
**Problem**: CWE-79 XSS via `return` from Flask routes cannot be detected by YAML sink patterns (no function call involved).

**Solution**: Plugin system with three hooks (`on_enter_function`, `on_exit_function`, `on_return`). CWE-specific logic lives in separate files. The propagator calls all registered detectors at each hook point. New CWE-specific detectors can be added without modifying propagator.

### 16.4 Pass 4 for Off-Snapshot Sink Hits
**Problem**: `return` statements are not snapshot lines, so `XSSDetector` hits landing there were not attached to any snapshot, and the old nearest-snapshot fallback polluted snapshot T-fields incorrectly.

**Solution**: After merger Pass 1–3, scan `propagator.sink_hits` for hits at non-snapshot lines. Promote directly to `snippet_labels` if `tainted_with & _UNTRUSTED_TAINT_KINDS`. No snapshot needed.

### 16.5 `visit_If` Sequential (No Branch Merge)
**Problem**: Applying `_visit_branches` to `visit_If` caused severe performance regression (~5× slower on 1230 benchmark files).

**Decision**: Revert `visit_If` to sequential semantics (later branch overwrites earlier in env). Keep `_visit_branches` only for `visit_Match`, which is needed for CWE-79 match-statement patterns but is rare enough not to cause performance issues.

### 16.6 Sanitizer Scope
Sanitizers clean the RETURN VALUE of the sanitizer call, not the original variable. `x = shlex.quote(bar)` → `x` is clean, `bar` is still tainted. If the code later does `cursor.execute(bar)` instead of `cursor.execute(x)`, the sink still fires.

### 16.7 REJECTED Rows Visibility
Semgrep candidates that fire but fail the verifier chain were previously invisible. Now shown as dim `REJECTED` rows in the label table so the analyst can understand which Semgrep rules fired and why they were rejected (failed taint/intrinsic verification).

### 16.8 label_sources Provenance
Every detected CWE records `{source: "semgrep"|"taint"|"dynamic", rule_id, line, sink_fn}`. This allows understanding which evidence stream produced each label, debugging FP/FN, and display differentiation in the rich table.

---

## 17. Sanitizer False-Positive Cases (Known Limitations)

**BenchmarkTest00259**: Has a ternary `x = safe if condition else tainted`. The ternary evaluator `_eval_IfExp` merges both branches (over-approximation), so `x` remains tainted even if the safe branch runs. This causes a false positive — the pipeline labels the file as vulnerable when the safe value is always selected at runtime. There is no sanitizer call; it is purely an over-approximation artifact.

**BenchmarkTest00815**: Uses `urlparse(bar)` as an apparent sanitizer, but `urlparse` is not in the sanitizer list — it parses a URL but does not neutralize injection. The code passes the original `bar` (not the urlparse result) to `flask.redirect(bar)`, which is correctly identified as CWE-601. This is NOT a false positive — `bar` is actually passed to the redirect sink.

---

## 18. Full Execution Flow for V2 (`--dynamic`)

```
run.py::display(source, dynamic=True)
  └── pipeline.full::analyze_snippet(source)
        ├── pipeline.static::analyze_snippet_static(source)    → v1_result (C-field snapshots)
        ├── taint.specs::load_taint_specs()                    → sources, sinks, sanitizers
        ├── taint.propagator::TaintPropagator(...)             → auto-loads XSSDetector
        │     └── .visit(ast.parse(source))                    → taint_by_line, sink_hits
        ├── pipeline.full::_apply_taint_fields(snapshots, propagator)   → snap.T
        ├── dynamic::run_dynamic_analysis(source, fn_names)
        │     ├── stubs.StubRegistry.install()
        │     ├── lifecycle.LifecycleTracker.install_file/lock_tracking()
        │     ├── exec(compiled, ns)
        │     ├── sys.settrace → StateCollector
        │     └── call each defined function with mock args
        ├── pipeline.full::_apply_value_fields(snapshots, collector)    → snap.V
        ├── pipeline.full::_apply_lifecycle_fields(snapshots, tracker)  → snap.L
        ├── pipeline.full::_apply_stub_call_sites(snapshots, registry)
        ├── semgrep.scanner::scan_file(source)                 → semgrep_candidates
        ├── pipeline.full::_attach_semgrep_candidates(snapshots, candidates)
        ├── pipeline.full::_generate_lifecycle_candidates(snapshots)    → lifecycle_candidates
        ├── pipeline.merger::merge(snapshots, snippet)         → Pass 1+2+3
        └── pipeline.full::Pass 4 (off-snapshot sink hits)    → snippet_labels, label_sources
```

---

## 19. Test Suite

15 developer regression tests in `tests/test1.py` … `test15.py` plus `test_all_fields.py` and `test_taint_complex.py`. Run via `bash run_all.sh` or individual `python run.py tests/testN.py --dynamic`.

Key test coverage:
- **test1**: clean file — no CWE (FP prevention check)
- **test2**: SQL injection via `main()` param → CWE-89
- **test3**: shell injection with `shell=True` → CWE-78
- **test5**: resource leak (file opened, not closed) → CWE-401
- **test9**: weak crypto (hashlib.md5) + subprocess → CWE-327, CWE-78
- **test14**: XSS via Flask route return → CWE-79
- **test15**: lock misuse → CWE-667
