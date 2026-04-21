# ExecSAE Execution State — Field Pipeline Reference

Each snapshot printed by `run.py` carries four fields: **C**, **V**, **T**, **L**.  
This document walks every field from raw input → processing function → printed output.

---

## Overview: what runs and when

```
python run.py test.py --dynamic
        │
        ▼
run.py :: display()
        │
        ├─ Layer 1 ─ pipeline/static.py :: analyze_snippet_static()   → C field (snap.labels = {})
        │
        ├─ Layer 2 ─ taint/propagator.py :: TaintPropagator.visit()   → T field
        │
        ├─ Layer 3 ─ dynamic/tracer.py :: StateCollector               → V field
        │            dynamic/lifecycle.py :: LifecycleTracker          → L field
        │
        ├─ Layer 0 ─ semgrep/scanner.py :: scan_file()                 → snap.semgrep_candidates
        │            pipeline/full.py :: _generate_lifecycle_candidates() → CWE-401/667 candidates
        │            pipeline/full.py :: _attach_semgrep_candidates()
        │
        └─ Layer 4 ─ pipeline/merger.py :: merge()                     → snippet_labels (authoritative)
                     Pass 1: Semgrep candidates → verifier chains → confirm/reject
                     Pass 2: snap.T.sinks_reached → taint-only CWEs
                     Pass 3: lifecycle candidates → CWE-401/667
```

> Layer 0 runs after Layers 1–3 so that T, V, and L are already populated
> when verifier chains run inside `merger.merge()`.

> `labeling/predicates.py` and `labeling/registry.py` have been deleted.
> `snap.labels = {}` always. All CWE labels come from the merger.

The layers run sequentially inside
`pipeline/full.py :: analyze_snippet()` (line 159).

Detail:

```
Layer 1  analyze_snippet_static()
         ↓
         WRITES: snap.C  (call context, tags)
         WRITES: snap.labels = {}  (always empty — no predicate system)

Layer 2  TaintPropagator.visit(tree)           ← pure AST walk, NO execution
         ↓
         WRITES: propagator.taint_by_line       ← {line: {var: TaintValue}}
         WRITES: propagator.sink_hits           ← [{line, cwe, fn, tainted_with}]
         ↓
         _apply_taint_fields(snapshots)
         WRITES: snap.T.tainted                 ← which vars are tainted at this line
         WRITES: snap.T.sinks_reached           ← confirmed taint-to-sink flows
                                                   set of (sink_fn, cwe, line) tuples

Layer 3  run_dynamic_analysis()                 ← actually RUNS the code
         ↓
         WRITES: snap.V  (variable values from sys.settrace)
         WRITES: snap.L  (open files / held locks from lifecycle tracker)

Layer 0  scan_file(source)                       ← Semgrep subprocess, Python only
         ↓
         WRITES: snap.semgrep_candidates          ← list of {cwe, rule_id, metavars, …}
                                                    attached by _attach_semgrep_candidates()
                                                    CWE IDs normalized via labeling/cwe_aliases.py
                                                    (e.g. CWE-95 → CWE-94)

         _generate_lifecycle_candidates(snapshots) ← CWE-401/667 bypass Semgrep
         ↓
         APPENDS to snap.semgrep_candidates        ← L-field leak candidates
                                                    rule_id starts with "execsae.lifecycle."

Layer 4  pipeline/merger.py :: merge(snapshots, snippet)
         ↓
         Pass 1: for each snap.semgrep_candidate (non-lifecycle):
                   chain = get_chain(cwe)
                   all(v.verify(snap, candidate, snippet)) → result[cwe] = 1
         Pass 2: for each (sink_fn, cwe, line) in snap.T.sinks_reached:
                   if cwe not in result → result[cwe] = 1
         Pass 3: for each lifecycle candidate in snap.semgrep_candidates:
                   chain = get_chain(cwe)
                   all(v.verify(snap, candidate, snippet)) → result[cwe] = 1
         ↓
         WRITES: result.snippet_labels           ← authoritative {cwe: 1} dict
```

---

## C Field — Call Context (Static)

### Input

Raw Python source string passed to:

```
pipeline/static.py :: analyze_snippet_static(source, language)  [line 441]
```

### What it does

**Step 1 — Parse**
```
pipeline/static.py :: analyze_snippet_static()
  └─ ast.parse(source)                         # Python stdlib
  └─ _collect_aliases(tree)   [line 247]       # builds import-alias map
                                               # e.g. "np" → "numpy"
```

**Step 2 — AST walk** via `_SnapshotExtractor(ast.NodeVisitor)`:

| Visitor | Fires when | Creates snapshot kind |
|---------|-----------|----------------------|
| `visit_FunctionDef` | sees `def foo():` | `FunctionDef` at the `def` line |
| `visit_Call` | sees a non-trivial call | `Call` at the call-site line |

For every `FunctionDef` snapshot:
- `C.stack` = list of enclosing function names, outermost first
- `C.local_calls` = all calls made directly inside the function body
  (via inner class `_DCC` — stops at nested `def`)
- `C.tags` = semantic security tags looked up from
  `_FUNC_TAGS` and `_PATTERN_TAGS`
- `C.enclosing_function` = the function's own name

For `Call` snapshots, `C.local_calls` contains only that single call name.

`snap.labels` is always `{}` — no predicate evaluation happens here.
CWE labels are produced in Layer 4 by `pipeline/merger.py`.

### Output printed

```
C  stack:         buffer_copy_unsafe
   tags:          ∅
   local_calls:   len, open, ...   (only shown for FunctionDef)
```

- `stack` — `" → ".join(c.stack)` or `"⟨module⟩"` if empty (`run.py` line 201)
- `tags` — colored tag badges (`run.py :: _render_tags()` line 64)
- `local_calls` — comma-separated, only shown for `FunctionDef` kind (`run.py` line 202)

---

## T Field — Taint Propagation (Static + AST)

### Input

Same source string, plus sink/source/sanitizer specs loaded from:
```
specs/taint_specs.yaml
  └─ loaded by taint/specs.py :: load_taint_specs()
```

Entry point in `pipeline/full.py :: analyze_snippet()` [line 195]:
```python
sources, sinks, sanitizers = load_taint_specs(taint_specs_path)
tree = ast.parse(source)
propagator = TaintPropagator(sources, sinks, sanitizers)
propagator.visit(tree)
```

### What it does

`taint/propagator.py :: TaintPropagator` [line 37] is an `ast.NodeVisitor`.  
It keeps a **stack of `TaintEnvironment`** objects (one per function scope).

**Expression evaluation** — `eval_expr(node)` [line 63]  
Dispatches to one of:

| Method | Node type | Taint rule |
|--------|-----------|-----------|
| `_eval_Constant` | string/number literal | always clean |
| `_eval_Name` | variable reference | look up current env |
| `_eval_Attribute` | `obj.attr` | check source spec; else propagate from `obj` |
| `_eval_Subscript` | `x[y]` | check source spec (`*.[]`); else propagate from `x` |
| `_eval_BinOp` | `x + y`, `x % y` | merge taint of both sides |
| `_eval_JoinedStr` | f-string | union of all `{expr}` interpolations |
| `_eval_Call` | function call | see below |

**Call evaluation** — `_eval_call(node)` [line 158]:

1. **Sink check** — `taint/specs.py :: match_sink(func_name, sinks)` → if any tainted arg flows into a sink, appends to `propagator.sink_hits`.
2. **Sanitizer check** — `match_sanitizer()` → return clean `TaintValue()`.
3. **Source check** — `match_source()` → return tainted `TaintValue`.
4. **Default** — propagate taint from receiver + all args to return value.

**Statement visitors** record taint state at every line:
```
propagator._record_taint_at_line(lineno)  [line 346]
  → propagator.taint_by_line[line_no] = {var: TaintValue, ...}
```

**Function parameters** are automatically tainted:
- Functions named `main`, `run`, `handle`, `handler`, `process` → kind `cli_arg`
- All other functions → kind `param`
(`visit_FunctionDef` [line 235])

**Merge into snapshots** — `pipeline/full.py :: _apply_taint_fields()` [line 257]:
```python
for snap in snapshots:
    line = snap.program_point.line_no
    taint_at_line = propagator.taint_by_line.get(line, {})
    t = TField()
    t.tainted = {var names with taint}
    t.tainted_with = {var: set of taint kinds}
    t.sources = {var: source description}
    # sink hits filtered by untrusted-source tiering:
    t.sinks_reached = {(sink_fn, cwe, line), ...}
    snap.T = t
```

Sink hits are only added to `T.sinks_reached` when the taint kind is in
`_UNTRUSTED_TAINT_KINDS` (http_param, cli_arg, stdin, env_var, file_content, file_upload, http_body, http_header) — OR when the snippet contains any external-input source (the "relaxed gate" for cross-function flows).

**Taint-only labeling** — `pipeline/merger.py :: merge()` Pass 2:  
Any CWE in `snap.T.sinks_reached` that was not already confirmed by Semgrep (Pass 1)
is added directly to `snippet_labels`. Each entry in `sinks_reached` is a
`(sink_function, cwe, line)` tuple.

### Output printed

```
T:  tainted={maybe_obj}  sink_hits=0
```
or
```
T:  ∅  (V2)
```

Rendering in `run.py` [line 232]:
- `tainted` — sorted set of variable names that carry taint at this line
- `sink_hits` — `len(t.sinks_reached)` — number of confirmed taint-to-sink flows

---

## V Field — Variable Values (Dynamic / Runtime)

### Input

The source string is compiled and executed live under `sys.settrace`.  
Entry via `pipeline/full.py :: analyze_snippet()` [line 211]:

```python
fn_names = list_defined_functions(source)      # dynamic/__init__.py [line 94]
collector, stub_registry, lifecycle_tracker = run_dynamic_analysis(source, fn_names)
_apply_value_fields(v1_result.snapshots, collector)
```

### What it does

**Phase 1 — Module-level execution**
```
dynamic/__init__.py :: run_dynamic_analysis()  [line 29]
  └─ compiled = compile(source, "<snippet>", "exec")
  └─ install_safe_stubs(registry)    # stubs for os.system, subprocess, etc.
  └─ tracker.install_file_tracking() # monkey-patch builtins.open
  └─ tracker.install_lock_tracking() # monkey-patch threading.Lock
  └─ sys.settrace(collector.make_trace_callback())
  └─ exec(compiled, {"__name__": "<snippet>"})
  └─ sys.settrace(None)
```

**Phase 2 — Auto-call (fuzz) every defined function**
```
dynamic/__init__.py :: run_dynamic_analysis()  [line 75]
  └─ sys.settrace(collector.make_trace_callback())
  └─ fuzz_call_functions(namespace, function_names)
  └─ sys.settrace(None)
```

`dynamic/driver.py :: fuzz_call_functions()` [line 105]:  
For each function, calls `_infer_fuzz_value(param_name, annotation)` [line 49] to
pick a smart argument based on the parameter name:

| Parameter name contains | Fuzz value |
|------------------------|-----------|
| `idx`, `index`, `pos` | `5` (int) |
| `denom`, `div`, `divisor` | `0` (zero — exercises divide-by-zero) |
| `arr`, `array`, `buf`, `src`, `dst` | `[1, 2, 3]` |
| `obj`, `maybe`, `ref`, `ptr` | `None` (exercises null-deref) |
| anything else | `"fuzz_str"` |

If the heuristic call raises `TypeError`, falls back through
`_FALLBACK_FUZZ_VALUES = ["fuzz_str", 42, 0, [1,2,3], {}, None, b"bytes"]`.

**Tracer callback** — `dynamic/tracer.py :: StateCollector` [line 28]:
```
make_trace_callback() [line 39]
  └─ returns _trace(frame, event, arg)
        if event == "line":
            _capture_frame_locals(frame)  [line 71]
                if frame.f_code.co_filename != "<snippet>":
                    return          # ignore stdlib frames
                local_vars = {k: safe_repr(v) for k,v in frame.f_locals}
                  (skips __dunder__ names, modules, functions, classes)
                stack = [f.f_code.co_name for f in snippet frames up the chain]
                collector.states.append(CapturedState(
                    line_no, function_name, local_vars, call_stack
                ))
```

The tracer fires on **lines inside function bodies**. It does **NOT** fire on
the `def` line because `sys.settrace` `line` events are only emitted for
executed statements.

**Merge into snapshots** — `pipeline/full.py :: _apply_value_fields()` [line 328]:

```python
states_by_line = collector.get_states_by_line()   # {line_no: [CapturedState, ...]}

for snap in snapshots:
    captured = states_by_line.get(snap.program_point.line_no)
    if captured:
        snap.V = VField(values=dict(captured[-1].local_vars), populated=True)
```

> **Known issue**: All `FunctionDef` snapshots show `V: ∅` because the tracer
> never fires at the `def` line. The fix is to look up captured states by
> `function_name` instead of line number for `FunctionDef`-kind snapshots.

### Output printed

```
V:  dst_size=10  src_length=28  payload='AAAA...X'
```
or
```
V:  ∅  (V2)         ← not yet populated
V:  ∅               ← populated but all values filtered out
```

Rendering in `run.py` [line 219]:
- Up to 6 variables shown as `name=value`
- Values whose repr starts with `<module`, `<function`, `<class`, `<built-in`, `<method`
  are skipped

---

## L Field — Lifecycle / Resource State (Dynamic)

### Input

Captured by `LifecycleTracker` during the same `run_dynamic_analysis()` call as V.
No separate execution phase — the tracker is installed as monkey-patches on top of
the same execution that captures V.

### What it does

**Installation** — `dynamic/lifecycle.py :: LifecycleTracker` [line 23]:

```
tracker.install_file_tracking()  [line 36]
  └─ replaces builtins.open with _TrackedFile
        _TrackedFile.__init__ → tracker.open_files.add(str(id(file_handle)))
        _TrackedFile.close()  → open_files.discard(id); closed_files.add(id)
        _TrackedFile.__exit__ → calls close()   (handles `with open(...)`)

tracker.install_lock_tracking()  [line 75]
  └─ replaces threading.Lock with _TrackedLock
        _TrackedLock.acquire() → tracker.held_locks.add(str(id(lock)))
        _TrackedLock.release() → held_locks.discard(id); released_locks.add(id)
        _TrackedLock.__exit__  → calls release()   (handles `with lock:`)
```

After all execution finishes, the final state is:
- `open_files` — handles opened but **never closed** (leaked)
- `closed_files` — handles that were properly closed
- `held_locks` — locks acquired but **never released** (leaked)
- `released_locks` — locks that were properly released

**Merge into snapshots** — `pipeline/full.py :: _apply_lifecycle_fields()` [line 344]:
```python
state = tracker.get_state()   # {open_files, closed_files, held_locks, released_locks}
l = LField(
    open_files=state["open_files"],
    closed_files=state["closed_files"],
    held_locks=state["held_locks"],
    released_locks=state["released_locks"],
    populated=True,
)
for snap in snapshots:
    snap.L = l      # same L object assigned to ALL snapshots
```

> Note: the same `LField` is attached to **every** snapshot because lifecycle
> state is global across the entire execution (not per-line).

### Output printed

```
L:  open_files=1  held_locks=0
```
or
```
L:  ∅  (V2)
```

Rendering in `run.py` [line 240]:
- `open_files` — count of file handles still open at end of execution
- `held_locks` — count of locks still held at end of execution

---

## Layer 0 — Semgrep Candidates

### Input

Same source string. Runs after Layers 1–3 so T, V, L are already populated.

```python
# pipeline/full.py :: analyze_snippet()
from semgrep.scanner import scan_file
semgrep_candidates = scan_file(source)        # semgrep/scanner.py
_attach_semgrep_candidates(snapshots, semgrep_candidates)
lifecycle_candidates = _generate_lifecycle_candidates(snapshots)
for snap in snapshots:
    snap.semgrep_candidates.extend(lifecycle_candidates)
```

### What it does

**`scan_file(source)`** — `semgrep/scanner.py`:
1. Writes source to a temp file
2. Runs `semgrep scan --json --quiet --no-git-ignore --disable-version-check --metrics=off`
   with configs `p/python`, `p/security-audit`, and `rules/execsae_custom.yaml`
3. Parses JSON output → extracts CWE IDs from rule metadata (or rule ID), plus metavar bindings
4. Normalizes CWE IDs via `labeling/cwe_aliases.py` (`normalize()`) — e.g. CWE-95 → CWE-94
5. Returns list of candidate dicts: `{cwe, rule_id, line_start, line_end, metavars, severity, message}`

**`_attach_semgrep_candidates(snapshots, candidates)`** — maps each candidate to all
snapshots whose `program_point.line_no` falls within `[line_start, line_end]`.

**`_generate_lifecycle_candidates(snapshots)`** — generates CWE-401/667 candidates
**directly from L-field state**, bypassing Semgrep entirely (Semgrep cannot detect
runtime resource leaks):
- `l.open_files` non-empty → CWE-401 candidate at that snapshot's line
- `l.held_locks` non-empty → CWE-667 candidate at that snapshot's line

### Output on snapshot

`snap.semgrep_candidates` is a list (often empty for clean code) not directly
printed, but consumed by Layer 4c verifiers.

---

## Layer 4 — Merge + Label (merger.py)

### Input

`snap.semgrep_candidates` (from Layer 0) and fully populated `snap.T/V/L` fields.

```python
# pipeline/merger.py :: merge(snapshots, snippet)
from labeling.cwe_aliases import normalize
from labeling.verifier_registry import get_chain

result = {}

# Pass 1: verify Semgrep candidates via verifier chains
for snap in snapshots:
    for candidate in snap.semgrep_candidates:
        if candidate["rule_id"].startswith("execsae.lifecycle"):
            continue
        cwe = normalize(candidate["cwe"])
        chain = get_chain(cwe)
        if all(v.verify(snap, candidate, snippet) for v in chain):
            result[cwe] = 1

# Pass 2: taint-only CWEs not already in Pass 1
for snap in snapshots:
    for (sink_fn, cwe, line) in snap.T.sinks_reached:
        if cwe not in result:
            result[cwe] = 1

# Pass 3: lifecycle candidates from L-field
for snap in snapshots:
    for candidate in snap.semgrep_candidates:
        if candidate["rule_id"].startswith("execsae.lifecycle"):
            cwe = candidate["cwe"]
            chain = get_chain(cwe)
            if all(v.verify(snap, candidate, snippet) for v in chain):
                result[cwe] = 1
```

### Verifier registry

`labeling/verifier_registry.py` maps each CWE to a **verifier chain**.
ALL verifiers in the chain must return `True` for the candidate to be confirmed.

| CWE | Chain | Evidence required |
|-----|-------|------------------|
| CWE-327 | `[IntrinsicVerifier()]` | Semgrep pattern IS the proof |
| CWE-89  | `[TaintVerifier("CWE-89")]` | T.sinks_reached must contain CWE-89 |
| CWE-78  | `[LiteralArgVerifier(), TaintVerifier("CWE-78")]` | arg not literal AND taint evidence |
| CWE-22  | `[SanitizerAbsenceVerifier([…]), TaintVerifier("CWE-22")]` | no sanitizer AND taint |
| CWE-502 | `[LiteralArgVerifier(), YamlSafeLoaderVerifier(), TaintVerifier("CWE-502")]` | |
| CWE-401 | `[ResourceLeakVerifier()]` | L.open_files non-empty |
| CWE-667 | `[LockLeakVerifier()]` | L.held_locks non-empty |
| CWE-369 | `[DivideByZeroVerifier()]` | V.values divisor == 0 |
| CWE-120 | `[BufferOverflowVerifier()]` | V.values dst_size < src_length |

Full table in `labeling/verifier_registry.py`.

### CWE alias normalization

`labeling/cwe_aliases.py :: normalize(cwe)` remaps Semgrep's CWE IDs to ExecSAE's:

| Semgrep | ExecSAE | Reason |
|---------|---------|--------|
| CWE-95  | CWE-94  | `eval()` / code injection |
| CWE-77  | CWE-78  | Shell injection variant |

Applied in `semgrep/scanner.py` at parse time, so all downstream code sees canonical IDs.

### Output printed

```
CWE LABELS  (Semgrep + Taint + Lifecycle)
 ⚠  CWE-22  DETECTED
 ⚠  CWE-78  DETECTED
```

And in the summary line:
```
  Labels: CWE-22  CWE-78
```

Per-snapshot panels show which Semgrep candidates fired at that line:
```
   semgrep:       CWE-78  CWE-94
```

---

## Snapshot per-panel output

Each snapshot panel shows C + V + T + L fields, plus a `semgrep:` line when
Semgrep found candidates at that line:

```
C  stack:         my_function
   tags:          code_execution_sink
   V:             user_input='fuzz_str'
   T:             tainted={user_input}  sink_hits=1
   L:             open_files=0  held_locks=0
   semgrep:       CWE-78  CWE-94
```

The `semgrep:` line shows which CWEs Semgrep fired at this line.
Whether they ended up in `snippet_labels` depends on whether the verifier chain confirmed them.

`snap.labels = {}` always (no predicate system). CWE labels are snippet-level only,
in `AnalysisResult.snippet_labels` produced by `merger.merge()`.

---

## End-to-end data flow summary

```
source.py
    │
    ├──[ast.parse]──────────────────────────────────────────────────────────────┐
    │                                                                           │
    │  _SnapshotExtractor                                                       │
    │  visit_FunctionDef(node)  ──────────── snap.C = CField(stack, tags, ...) │
    │  visit_Call(node)                      snap.labels = {}  (always empty)   │
    │                                                                           │
    ├──[TaintPropagator.visit(tree)]─────────────────────────────────────────── │
    │  eval_expr() per statement                                                │
    │  _record_taint_at_line(lineno)  ─── propagator.taint_by_line             │
    │  _eval_call() → sink hit ───────── propagator.sink_hits                  │
    │  _apply_taint_fields(snapshots) ─── snap.T = TField(tainted, sinks, ...) │
    │    snap.T.sinks_reached = {(sink_fn, cwe, line), ...}                    │
    │                                                                           │
    ├──[exec(compiled) + sys.settrace]───────────────────────────────────────── │
    │  StateCollector._capture_frame_locals()                                   │
    │    fires on every `line` event in <snippet> frames                        │
    │    → collector.states = [CapturedState(line_no, fn_name, locals), ...]   │
    │  _apply_value_fields(snapshots, collector)                                │
    │    → snap.V = VField(values={name: repr}, populated=True)                │
    │                                                                           │
    ├──[builtins.open / threading.Lock monkey-patch]─────────────────────────── │
    │  LifecycleTracker tracks open/close and acquire/release                   │
    │  _apply_lifecycle_fields(snapshots, tracker)                              │
    │    → snap.L = LField(open_files, held_locks, ...) (same for all snaps)   │
    │                                                                           │
    ├──[semgrep scan_file()]──────────────────────────────────────────────────── │
    │  Semgrep subprocess → [{cwe (normalized), rule_id, line, metavars}, ...]  │
    │  _attach_semgrep_candidates(snapshots, candidates)                        │
    │    → snap.semgrep_candidates = [candidates at this line]                  │
    │  _generate_lifecycle_candidates(snapshots)                                │
    │    → CWE-401/667 candidates from snap.L (no Semgrep needed)              │
    │                                                                           │
    └──[merger.merge(snapshots, snippet)]───────────────────────────────────── ┘
       Pass 1: Semgrep candidates → verifier chains → result[cwe] = 1
       Pass 2: (sink_fn, cwe, line) in snap.T.sinks_reached → result[cwe] = 1
       Pass 3: lifecycle candidates → verifier chains → result[cwe] = 1

    → AnalysisResult.snippet_labels = result   ← single authoritative dict

    → run.py display():
        Top table:    CWE LABELS  (Semgrep + Taint + Lifecycle)
        Per snapshot: C + V + T + L + semgrep candidates
        Summary:      "Labels: CWE-22  CWE-78  ..."
```
