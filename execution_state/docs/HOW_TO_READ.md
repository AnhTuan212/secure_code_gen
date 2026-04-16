# How to Read: execution_state/

## What this component does

`execution_state/` is the **labeling pipeline** for the ExecSAE project.

Given a Python snippet, it produces a structured label for every program point:
```
source code  →  [static C-field]  →  [taint T-field]  →  [dynamic V/L-field]  →  CWE labels
```

The output is an `AnalysisResult`: a list of per-program-point `Snapshot` objects
(each carrying C / V / T / L fields) plus a `snippet_labels` dict mapping each
CWE predicate ID to `0` or `1` for the snippet as a whole.

---

## Folder structure

```
execution_state/
├── pipeline/            Orchestration — start reading here
│   ├── full.py          analyze_snippet()         ← TOP-LEVEL ENTRY POINT
│   ├── static.py        analyze_snippet_static()  ← V1 C-field extraction
│   └── snapshot.py      VField, TField, LField    ← data model for one snapshot
│
├── labeling/            CWE predicate system — what vulnerabilities we detect
│   ├── predicates.py    20+ CWE predicate classes ← read this to understand labels
│   ├── registry.py      PredicateRegistry (container + batch evaluator)
│   ├── parser.py        Python/C AST → Snippet
│   ├── snippet.py       Snippet data model (calls, assignments)
│   └── constants.py     Lookup sets and regex patterns (pure data, skip on first read)
│
├── taint/               Shadow taint propagation — tracks untrusted data flow
│   ├── propagator.py    TaintPropagator (AST visitor) ← read this for taint flow
│   ├── env.py           TaintEnvironment (per-scope variable → TaintValue map)
│   ├── value.py         TaintValue dataclass
│   └── specs.py         Load taint_specs.yaml + wildcard matchers
│
├── dynamic/             Runtime instrumentation — captures actual variable values
│   ├── __init__.py      run_dynamic_analysis()  ← orchestrates phases 1 & 2
│   ├── tracer.py        StateCollector (sys.settrace callback) ← read for V-field
│   ├── lifecycle.py     LifecycleTracker (file/lock tracking for L-field)
│   ├── driver.py        fuzz_call_functions() (auto-exercises all defined functions)
│   └── stubs.py         Safe stubs for OS/subprocess (prevent real side effects)
│
├── specs/
│   └── taint_specs.yaml  Source/sink/sanitizer rules for taint propagation
│
├── tests/
│   └── test1.py … test9.py   9 test cases (run with bash run_all.sh)
│
├── examples/
│   └── vulnerable_patterns.py  Reference snippets of vulnerable + secure code
│
├── run.py               CLI entry point (thin wrapper around display logic)
└── run_all.sh           Test runner
```

---

## Reading order

Read in this order to understand the full pipeline. Each entry shows the file,
the function to focus on, and what to look for.

### 1. `pipeline/full.py` — `analyze_snippet()`

**The top-level entry point.** Read the function body to see all 4 layers in
sequence — it calls into every other module. Reading this first gives you the
full picture before going deeper.

Key things to notice:
- Layer 1 calls `analyze_snippet_static()` → C-field
- Layer 2 calls `TaintPropagator.visit()` → T-field
- Layer 3 calls `run_dynamic_analysis()` → V-field and L-field
- Layer 4 calls `_correct_labels_from_taint_evidence()` → final labels

---

### 2. `pipeline/static.py` — `analyze_snippet_static()`

**V1 static analysis.** Shows how C-field snapshots are built from the AST.

Key things to notice:
- `_SnapshotExtractor.visit_FunctionDef/Call/Assign` — which program points we emit
- `_semantic_tags_for_name()` — maps function names to security-relevant tags
  (e.g. `hashlib.md5` → `{"weak_crypto_primitive", "hash_function"}`)
- Per-call mini-snippets: each `Call` gets its own `Snippet` for predicate evaluation

---

### 3. `pipeline/snapshot.py` — `VField`, `TField`, `LField`

**The data model for one snapshot.** Short file, read it completely.

Each `Snapshot` from `pipeline/static.py` carries:
- `C` — call context (always populated, even in V1)
- `V` — variable values at runtime (populated when `populate_dynamic=True`)
- `T` — taint state (which variables carry untrusted data, which sinks they reached)
- `L` — resource lifecycle (which files are open, which locks are held)

---

### 4. `labeling/predicates.py` — CWE predicate classes

**What we actually detect.** Each class is one CWE vulnerability.

Key things to notice:
- `Predicate` abstract base — every predicate is `__call__(snippet) → 0 or 1`
- `CallSetPredicate` — simplest pattern: fires when any call in `call_names` is in
  a lookup set (e.g. `BrokenCryptoPredicate` fires on `{"md5", "sha1", "DES", …}`)
- Bespoke predicates (`SQLInjectionPredicate`, `PathTraversalPredicate`, etc.) —
  more complex logic combining call names, string args, and raw text patterns

---

### 5. `taint/propagator.py` — `TaintPropagator`

**How tainted data flows through the code.** The core of the T-field computation.

Key things to notice:
- `visit_FunctionDef` — entry-point functions (`main`, `handle`, etc.) get
  `cli_arg` taint on their parameters; all others get `param` taint
- `_eval_call()` — checks whether a call is a source (produces taint), a sink
  (records a hit if tainted args flow in), or a sanitizer (removes taint)
- `_record_taint_at_line()` — snapshots taint state at each statement
- `taint_by_line` and `sink_hits` are the two outputs consumed by `pipeline/full.py`

---

### 6. `dynamic/tracer.py` — `StateCollector`

**How we capture actual variable values at runtime.**

Key things to notice:
- `make_trace_callback()` — returns the function passed to `sys.settrace()`
- `_capture_frame_locals()` — fires on every `line` event; only captures frames
  whose `co_filename == '<snippet>'` (ignores stdlib and stub internals)
- `get_states_by_line()` — groups captured states by line number for the pipeline
  to merge into snapshots

---

### 7. `dynamic/__init__.py` — `run_dynamic_analysis()`

**Orchestration of runtime execution.** Short file, read after tracer.py.

Shows how everything in `dynamic/` wires together:
1. Compile source with filename `<snippet>`
2. `install_safe_stubs()` — replace OS/subprocess with recording fakes
3. `install_file_tracking()` / `install_lock_tracking()` — hook builtins
4. `sys.settrace` + `exec()` — module-level execution (Phase 1)
5. `fuzz_call_functions()` — auto-call defined functions (Phase 2)
6. Tear down hooks and return results

---

## Key design decisions to know

**Why two taint-gate constants?**
`_UNTRUSTED_TAINT_KINDS` controls which taint kinds promote a sink hit to
`T.sinks_reached`. `_EXTERNAL_INPUT_KINDS` is the narrower set used for the
"relaxed gate" (allowing param-tainted sinks when an entry point is present).
`file_content` is in `_UNTRUSTED` but not `_EXTERNAL` to prevent internal
file reads (e.g. `f.read()`) from falsely opening the gate.

**Why `_TAINT_REQUIRED_PREDS`?**
`P_22` (path traversal) has a static predicate that matches any variable named
`filename`, `path`, `url`, etc. — too broad. By listing it in
`_TAINT_REQUIRED_PREDS`, it can only fire at snippet level when `T.sinks_reached`
has real taint evidence.

**Why synthetic snapshots in `_apply_stub_call_sites()`?**
If a stubbed call (e.g. `os.system(cmd)`) has no matching snapshot from the
static pass (because the static pass didn't see a `Call` node at that exact line),
a synthetic snapshot is created so taint predicates can still fire on it.

---

## How to run

```bash
# Analyze a single file (V1 static only)
python run.py tests/test2.py

# Analyze with V2 (taint + dynamic execution)
python run.py tests/test2.py --dynamic

# Run all 9 tests and check expected CWE detections
bash run_all.sh

# Run a specific subset of tests
bash run_all.sh 2 7 8
```

---

## How labels flow through the pipeline

```
source snippet
    │
    ▼ analyze_snippet_static()         [pipeline/static.py]
    │   → CField per program point
    │   → per-call predicate labels (V1)
    │
    ▼ TaintPropagator.visit()          [taint/propagator.py]
    │   → taint_by_line, sink_hits
    │
    ▼ _apply_taint_fields()            [pipeline/full.py]
    │   → snapshot.T populated
    │
    ▼ run_dynamic_analysis()           [dynamic/__init__.py]
    │   → snapshot.V populated (actual variable values)
    │   → snapshot.L populated (open files, held locks)
    │
    ▼ _label_taint_sinks_per_snapshot() [pipeline/full.py]
    │   → snap.labels[pred_id] = 1 for each taint-flow predicate that fired
    │
    ▼ _correct_labels_from_taint_evidence() [pipeline/full.py]
    │   → snippet_labels corrected (no taint-flow CWE without snapshot support)
    │
    ▼ AnalysisResult
        → snapshots: List[Snapshot]       (one per program point)
        → snippet_labels: Dict[str, int]  (CWE → 0/1 for the whole snippet)
```
