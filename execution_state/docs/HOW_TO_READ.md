# How to Read: execution_state/

## What this component does

`execution_state/` is the **labeling pipeline** for the ExecSAE project.

Given a Python snippet, it produces a structured label for every program point:
```
source code  →  [static C-field]  →  [taint T-field]  →  [dynamic V/L-field]
             →  [Semgrep candidates]  →  [verifier confirmation]  →  CWE labels
```

The output is an `AnalysisResult`: a list of per-program-point `Snapshot` objects
(each carrying C / V / T / L / semgrep_candidates / verified_labels fields) plus:
- `snippet_labels` — old predicate system, CWE predicate ID → 0/1 for the whole snippet
- `verified_snippet_labels` — new verifier system, CWE → 1 for every confirmed finding

**Two complementary label systems run in parallel (Phase 1 of migration):**

| System | Detection | Confirmation |
|--------|-----------|-------------|
| Old predicates | Custom pattern logic in `labeling/predicates.py` | Static C-field + taint evidence |
| New verifiers | Semgrep community rules + custom YAML rules | ExecSAE execution-state verifier chains |

---

## Folder structure

```
execution_state/
├── pipeline/            Orchestration — start reading here
│   ├── full.py          analyze_snippet()         ← TOP-LEVEL ENTRY POINT
│   ├── static.py        analyze_snippet_static()  ← V1 C-field extraction
│   └── snapshot.py      VField, TField, LField    ← data model for one snapshot
│
├── labeling/            CWE detection and verification system
│   ├── predicates.py    20+ CWE predicate classes ← OLD system (pattern matching)
│   ├── registry.py      PredicateRegistry (container + batch evaluator)
│   ├── verifiers.py     Verifier classes           ← NEW system (execution-state checks)
│   ├── verifier_registry.py  VERIFIER_REGISTRY     ← CWE → verifier chain mapping
│   ├── parser.py        Python/C AST → Snippet
│   ├── snippet.py       Snippet data model (calls, assignments)
│   └── constants.py     Lookup sets and regex patterns (pure data, skip on first read)
│
├── semgrep/             Layer 0: Semgrep integration
│   ├── __init__.py      Package init
│   └── scanner.py       scan_file() + batch_scan() ← runs Semgrep subprocess
│
├── rules/               Custom Semgrep rules (YAML)
│   └── execsae_custom.yaml   CWE-185 (ReDoS), CWE-290 (auth bypass), CWE-807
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
│   └── test1.py … test15.py   15 test cases (run with bash run_all.sh)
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

**The top-level entry point.** Read the function body to see all layers in
sequence — it calls into every other module.

Key things to notice:
- Layer 1 calls `analyze_snippet_static()` → C-field
- Layer 2 calls `TaintPropagator.visit()` → T-field
- Layer 3 calls `run_dynamic_analysis()` → V-field and L-field
- Layer 4a calls `_correct_labels_from_taint_evidence()` → old predicate final labels
- Layer 0 calls `scan_file()` + `_generate_lifecycle_candidates()` → Semgrep candidates
- Layer 4c calls `verify_candidates()` → new verified labels

---

### 2. `pipeline/static.py` — `analyze_snippet_static()`

**V1 static analysis.** Shows how C-field snapshots are built from the AST.

Key things to notice:
- `_SnapshotExtractor.visit_FunctionDef/Call/Assign` — which program points we emit
- `_semantic_tags_for_name()` — maps function names to security-relevant tags
  (e.g. `hashlib.md5` → `{"weak_crypto_primitive", "hash_function"}`)
- `Snapshot` dataclass now carries `semgrep_candidates: List[Dict]` and
  `verified_labels: Dict[str, int]` in addition to C/V/T/L/labels

---

### 3. `pipeline/snapshot.py` — `VField`, `TField`, `LField`

**The data model for one snapshot.** Short file, read it completely.

Each `Snapshot` from `pipeline/static.py` carries:
- `C` — call context (always populated)
- `V` — variable values at runtime (populated when `populate_dynamic=True`)
- `T` — taint state (which variables carry untrusted data, which sinks they reached)
- `L` — resource lifecycle (which files are open, which locks are held)
- `semgrep_candidates` — list of Semgrep findings at this line (populated by Layer 0)
- `verified_labels` — CWE → 1 for findings confirmed by verifier chain (Layer 4c)

---

### 4. `semgrep/scanner.py` — `scan_file()`, `batch_scan()`

**Layer 0: Semgrep integration.** This is the detection half of the new architecture.

Key things to notice:
- `scan_file(source)` — writes to temp dir, runs `semgrep scan --json`, parses results
- `batch_scan(snippets)` — more efficient for dataset processing (one semgrep process)
- CWE extraction: tries `metadata.cwe` field first, falls back to parsing the rule ID
- `_parse_semgrep_output()` — extracts metavar bindings (`$X`, `$CMD`, etc.) for verifiers
- Default configs: `p/python`, `p/security-audit`, `rules/execsae_custom.yaml`

---

### 5. `labeling/verifiers.py` — Verifier classes

**Layer 4c: Execution-state verification.** This is the novel ExecSAE contribution.

Key things to notice:
- `Verifier` abstract base — `verify(snap, candidate, snippet) → bool`
- `IntrinsicVerifier` — auto-confirms (Semgrep pattern IS the proof, e.g. CWE-327)
- `TaintVerifier(cwe)` — requires `snap.T.sinks_reached` to contain the CWE
- `LiteralArgVerifier` — refutes when the matched arg is a provably safe constant
- `SanitizerAbsenceVerifier(names)` — refutes when a known sanitizer is in the snippet
- `ResourceLeakVerifier` — confirms CWE-401 when `snap.L.open_files` is non-empty
- `LockLeakVerifier` — confirms CWE-667 when `snap.L.held_locks` is non-empty
- `BufferOverflowVerifier` — reads `snap.V.values` to check dst_size < src_length
- `DivideByZeroVerifier` — reads `snap.V.values` to check divisor == 0

---

### 6. `labeling/verifier_registry.py` — `VERIFIER_REGISTRY`

**Maps each CWE to its verifier chain.**

Key things to notice:
- Intrinsic CWEs (CWE-327, 328, 295, etc.) use `[IntrinsicVerifier()]` — Semgrep alone is proof
- Taint-required CWEs (CWE-89, 78, 94, etc.) use `[…, TaintVerifier(cwe)]` — must have T.sinks_reached evidence
- L-field CWEs (CWE-401, 667) use lifecycle verifiers — candidates come from `_generate_lifecycle_candidates()`, not Semgrep
- `get_chain(cwe)` — returns the chain, defaulting to `[IntrinsicVerifier()]` for unknown CWEs

---

### 7. `labeling/predicates.py` — CWE predicate classes (OLD system)

**What the old system detects.** Kept during Phase 1 for parallel comparison.

Key things to notice:
- `Predicate` abstract base — every predicate is `__call__(snippet) → 0 or 1`
- `CallSetPredicate` — simplest pattern: fires when any call in `call_names` is in a lookup set
- Bespoke predicates (`SQLInjectionPredicate`, `PathTraversalPredicate`, etc.) — more complex logic
- These run in Layer 1 and Layer 4a/4b, writing to `snap.labels` and `snippet_labels`

---

### 8. `taint/propagator.py` — `TaintPropagator`

**How tainted data flows through the code.** Core of T-field computation.

Key things to notice:
- `visit_FunctionDef` — entry-point functions get `cli_arg` taint; others get `param` taint
- `_eval_call()` — checks sink/sanitizer/source; records hit if tainted args reach a sink
- `_record_taint_at_line()` — snapshots taint state at each statement
- `taint_by_line` and `sink_hits` are the two outputs consumed by `pipeline/full.py`

---

### 9. `dynamic/tracer.py` — `StateCollector`

**How we capture actual variable values at runtime.**

Key things to notice:
- `make_trace_callback()` — returns the function passed to `sys.settrace()`
- `_capture_frame_locals()` — fires on every `line` event; only captures `<snippet>` frames
- `get_states_by_line()` — groups captured states by line number for merging into snapshots

---

### 10. `dynamic/__init__.py` — `run_dynamic_analysis()`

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

**Why two label systems in parallel?**
The new Semgrep+verifier system is being phased in alongside the old custom predicates
(Phase 1 of migration). Both run on every `--dynamic` invocation so you can compare
results side by side. Once Semgrep coverage is validated on all 15 tests, the old
predicates will be deleted (Phase 2).

**Why does Layer 0 run AFTER Layers 1–3?**
Semgrep is the detection step; verifiers need access to fully-populated T, V, and L
fields to confirm or refute each candidate. Running Layer 0 last ensures all evidence
is available when `verify_candidates()` executes.

**Why do CWE-401/667 bypass Semgrep?**
Semgrep is a static pattern tool. It cannot detect "file opened and never closed"
in general — that requires runtime lifecycle tracking (exactly what L-field provides).
`_generate_lifecycle_candidates()` reads `snap.L` directly and injects synthetic
candidates for these CWEs so they flow through the same verifier chain as Semgrep findings.

**Why two taint-gate constants?**
`_UNTRUSTED_TAINT_KINDS` controls which taint kinds promote a sink hit to
`T.sinks_reached`. `_EXTERNAL_INPUT_KINDS` is the narrower set used for the
"relaxed gate" (allowing param-tainted sinks when an entry point is present).
`file_content` is in `_UNTRUSTED` but not `_EXTERNAL` to prevent internal
file reads from falsely opening the gate.

**Why `_TAINT_REQUIRED_PREDS`?**
`P_22` (path traversal) has a static predicate that matches any variable named
`filename`, `path`, `url`, etc. — too broad. By listing it in
`_TAINT_REQUIRED_PREDS`, it can only fire at snippet level when `T.sinks_reached`
has real taint evidence.

**Why synthetic snapshots in `_apply_stub_call_sites()`?**
If a stubbed call (e.g. `os.system(cmd)`) has no matching snapshot from the
static pass, a synthetic snapshot is created so taint predicates can still fire on it.

---

## How to run

```bash
# Analyze a single file (V1 static only — old predicates, no Semgrep)
python run.py tests/test2.py

# Analyze with V2 (taint + dynamic + Semgrep + verifiers)
python run.py tests/test2.py --dynamic

# Show all predicates including ones that did not fire
python run.py tests/test2.py --dynamic --show-safe

# Run all 15 tests and check expected CWE detections
bash run_all.sh

# Run a specific subset of tests
bash run_all.sh 2 7 8
```

---

## How labels flow through the pipeline

```
source snippet
    │
    ▼ analyze_snippet_static()              [pipeline/static.py]
    │   → CField per program point
    │   → per-call predicate labels (snap.labels, V1)
    │
    ▼ TaintPropagator.visit()               [taint/propagator.py]
    │   → taint_by_line, sink_hits
    │
    ▼ _apply_taint_fields()                 [pipeline/full.py]
    │   → snapshot.T populated
    │
    ▼ run_dynamic_analysis()                [dynamic/__init__.py]
    │   → snapshot.V populated (actual variable values)
    │   → snapshot.L populated (open files, held locks)
    │
    ▼ _label_taint_sinks_per_snapshot()    [pipeline/full.py]
    │   → snap.labels[pred_id] = 1 for each taint-flow predicate that fired
    │
    ▼ _correct_labels_from_taint_evidence() [pipeline/full.py]
    │   → snippet_labels corrected (no taint-flow CWE without snapshot support)
    │   → OLD SYSTEM OUTPUT: snippet_labels Dict[pred_id, 0|1]
    │
    ▼ scan_file(source)                     [semgrep/scanner.py]
    │   → Semgrep candidates per line
    │
    ▼ _attach_semgrep_candidates()          [pipeline/full.py]
    │   → snap.semgrep_candidates = [{cwe, rule_id, metavars, …}]
    │
    ▼ _generate_lifecycle_candidates()      [pipeline/full.py]
    │   → CWE-401/667 candidates from snap.L (appended to semgrep_candidates)
    │
    ▼ verify_candidates(snapshots, snippet) [pipeline/full.py]
    │   → snap.verified_labels[cwe] = 1  (confirmed by verifier chain)
    │   → NEW SYSTEM OUTPUT: verified_snippet_labels Dict[cwe, 1]
    │
    ▼ AnalysisResult
        → snapshots: List[Snapshot]
            snap.labels             — old predicate labels (pred_id → 0/1)
            snap.verified_labels    — new verified labels  (cwe → 1)
        → snippet_labels: Dict[str, int]       — old system, whole snippet
        → verified_snippet_labels: Dict[str, int] — new system, whole snippet
```
