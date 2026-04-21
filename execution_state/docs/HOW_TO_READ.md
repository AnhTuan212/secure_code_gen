# How to Read: execution_state/

## What this component does

`execution_state/` is the **labeling pipeline** for the ExecSAE project.

Given a Python snippet, it produces a structured label for every program point:
```
source code  →  [static C-field]  →  [taint T-field]  →  [dynamic V/L-field]
             →  [Semgrep candidates]  →  [merger: verify + taint + lifecycle]  →  CWE labels
```

The output is an `AnalysisResult` with:
- `snapshots` — per-program-point `Snapshot` objects (each carrying C / V / T / L / semgrep_candidates)
- `snippet_labels` — authoritative CWE → 1 dict produced by `pipeline/merger.py`

**Single label system:**

| Stage | Tool | Role |
|-------|------|------|
| Detection | Semgrep (community + custom rules) | Finds candidate CWEs per line |
| Taint-only | TaintPropagator + `T.sinks_reached` | Fills CWEs Semgrep has no rule for |
| Lifecycle | L-field + `_generate_lifecycle_candidates()` | Fills CWE-401/667 (runtime leaks) |
| Confirmation | ExecSAE verifier chains | Verifies each candidate with execution-state evidence |

---

## Folder structure

```
execution_state/
├── pipeline/            Orchestration — start reading here
│   ├── full.py          analyze_snippet()         ← TOP-LEVEL ENTRY POINT
│   ├── merger.py        merge()                   ← 3-pass merge (new)
│   ├── static.py        analyze_snippet_static()  ← C-field extraction
│   └── snapshot.py      VField, TField, LField    ← data model for one snapshot
│
├── labeling/            CWE verification system
│   ├── verifiers.py     Verifier classes (execution-state checks per CWE)
│   ├── verifier_registry.py  VERIFIER_REGISTRY  ← CWE → verifier chain mapping
│   ├── cwe_aliases.py   normalize() — maps Semgrep CWE IDs to ExecSAE IDs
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
- Layer 1 calls `analyze_snippet_static()` → C-field (`snap.labels = {}` always)
- Layer 2 calls `TaintPropagator.visit()` → T-field (`snap.T.sinks_reached`)
- Layer 3 calls `run_dynamic_analysis()` → V-field and L-field
- Layer 0 calls `scan_file()` + `_generate_lifecycle_candidates()` → Semgrep candidates
- Layer 4 calls `merger.merge()` → single authoritative `snippet_labels`

---

### 2. `pipeline/static.py` — `analyze_snippet_static()`

**Static analysis — C-field only.** Shows how snapshots are built from the AST.

Key things to notice:
- `_SnapshotExtractor.visit_FunctionDef/Call` — which program points we emit
- `_semantic_tags_for_name()` — maps function names to security-relevant tags
  (e.g. `hashlib.md5` → `{"weak_crypto_primitive", "hash_function"}`)
- `snap.labels = {}` always — no predicate evaluation; labeling happens in merger
- `Snapshot` dataclass carries `semgrep_candidates: List[Dict]` (attached by Layer 0)

---

### 3. `pipeline/snapshot.py` — `VField`, `TField`, `LField`

**The data model for one snapshot.** Short file, read it completely.

Each `Snapshot` from `pipeline/static.py` carries:
- `C` — call context (always populated)
- `V` — variable values at runtime (populated when `populate_dynamic=True`)
- `T` — taint state (which variables carry untrusted data; `sinks_reached` = set of `(sink_fn, cwe, line)` tuples)
- `L` — resource lifecycle (which files are open, which locks are held)
- `semgrep_candidates` — list of Semgrep/lifecycle findings at this line (populated by Layer 0)
- `labels` — always `{}` (no predicate system)

### 3b. `pipeline/merger.py` — `merge()`

**Layer 4: produces the authoritative `snippet_labels`.** Read this after `full.py`.

Key things to notice:
- Pass 1 verifies Semgrep candidates via verifier chains
- Pass 2 adds taint-only CWEs from `snap.T.sinks_reached` (for CWEs Semgrep has no rule for)
- Pass 3 confirms lifecycle candidates from L-field (CWE-401/667)
- CWE IDs are normalized via `labeling/cwe_aliases.normalize()` before verifier lookup

---

### 4. `semgrep/scanner.py` + `labeling/cwe_aliases.py`

**Layer 0: Semgrep integration + CWE normalization.**

Key things to notice:
- `scan_file(source)` — writes to temp dir, runs `semgrep scan --json`, parses results
- `batch_scan(snippets)` — more efficient for dataset processing (one semgrep process)
- CWE extraction: tries `metadata.cwe` field first, falls back to parsing the rule ID
- `_normalize_cwe()` (from `labeling/cwe_aliases.py`) applied at parse time —
  e.g. CWE-95 → CWE-94 so `eval()` detections use ExecSAE's internal ID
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

### 7. `taint/propagator.py` — `TaintPropagator`

**How tainted data flows through the code.** Core of T-field computation.

Key things to notice:
- `visit_FunctionDef` — entry-point functions get `cli_arg` taint; others get `param` taint
- `_eval_call()` — checks sink/sanitizer/source; records hit if tainted args reach a sink
- `_record_taint_at_line()` — snapshots taint state at each statement
- `taint_by_line` and `sink_hits` are the two outputs consumed by `pipeline/full.py`

---

### 8. `dynamic/tracer.py` — `StateCollector`

**How we capture actual variable values at runtime.**

Key things to notice:
- `make_trace_callback()` — returns the function passed to `sys.settrace()`
- `_capture_frame_locals()` — fires on every `line` event; only captures `<snippet>` frames
- `get_states_by_line()` — groups captured states by line number for merging into snapshots

---

### 9. `dynamic/__init__.py` — `run_dynamic_analysis()`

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

**Why a 3-pass merger instead of a single verifier loop?**
The three data sources (Semgrep, taint propagator, L-field) have different coverage:
Semgrep fires on static patterns; the taint propagator finds cross-function flows
that Semgrep can't statically detect; the L-field finds runtime resource leaks that
require execution. Separate passes make each source's contribution explicit.

**Why does Layer 0 (Semgrep) run AFTER Layers 1–3?**
Semgrep can run at any time (it's a static analysis), but verifier chains in the
merger need fully-populated T, V, and L fields. Running Semgrep last (in code order)
means all evidence is ready when `merger.merge()` runs immediately after.

**Why do CWE-401/667 bypass Semgrep?**
Semgrep is a static pattern tool. It cannot detect "file opened and never closed"
in general — that requires runtime lifecycle tracking (exactly what L-field provides).
`_generate_lifecycle_candidates()` reads `snap.L` directly and injects synthetic
candidates with `rule_id = "execsae.lifecycle.*"` so they route to Pass 3 of the merger.

**Why two taint-gate constants?**
`_UNTRUSTED_TAINT_KINDS` controls which taint kinds promote a sink hit to
`T.sinks_reached`. `_EXTERNAL_INPUT_KINDS` is the narrower set used for the
"relaxed gate" (allowing param-tainted sinks when an entry point is present).
`file_content` is in `_UNTRUSTED` but not `_EXTERNAL` to prevent internal
file reads from falsely opening the gate.

**Why `cwe_aliases.py`?**
Semgrep's community rules use different CWE IDs than ExecSAE's internal taxonomy
(e.g. Semgrep maps `eval()` to CWE-95 but ExecSAE uses CWE-94). Normalizing at
scan time in `scanner.py` means all downstream code (verifier registry, merger) sees
canonical IDs without special-casing.

**Why synthetic snapshots in `_apply_stub_call_sites()`?**
If a stubbed call (e.g. `os.system(cmd)`) has no matching snapshot from the
static pass, a synthetic snapshot is created so taint fields can still be attached to it.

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
    │   → snap.labels = {}  (always)
    │
    ▼ TaintPropagator.visit()               [taint/propagator.py]
    │   → taint_by_line, sink_hits
    │
    ▼ _apply_taint_fields()                 [pipeline/full.py]
    │   → snapshot.T populated
    │   → snap.T.sinks_reached = {(sink_fn, cwe, line), ...}
    │
    ▼ run_dynamic_analysis()                [dynamic/__init__.py]
    │   → snapshot.V populated (actual variable values)
    │   → snapshot.L populated (open files, held locks)
    │
    ▼ scan_file(source)                     [semgrep/scanner.py]
    │   → Semgrep candidates per line (CWE IDs normalized)
    │
    ▼ _attach_semgrep_candidates()          [pipeline/full.py]
    │   → snap.semgrep_candidates = [{cwe, rule_id, metavars, …}]
    │
    ▼ _generate_lifecycle_candidates()      [pipeline/full.py]
    │   → CWE-401/667 candidates from snap.L (appended to semgrep_candidates)
    │
    ▼ merger.merge(snapshots, snippet)      [pipeline/merger.py]
    │   Pass 1: Semgrep candidates → verifier chains → snippet_labels[cwe] = 1
    │   Pass 2: T.sinks_reached tuples → snippet_labels[cwe] = 1
    │   Pass 3: lifecycle candidates → verifier chains → snippet_labels[cwe] = 1
    │
    ▼ AnalysisResult
        → snapshots: List[Snapshot]
            snap.labels = {}            — always empty
            snap.semgrep_candidates     — [{cwe, rule_id, …}] at this line
        → snippet_labels: Dict[str, int]  — authoritative CWE → 1 from merger
```
