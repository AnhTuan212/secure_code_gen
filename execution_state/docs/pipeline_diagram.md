# ExecSAE Pipeline — Layer-by-Layer Diagram

All layers run inside `pipeline/full.py :: analyze_snippet(source)`.  
Execution order: **1 → 2 → 3 → 0 → 4** (Layer 0 runs last so T/V/L are ready for verifiers).

---

## Top-level flow

```
┌─────────────────────────────────────────────────────────────────────┐
│                     INPUT: source (str)                             │
└─────────────────────────────────────────────────────────────────────┘
         │
         ▼
┌─────────────────────────────────────────────────────────────────────┐
│  LAYER 1 — Static AST  (pipeline/static.py)                        │
│  Output: List[Snapshot]  each with snap.C populated                 │
└─────────────────────────────────────────────────────────────────────┘
         │
         ▼
┌─────────────────────────────────────────────────────────────────────┐
│  LAYER 2 — Shadow Taint  (taint/propagator.py)                     │
│  Output: snap.T populated on each snapshot                          │
└─────────────────────────────────────────────────────────────────────┘
         │
         ▼
┌─────────────────────────────────────────────────────────────────────┐
│  LAYER 3 — Dynamic Execution  (dynamic/)                           │
│  Output: snap.V and snap.L populated on each snapshot               │
└─────────────────────────────────────────────────────────────────────┘
         │
         ▼
┌─────────────────────────────────────────────────────────────────────┐
│  LAYER 0 — Semgrep + Intrinsic Candidates  (semgrep/scanner.py)   │
│  Output: snap.semgrep_candidates list on each snapshot              │
└─────────────────────────────────────────────────────────────────────┘
         │
         ▼
┌─────────────────────────────────────────────────────────────────────┐
│  LAYER 4 — Merge + Label  (pipeline/merger.py)                     │
│  Output: AnalysisResult.snippet_labels  {cwe: 1}                   │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Layer 1 — Static AST Analysis (C-field)

```
INPUT
─────
  source: str   (raw Python source code)

PROCESS
───────
  pipeline/static.py :: analyze_snippet_static(source)
    │
    ├─ ast.parse(source)
    │    → tree: ast.Module
    │
    ├─ _collect_aliases(tree)
    │    → alias_map: {"np": "numpy", "pd": "pandas", ...}
    │      used to resolve aliased calls like np.random.random → numpy.random.random
    │
    └─ _SnapshotExtractor(ast.NodeVisitor).visit(tree)
         │
         ├─ visit_FunctionDef(node)
         │    → creates Snapshot(kind="FunctionDef") at the `def` line
         │       C.stack            = ["outer_fn", "this_fn"]   (enclosing functions)
         │       C.local_calls      = all calls inside body (stops at nested def)
         │       C.tags             = semantic tags from _FUNC_TAGS + _PATTERN_TAGS
         │                            e.g. {"sql_sink", "code_execution_sink"}
         │       C.enclosing_function = "this_fn"
         │
         └─ visit_Call(node)
              → creates Snapshot(kind="Call") at the call-site line
                 C.stack            = current enclosing function chain
                 C.local_calls      = [just this one call name]
                 C.tags             = tags for this specific call name
                 C.enclosing_function = nearest enclosing function

  snap.labels = {}  always — no predicate system; CWE labels come only from Layer 4.

OUTPUT
──────
  InstrumentationResult
    .snapshots: List[Snapshot]   each with:
      snap.program_point  = ProgramPoint(line_no, col_offset, kind, name)
      snap.C              = CField(stack, local_calls, tags, enclosing_function)
      snap.T              = None   (not yet populated)
      snap.V              = None   (not yet populated)
      snap.L              = None   (not yet populated)
      snap.semgrep_candidates = []  (not yet populated)
```

**Tag lookup sources:**

| Source | What it tags |
|--------|-------------|
| `_FUNC_TAGS` in `static.py` | Exact call names → tag sets (e.g. `"os.system"` → `{"shell_exec"}`) |
| `_PATTERN_TAGS` in `static.py` | Glob patterns → tag sets (e.g. `"*.execute"` → `{"sql_sink"}`) |

Tags are for **display only** — they do not gate any CWE detection.

---

## Layer 2 — Shadow Taint Propagation (T-field)

```
INPUT
─────
  source: str
  specs/taint_specs.yaml
    → sources:    [{pattern, kind}]          e.g. "*.form.get" → http_param
    → sinks:      [{pattern, cwe, arg_position, sink_when?}]
                                             e.g. "*.execute" → CWE-89
    → sanitizers: [{pattern, sanitizes}]     e.g. "html.escape" → [xss]

PROCESS
───────
  pipeline/full.py :: analyze_snippet()
    │
    ├─ tree = ast.parse(source)
    ├─ sources, sinks, sanitizers = load_taint_specs(taint_specs.yaml)
    ├─ propagator = TaintPropagator(sources, sinks, sanitizers)
    └─ propagator.visit(tree)
         │
         ├─ visit_FunctionDef(node)
         │    Marks ALL parameters as tainted:
         │      main/run/handle/handler/process → kind "cli_arg"
         │      all other functions             → kind "param"
         │    Pushes new TaintEnvironment onto env stack.
         │
         ├─ visit_Assign / visit_AugAssign / visit_AnnAssign
         │    Calls eval_expr(value) → TaintValue
         │    Writes result into current TaintEnvironment
         │    Calls _record_taint_at_line(lineno)
         │      → propagator.taint_by_line[line] = {var: TaintValue, ...}
         │
         ├─ visit_If(node)   ← uses _visit_branches (over-approximation)
         │    eval_expr(test)
         │    saves env snapshot
         │    visits body  → env_body
         │    resets to snapshot
         │    visits orelse → env_orelse
         │    merges env_body ∪ env_orelse → current env
         │    Effect: taint survives if ANY branch taints the variable.
         │    Example: if not param: param = ""  → param stays tainted.
         │
         ├─ visit_Match / visit_For / visit_While / visit_Try
         │    Similar branch handling (partial — try/except is still linear)
         │
         └─ eval_expr(node) → TaintValue
              │
              ├─ Constant       → clean  (literals never tainted)
              ├─ Name           → lookup in current TaintEnvironment
              ├─ Attribute      → check source spec; else propagate from obj
              │   obj.attr:       if "obj.attr" matches a source pattern → tainted
              │                   else → TaintValue of obj
              ├─ Subscript      → check source spec (*.[]); else taint of base ∪ slice
              ├─ BinOp/JoinedStr→ union of all sub-expression taints
              └─ Call (eval_call):
                   1. Sink check:
                        match_sink(func_name, sinks) using fnmatch
                        if match AND any arg at arg_position is tainted:
                          propagator.sink_hits.append({
                            "line":         lineno,
                            "cwe":          sink_spec.cwe,
                            "sink_function":func_name,
                            "tainted_with": set of taint kinds on that arg,
                          })
                   2. Sanitizer check:
                        match_sanitizer(func_name, sanitizers)
                        if match → return clean TaintValue()  (all taint removed)
                   3. Source check:
                        match_source(func_name, sources)
                        if match → return TaintValue(taints={kind})
                   4. Default:
                        return taint of receiver object (NOT args)
                        i.e. unknown calls do NOT propagate taint from arguments

  After propagator.visit(tree):
  pipeline/helpers.py :: _apply_taint_fields(snapshots, propagator)
    │
    ├─ has_untrusted_source = any variable anywhere carries an _EXTERNAL_INPUT_KINDS taint
    │    _EXTERNAL_INPUT_KINDS = {http_param, http_body, http_header, file_upload,
    │                              cli_arg, env_var, stdin}
    │    (file_content excluded — internal reads don't imply untrusted caller)
    │
    └─ for each snapshot at line L:
         taint_at_line = propagator.taint_by_line[L]
         snap.T.tainted      = {var names with any taint at line L}
         snap.T.tainted_with = {var: set(taint_kinds)}
         snap.T.sources      = {var: source description string}
         snap.T.sinks_reached:
           for each hit in propagator.sink_hits at line L:
             if hit.tainted_with ∩ _UNTRUSTED_TAINT_KINDS  (direct untrusted source)
             OR (has_untrusted_source AND hit.tainted_with non-empty)  (relaxed gate)
             → add (sink_function, cwe, line) to snap.T.sinks_reached

  Taint-kind tiering:
    "param"       → tracks flow but NOT evidence of untrusted input alone
    "http_param"  → untrusted; fires sinks directly
    "cli_arg"     → untrusted; fires sinks directly
    "stdin"       → untrusted; fires sinks directly
    "env_var"     → untrusted; fires sinks directly
    "file_content"→ untrusted for direct sinks; excluded from relaxed gate

OUTPUT
──────
  Each snap.T: TField
    .tainted       = {"param", "bar", ...}           which vars are tainted at this line
    .tainted_with  = {"param": {"http_param"}, ...}  taint kinds per var
    .sources       = {"param": "request.args.get"}   original source per var
    .sinks_reached = {("cursor.execute", "CWE-89", 49), ...}
    .populated     = True if any taint or sinks present

  propagator.sink_hits (raw, all hits, unfiltered by untrusted-source gate)
    used again in full.py Pass 4 for off-snapshot hits
```

---

## Layer 3 — Dynamic Execution (V-field + L-field)

```
INPUT
─────
  source: str
  fn_names: List[str]   (all function names defined in source)

PROCESS
───────
  dynamic/__init__.py :: run_dynamic_analysis(source, fn_names)
    │
    ├─ Phase A: Setup
    │    registry = StubRegistry()
    │    install_safe_stubs(registry)
    │      replaces os.system, subprocess.run, subprocess.call, eval, exec, etc.
    │      with stub functions that record call arguments but do NOT execute
    │    tracker = LifecycleTracker()
    │    tracker.install_file_tracking()
    │      replaces builtins.open with _TrackedFile:
    │        __init__  → tracker.open_files.add(id)
    │        close()   → open_files.discard(id); closed_files.add(id)
    │        __exit__  → calls close()   (handles `with open(...)`)
    │    tracker.install_lock_tracking()
    │      replaces threading.Lock with _TrackedLock:
    │        acquire() → tracker.held_locks.add(id)
    │        release() → held_locks.discard(id); released_locks.add(id)
    │
    ├─ Phase B: Module-level execution
    │    compiled = compile(source, "<snippet>", "exec")
    │    collector = StateCollector()
    │    sys.settrace(collector.make_trace_callback())
    │    exec(compiled, {"__name__": "<snippet>"})
    │    sys.settrace(None)
    │
    ├─ Phase C: Auto-call (fuzz) every defined function
    │    sys.settrace(collector.make_trace_callback())
    │    for fn_name in fn_names:
    │      fn = namespace[fn_name]
    │      args = [_infer_fuzz_value(param) for param in fn's parameters]
    │        param name heuristics:
    │          *idx*/*pos*     → 5
    │          *denom*/*div*   → 0     (exercises divide-by-zero)
    │          *arr*/*buf*     → [1,2,3]
    │          *obj*/*ptr*     → None
    │          anything else   → "fuzz_str"
    │        fallback sequence: ["fuzz_str", 42, 0, [1,2,3], {}, None, b"bytes"]
    │      fn(*args)
    │    sys.settrace(None)
    │
    └─ StateCollector.make_trace_callback()
         returns _trace(frame, event, arg):
           if event != "line": return
           if frame.f_code.co_filename != "<snippet>": return  (skip stdlib frames)
           local_vars = {
             k: safe_repr(v)
             for k, v in frame.f_locals.items()
             if not k.startswith("__")
             and not isinstance(v, (types.ModuleType, types.FunctionType, type))
           }
           collector.states.append(CapturedState(
             line_no       = frame.f_lineno,
             function_name = frame.f_code.co_name,
             local_vars    = local_vars,
             call_stack    = [f.co_name for snippet frames in stack],
           ))

  After run_dynamic_analysis():

  pipeline/helpers.py :: _apply_value_fields(snapshots, collector)
    states_by_line = collector.get_states_by_line()   {line: [CapturedState,...]}
    for snap at line L:
      captured = states_by_line[L]
      snap.V = VField(values=dict(captured[-1].local_vars), populated=True)
      (uses LAST capture at that line — most recent execution)

  pipeline/helpers.py :: _apply_lifecycle_fields(snapshots, tracker)
    state = tracker.get_state()
    l = LField(
      open_files    = state["open_files"],     ids of handles still open (leaked)
      closed_files  = state["closed_files"],   ids properly closed
      held_locks    = state["held_locks"],      ids of locks never released (leaked)
      released_locks= state["released_locks"],
      populated     = True,
    )
    for snap in snapshots:
      snap.L = l     ← SAME LField object on every snapshot (lifecycle is global)

  pipeline/helpers.py :: _apply_stub_call_sites(snapshots, registry)
    for each call intercepted by a stub:
      find or create a snapshot at that line
      snap.V.values["arg_0"] = repr(arg0)
      snap.V.values["kw_name"] = repr(kwarg)

OUTPUT
──────
  Each snap.V: VField
    .values    = {"user_input": "'fuzz_str'", "bar": "42", ...}
    .populated = True if any values captured

  Each snap.L: LField  (same object on all snapshots)
    .open_files     = set of handle IDs still open
    .closed_files   = set of handle IDs closed
    .held_locks     = set of lock IDs never released
    .released_locks = set of lock IDs released
    .populated      = True if any lifecycle activity occurred
```

---

## Layer 0 — Semgrep + Intrinsic Candidates

```
INPUT
─────
  source: str                (written to temp file for Semgrep subprocess)
  snapshots: List[Snapshot]  (with T/V/L already populated — needed by verifiers)

PROCESS — Part A: Semgrep community rules
─────────────────────────────────────────
  semgrep/scanner.py :: scan_file(source)
    │
    ├─ writes source to temp file
    ├─ runs: semgrep scan --json --quiet
    │          --config p/python
    │          --config p/security-audit
    │          --config rules/execsae_custom.yaml
    │          <tempfile>
    ├─ parses JSON output
    │    for each Semgrep result r:
    │      cwe_ids = extract CWEs from r.metadata.cwe  (or infer from rule ID)
    │      cwe_ids = [normalize(c) for c in cwe_ids]
    │        normalize: CWE-95→CWE-94, CWE-77→CWE-78  (cwe_aliases.py)
    │      for each cwe_id:
    │        yield {
    │          "cwe":        cwe_id,
    │          "rule_id":    r.check_id,
    │          "line_start": r.start.line,
    │          "line_end":   r.end.line,
    │          "metavars":   r.extra.metavars,  {"$VAR": {"abstract_content": "..."}}
    │          "severity":   r.extra.severity,
    │          "message":    r.extra.message,
    │        }
    └─ returns semgrep_candidates: List[Dict]

  pipeline/helpers.py :: _attach_semgrep_candidates(snapshots, semgrep_candidates)
    builds {line: [candidates]} index
    for snap at line L:
      snap.semgrep_candidates = candidates where line_start ≤ L ≤ line_end

PROCESS — Part B: C-field intrinsic candidates (CWE-328/330)
──────────────────────────────────────────────────────────────
  pipeline/helpers.py :: _generate_tag_candidates(snapshots)
    for each snapshot with kind="Call":
      func_name = snap.program_point.name
      for (func_set, cwe, rule_id) in _FUNC_INTRINSIC:
        if func_name in func_set:         ← sole gate (no C-tag check)
          emit {cwe, rule_id, line_start=line, line_end=line, message=...}

  _FUNC_INTRINSIC uses conservative subsets (NOT full constants.py):
    _ALWAYS_WEAK_HASH → CWE-328
      hashlib.md5, hashlib.sha1, md5, sha1, sha, MD5, SHA1, EVP_md5,
      EVP_sha1, EVP_md4, Crypto.Hash.MD5.new, Crypto.Hash.SHA1.new, ...
      EXCLUDED: hashlib.new  (argument-dependent — hashlib.new("sha256") is safe)

    _ALWAYS_WEAK_RNG  → CWE-330
      random.random, random.randint, random.choice, random.shuffle,
      random.uniform, random.randbytes, rand, srand, Math.random
      EXCLUDED: random.randrange, random.sample, numpy.random.*, datetime.now
      (these caused FPs in TN benchmark snippets)

  Candidates appended to snap.semgrep_candidates for relevant line.

PROCESS — Part C: Lifecycle candidates (CWE-401/667)
──────────────────────────────────────────────────────
  pipeline/helpers.py :: _generate_lifecycle_candidates(snapshots)
    for snap where snap.L is populated:
      if snap.L.open_files:
        emit {cwe:"CWE-401", rule_id:"execsae.lifecycle.resource-leak", ...}
      if snap.L.held_locks:
        emit {cwe:"CWE-667", rule_id:"execsae.lifecycle.lock-leak", ...}

  These bypass Semgrep entirely — Semgrep cannot detect runtime resource leaks.
  Candidates appended to snap.semgrep_candidates (distinguished by rule_id prefix
  "execsae.lifecycle." so merger handles them in Pass 3, not Pass 1).

OUTPUT
──────
  Each snap.semgrep_candidates: List[Dict]
    Each dict: {cwe, rule_id, line_start, line_end, metavars, severity, message}
    May include Semgrep hits + lifecycle hits + intrinsic CWE-328/330 hits.
```

---

## Layer 4 — Merge + Label

```
INPUT
─────
  snapshots: List[Snapshot]   (all four fields C/T/V/L populated)
  snippet: str                (raw source, for text-search verifiers)

PROCESS
───────
  pipeline/merger.py :: merge(snapshots, snippet)

  ┌─────────────────────────────────────────────────────────────┐
  │ PASS 1 — Semgrep candidates → verifier chains              │
  └─────────────────────────────────────────────────────────────┘
    for snap in snapshots:
      for candidate in snap.semgrep_candidates:
        if rule_id starts with "execsae.lifecycle.": skip  (handled in Pass 3)
        cwe = candidate["cwe"]
        chain = verifier_registry.get_chain(cwe)
          → returns verifier list from VERIFIER_REGISTRY, or [IntrinsicVerifier()]
        if ALL verifiers in chain return True:
          result[cwe] = 1
          label_sources[cwe] = {source:"semgrep", rule_id, line, ...}

  ┌─────────────────────────────────────────────────────────────┐
  │ PASS 2 — Taint-only CWEs from snap.T.sinks_reached        │
  └─────────────────────────────────────────────────────────────┘
    for snap in snapshots:
      for (sink_fn, cwe, line) in snap.T.sinks_reached:
        if cwe not in result:
          result[cwe] = 1
          label_sources[cwe] = {source:"taint", sink_fn, line}

  ┌─────────────────────────────────────────────────────────────┐
  │ PASS 3 — Lifecycle candidates from L-field                 │
  └─────────────────────────────────────────────────────────────┘
    for snap in snapshots:
      for candidate where rule_id starts "execsae.lifecycle.":
        chain = get_chain(cwe)   → ResourceLeakVerifier or LockLeakVerifier
        if ALL verifiers pass:
          result[cwe] = 1

  ┌─────────────────────────────────────────────────────────────┐
  │ PASS 4 — Off-snapshot taint hits (in full.py, not merger)  │
  └─────────────────────────────────────────────────────────────┘
    (handled in pipeline/full.py after merger.merge() returns)
    for hit in propagator.sink_hits:
      if hit.line NOT in snapshot_lines:       ← missed by Pass 2
        if hit.tainted_with ∩ _UNTRUSTED_TAINT_KINDS:
          result[cwe] = 1

VERIFIER CHAINS
───────────────
  Each verifier reads one or more of snap.T / snap.V / snap.L / candidate.

  IntrinsicVerifier       always returns True
                          used for: CWE-327, 1240, 295, 377, 732, 347, 290,
                                    862, 185, 807, 328  (Semgrep or C-tag found it → done)

  BenignTimeVerifier      returns False if func_name is a time function AND
                          snippet has no security keyword (password/token/key/secret/auth/nonce/salt)
                          used for: CWE-330  (time() as RNG only matters in security context)

  TaintVerifier(cwe)      returns True if snap.T.sinks_reached contains an entry for this cwe
                          used for: CWE-89, 78, 94, 22, 502, 611, 918, 676, 79

  LiteralArgVerifier      returns True if the dangerous argument is NOT a literal constant
                          used for: CWE-78, 94, 502, 611, 918, 676
                          rationale: eval("1+1") is not a vulnerability

  SanitizerAbsenceVerifier returns True if none of the listed sanitizer names appear in snippet
                          used for: CWE-22  (os.path.basename, secure_filename, werkzeug)

  ConfigSuffixVerifier    returns False if the $PARAM metavar looks like a config constant name
                          (ALL_CAPS, ends in KEY/SECRET/TOKEN/PASSWORD, etc.)
                          used for: CWE-798  (reduces FPs on config variable names)

  HashWithoutSaltVerifier returns True if $HASH metavar is a credential-related name
                          AND no salt variable is present in snippet
                          used for: CWE-759

  SecurityContextVerifier returns True if snippet contains a security keyword
                          (password/token/nonce/secret/salt/key/auth/credential)
                          used for: CWE-338  (weak PRNG only matters when used for security)

  YamlSafeLoaderVerifier  returns True if no safe loader (yaml.safe_load, SafeLoader) present
                          used for: CWE-502

  DefusedXmlVerifier      returns True if defusedxml is NOT imported in snippet
                          used for: CWE-611

  ResourceLeakVerifier    returns True if snap.L.open_files is non-empty
                          used for: CWE-401, 772

  LockLeakVerifier        returns True if snap.L.held_locks is non-empty
                          used for: CWE-667

  DivideByZeroVerifier    returns True if snap.V.values contains a divisor variable == 0
                          used for: CWE-369

  BufferOverflowVerifier  returns True if snap.V.values shows dst_size < src_length
                          used for: CWE-120

OUTPUT
──────
  AnalysisResult
    .snippet_labels  = {"CWE-89": 1, "CWE-22": 1, ...}   authoritative final labels
    .label_sources   = {
        "CWE-89": {"source": "taint",   "sink_fn": "cursor.execute", "line": 49},
        "CWE-22": {"source": "semgrep", "rule_id": "python.lang.security...", "line": 31},
      }
    .taint_sink_hits = propagator.sink_hits   (raw, for debugging)
    .dynamic_ran     = True / False
    .warnings        = ["Semgrep scan failed: ...", ...]
```

---

## Data structures at a glance

```
Snapshot
  .program_point   ProgramPoint(line_no, col_offset, kind, name)
                     kind ∈ {"FunctionDef", "Call", "stubbed_call"}
  .C               CField
                     .stack              List[str]    enclosing function names
                     .local_calls        List[str]    calls visible in this scope
                     .tags               Set[str]     display tags (not used for gating)
                     .enclosing_function str | None
  .T               TField
                     .tainted            Set[str]     var names with any taint
                     .tainted_with       Dict[str, Set[str]]   var → taint kinds
                     .sources            Dict[str, str]        var → source description
                     .sinks_reached      Set[Tuple]   (sink_fn, cwe, line)
                     .populated          bool
  .V               VField
                     .values             Dict[str, str]  var → safe_repr(value)
                     .populated          bool
  .L               LField
                     .open_files         Set[str]     leaked file handle IDs
                     .closed_files       Set[str]     properly closed handle IDs
                     .held_locks         Set[str]     leaked lock IDs
                     .released_locks     Set[str]     properly released lock IDs
                     .populated          bool
  .semgrep_candidates  List[Dict]
                     [{cwe, rule_id, line_start, line_end, metavars, severity, message}]

TaintValue  (internal to propagator, NOT stored on snapshot)
  .taints    Set[str]   taint kinds present  e.g. {"http_param", "param"}
  .sources   List[Tuple[int, str]]   [(line, source_fn_name)]
```

---

## Taint kind reference

| Kind | Meaning | Untrusted? | External gate? |
|------|---------|-----------|----------------|
| `param` | function parameter (unknown caller) | no | no |
| `http_param` | `request.args.get`, `request.form.get`, etc. | yes | yes |
| `http_body` | `request.get_json()`, `request.data` | yes | yes |
| `http_header` | `request.headers.get` | yes | yes |
| `file_upload` | `request.files.get` | yes | yes |
| `cli_arg` | `sys.argv`, `os.getenv` | yes | yes |
| `env_var` | `os.environ.get` | yes | yes |
| `stdin` | `input()`, `sys.stdin.read` | yes | yes |
| `file_content` | result of reading a file | yes (direct) | **no** (excluded from relaxed gate) |

Sink hits fire CWE when: taint kind ∈ `_UNTRUSTED_TAINT_KINDS` (direct), OR any `_EXTERNAL_INPUT_KINDS` taint exists anywhere in snippet (relaxed gate for cross-function flows).
