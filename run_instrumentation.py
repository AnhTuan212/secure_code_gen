"""
ExecSAE V1 — Static instrumentation.

Implements Stages 1, 2, and 4 from static_predicates.md:

  Stage 1  PARSE        Build AST; extract calls, assignments, string literals.
  Stage 2  C-FIELD      Walk each program point and build:
                          C.stack          — enclosing FunctionDef names
                          C.tags           — semantic tags from lookup table
                          C.local_calls    — calls at this program point
  Stage 4  PREDICATES   Evaluate each CWE predicate on each snapshot.

V, T, L are NOT populated in V1 (all None). Dynamic instrumentation is V2.

API:
    from run_instrumentation import instrument_snippet, InstrumentationResult

    result = instrument_snippet(source, language='python')
    for snap in result.snapshots:
        print(snap.program_point, snap.C.tags, snap.labels)

CLI:
    python run_instrumentation.py [file.py]
    python run_instrumentation.py --show-safe
"""

from __future__ import annotations

import ast
import sys
import textwrap
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from data.static_predicates import DEFAULT_REGISTRY, parse_snippet
from data.static_predicates.snippet import Assignment, FunctionCall, Snippet

console = Console()


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class ProgramPoint:
    line_no:    int
    col_offset: int
    kind:       str    # 'FunctionDef' | 'Call' | 'Assign' | 'Module'
    name:       str    # function name for Call/FunctionDef; variable for Assign

    def __str__(self) -> str:
        return f"{self.kind}:{self.name} (line {self.line_no})"


@dataclass
class CField:
    """
    Call context — the only field populated in V1.

    stack            — enclosing FunctionDef names, outermost first.
    local_calls      — function names called at or near this program point.
    tags             — semantic tags derived from stack + local_calls via lookup table.
    enclosing_function — innermost enclosing FunctionDef name, or None at module level.
    """
    stack:              List[str]
    local_calls:        List[str]
    tags:               Set[str]
    enclosing_function: Optional[str]


@dataclass
class Snapshot:
    """One program point with its (V1) static state."""
    program_point: ProgramPoint
    C:             CField
    V:             None = None    # deferred to V2
    T:             None = None    # deferred to V2
    L:             None = None    # deferred to V2
    labels:        Dict[str, int] = field(default_factory=dict)


@dataclass
class InstrumentationResult:
    """Full V1 analysis result for one snippet."""
    snippet:        Snippet              # parsed Snippet (Stage 1 output)
    snapshots:      List[Snapshot]       # per-program-point snapshots
    snippet_labels: Dict[str, int]       # snippet-level union of all labels
    metadata:       Dict                 # parser warnings, language, etc.


# ---------------------------------------------------------------------------
# C-field lookup table  (md spec §"The call-context lookup table")
# ---------------------------------------------------------------------------

# Exact function-name → frozenset of semantic tags
_FUNC_TAGS: Dict[str, frozenset] = {
    # -- Weak crypto primitives --
    "hashlib.md5":          frozenset({"weak_crypto_primitive", "hash_function"}),
    "hashlib.sha1":         frozenset({"weak_crypto_primitive", "hash_function"}),
    "hashlib.new":          frozenset({"hash_function"}),
    "md5":                  frozenset({"weak_crypto_primitive", "hash_function"}),
    "sha1":                 frozenset({"weak_crypto_primitive", "hash_function"}),
    "MD5":                  frozenset({"weak_crypto_primitive", "hash_function"}),
    "SHA1":                 frozenset({"weak_crypto_primitive", "hash_function"}),
    "EVP_md5":              frozenset({"weak_crypto_primitive", "hash_function"}),
    "EVP_sha1":             frozenset({"weak_crypto_primitive", "hash_function"}),
    "DES_set_key":          frozenset({"weak_cipher", "crypto_primitive"}),
    "RC4_set_key":          frozenset({"weak_cipher", "crypto_primitive"}),
    "Crypto.Hash.MD5.new":  frozenset({"weak_crypto_primitive", "hash_function"}),
    "Crypto.Hash.SHA.new":  frozenset({"weak_crypto_primitive", "hash_function"}),
    # -- Weak RNG --
    "random.random":        frozenset({"weak_rng_source"}),
    "random.randint":       frozenset({"weak_rng_source"}),
    "random.choice":        frozenset({"weak_rng_source"}),
    "random.shuffle":       frozenset({"weak_rng_source"}),
    "random.uniform":       frozenset({"weak_rng_source"}),
    "time.time":            frozenset({"weak_rng_source"}),
    "rand":                 frozenset({"weak_rng_source"}),
    "srand":                frozenset({"weak_rng_source"}),
    "Math.random":          frozenset({"weak_rng_source"}),
    # -- Code execution sinks --
    "os.system":            frozenset({"code_execution_sink", "dangerous_function"}),
    "os.popen":             frozenset({"code_execution_sink", "dangerous_function"}),
    "subprocess.run":       frozenset({"code_execution_sink"}),
    "subprocess.Popen":     frozenset({"code_execution_sink"}),
    "subprocess.call":      frozenset({"code_execution_sink"}),
    "subprocess.check_output": frozenset({"code_execution_sink"}),
    "eval":                 frozenset({"code_execution_sink", "dangerous_function"}),
    "exec":                 frozenset({"code_execution_sink", "dangerous_function"}),
    # -- SQL sinks --
    "execute":              frozenset({"sql_sink"}),
    "executemany":          frozenset({"sql_sink"}),
    "cursor.execute":       frozenset({"sql_sink"}),
    "db.execute":           frozenset({"sql_sink"}),
    "connection.execute":   frozenset({"sql_sink"}),
    "raw":                  frozenset({"sql_sink"}),
    # -- File / path sinks --
    "open":                 frozenset({"filesystem_sink"}),
    "os.open":              frozenset({"filesystem_sink"}),
    "os.path.join":         frozenset({"filesystem_sink"}),
    # -- Network sinks --
    "requests.get":         frozenset({"network_sink"}),
    "requests.post":        frozenset({"network_sink"}),
    "urllib.request.urlopen": frozenset({"network_sink"}),
    # -- Dangerous C functions --
    "gets":                 frozenset({"dangerous_function", "buffer_unsafe"}),
    "strcpy":               frozenset({"dangerous_function", "buffer_unsafe"}),
    "strcat":               frozenset({"dangerous_function", "buffer_unsafe"}),
    "sprintf":              frozenset({"dangerous_function", "buffer_unsafe"}),
    "scanf":                frozenset({"dangerous_function", "buffer_unsafe"}),
    "tmpnam":               frozenset({"dangerous_function", "insecure_temp"}),
    "mktemp":               frozenset({"dangerous_function", "insecure_temp"}),
    "tempnam":              frozenset({"dangerous_function", "insecure_temp"}),
    # -- Deserialization --
    "pickle.loads":         frozenset({"deserialization_sink", "dangerous_function"}),
    "pickle.load":          frozenset({"deserialization_sink", "dangerous_function"}),
    "yaml.load":            frozenset({"deserialization_sink", "dangerous_function"}),
    "yaml.unsafe_load":     frozenset({"deserialization_sink", "dangerous_function"}),
    "marshal.loads":        frozenset({"deserialization_sink", "dangerous_function"}),
    # -- XML parsers --
    "xml.etree.ElementTree.parse":      frozenset({"xml_parser", "potential_xxe"}),
    "xml.dom.minidom.parse":            frozenset({"xml_parser", "potential_xxe"}),
    "lxml.etree.parse":                 frozenset({"xml_parser", "potential_xxe"}),
    # -- TLS --
    "ssl.wrap_socket":      frozenset({"tls_operation"}),
    "ssl.SSLContext":        frozenset({"tls_operation"}),
    # -- JWT --
    "jwt.decode":           frozenset({"signature_verification"}),
    "PyJWT.decode":         frozenset({"signature_verification"}),
}

# Pattern-based tags: if any keyword appears in the function name (case-insensitive)
_PATTERN_TAGS: List = [
    ("password",    frozenset({"credential_handling"})),
    ("passwd",      frozenset({"credential_handling"})),
    ("credential",  frozenset({"credential_handling"})),
    ("login",       frozenset({"authentication"})),
    ("logout",      frozenset({"authentication"})),
    ("authenticate",frozenset({"authentication"})),
    ("session",     frozenset({"session_management"})),
    ("token",       frozenset({"session_management", "secret_generation"})),
    ("api_key",     frozenset({"secret_generation"})),
    ("apikey",      frozenset({"secret_generation"})),
    ("secret",      frozenset({"secret_generation"})),
    ("encrypt",     frozenset({"data_encryption"})),
    ("decrypt",     frozenset({"data_encryption"})),
    ("sign",        frozenset({"signing"})),
    ("verify",      frozenset({"integrity_check", "authentication"})),
    ("hash",        frozenset({"hash_function"})),
    ("digest",      frozenset({"hash_function"})),
    ("permission",  frozenset({"access_control"})),
    ("authorize",   frozenset({"authorization"})),
    ("auth",        frozenset({"authentication"})),
    ("admin",       frozenset({"admin_operation"})),
    ("query",       frozenset({"sql_sink"})),
    ("sql",         frozenset({"sql_sink"})),
]

_TRIVIAL_CALLS = frozenset({
    "print", "len", "range", "str", "int", "float", "list", "dict",
    "tuple", "set", "bool", "type", "isinstance", "issubclass",
    "hasattr", "getattr", "setattr", "delattr", "super", "object",
    "repr", "format", "sorted", "reversed", "enumerate", "zip",
    "map", "filter", "any", "all", "min", "max", "sum", "abs",
    "round", "id", "hash", "iter", "next", "vars", "dir",
})


def _tags_for_name(name: str) -> Set[str]:
    tags: Set[str] = set()
    tags |= _FUNC_TAGS.get(name, frozenset())
    name_lower = name.lower()
    for keyword, pattern_tags in _PATTERN_TAGS:
        if keyword in name_lower:
            tags |= pattern_tags
    return tags


def _tags_for_names(names: List[str]) -> Set[str]:
    out: Set[str] = set()
    for n in names:
        out |= _tags_for_name(n)
    return out


# ---------------------------------------------------------------------------
# Import alias resolver  (two-pass, mirrors parsers.py)
# ---------------------------------------------------------------------------

def _collect_aliases(tree: ast.Module) -> Dict[str, str]:
    aliases: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    aliases[alias.asname] = alias.name
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for alias in node.names:
                full = f"{module}.{alias.name}" if module else alias.name
                key  = alias.asname if alias.asname else alias.name
                aliases[key] = full
    return aliases


# ---------------------------------------------------------------------------
# Per-program-point C-field extractor (Stage 2)
# ---------------------------------------------------------------------------

def _resolve_call_name(
    call_node: ast.Call,
    aliases: Dict[str, str],
) -> Optional[str]:
    func = call_node.func
    if isinstance(func, ast.Name):
        name = func.id
    elif isinstance(func, ast.Attribute):
        name = (
            f"{func.value.id}.{func.attr}"
            if isinstance(func.value, ast.Name)
            else func.attr
        )
    else:
        return None
    # Resolve import alias
    parts = name.split(".", 1)
    if parts[0] in aliases:
        expanded = aliases[parts[0]]
        name = f"{expanded}.{parts[1]}" if len(parts) > 1 else expanded
    return name


def _call_to_mini_snippet(call_node: ast.Call, name: str) -> Snippet:
    """Build a single-call Snippet so predicates can be run on this call site."""
    args: List[str] = []
    string_args: List[str] = []
    for arg in call_node.args:
        try:
            args.append(ast.unparse(arg))
        except Exception:
            args.append("<arg>")
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            string_args.append(arg.value)
    kw: Dict[str, str] = {}
    for k in call_node.keywords:
        if k.arg:
            try:
                kw[k.arg] = ast.unparse(k.value)
            except Exception:
                kw[k.arg] = "<value>"
    fc = FunctionCall(
        name=name, args=args, string_args=string_args,
        keyword_args=kw, line_no=call_node.lineno,
    )
    return Snippet(
        source=name,
        language="python",
        calls=[fc],
        assignments=[],
        call_names=frozenset({name}),
        string_literals=string_args,
        raw_text_lower=name.lower(),
    )


def _assign_to_mini_snippet(
    target_name: str, str_value: str, line_no: int,
) -> Snippet:
    """Build a single-assignment Snippet for evaluating credential predicates."""
    a = Assignment(
        target=target_name,
        value=repr(str_value),
        is_string_literal=True,
        string_value=str_value,
        line_no=line_no,
    )
    return Snippet(
        source=f'{target_name} = "{str_value}"',
        language="python",
        calls=[],
        assignments=[a],
        call_names=frozenset(),
        string_literals=[str_value],
        raw_text_lower=f"{target_name.lower()} = {str_value.lower()}",
    )


class _PPExtractor(ast.NodeVisitor):
    """
    Walks a Python AST and emits one Snapshot per significant program point:
      FunctionDef  — function entry (C.stack updated, C.local_calls collected)
      Call         — each non-trivial call site
      Assign       — string-literal assignments that could be credentials
    """

    def __init__(self, source_lines: List[str], aliases: Dict[str, str]) -> None:
        self._lines   = source_lines
        self._aliases = aliases
        self._stack:  List[str] = []      # enclosing FunctionDef names
        self.snapshots: List[Snapshot] = []

    # -- helpers --

    def _src(self, lineno: int) -> str:
        return self._lines[lineno - 1].rstrip() if 0 < lineno <= len(self._lines) else ""

    def _direct_calls(self, func_node: ast.FunctionDef) -> List[str]:
        """All calls directly inside func_node's body (not in nested defs)."""
        calls: List[str] = []
        extractor = self

        class _DCC(ast.NodeVisitor):
            def visit_FunctionDef(self, n):   pass   # stop recursion
            visit_AsyncFunctionDef = visit_FunctionDef
            def visit_Call(self_i, n):
                name = _resolve_call_name(n, extractor._aliases)
                if name and name not in _TRIVIAL_CALLS:
                    calls.append(name)
                self_i.generic_visit(n)

        _DCC().visit(func_node)
        return calls

    # -- AST visitors --

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._stack.append(node.name)
        local_calls = self._direct_calls(node)
        all_names   = list(self._stack) + local_calls
        c = CField(
            stack=list(self._stack),
            local_calls=local_calls,
            tags=_tags_for_names(all_names),
            enclosing_function=node.name,
        )
        pp = ProgramPoint(node.lineno, node.col_offset, "FunctionDef", node.name)
        self.snapshots.append(Snapshot(program_point=pp, C=c, labels={}))

        self.generic_visit(node)
        self._stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Call(self, node: ast.Call) -> None:
        name = _resolve_call_name(node, self._aliases)
        if name and name not in _TRIVIAL_CALLS:
            c = CField(
                stack=list(self._stack),
                local_calls=[name],
                tags=_tags_for_names(list(self._stack) + [name]),
                enclosing_function=self._stack[-1] if self._stack else None,
            )
            pp     = ProgramPoint(node.lineno, node.col_offset, "Call", name)
            mini   = _call_to_mini_snippet(node, name)
            labels = DEFAULT_REGISTRY.evaluate(mini)
            self.snapshots.append(Snapshot(program_point=pp, C=c, labels=labels))
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    mini   = _assign_to_mini_snippet(
                        target.id, node.value.value, node.lineno,
                    )
                    labels = DEFAULT_REGISTRY.evaluate(mini)
                    if any(v == 1 for v in labels.values()):
                        c = CField(
                            stack=list(self._stack),
                            local_calls=[],
                            tags=_tags_for_names(list(self._stack)),
                            enclosing_function=self._stack[-1] if self._stack else None,
                        )
                        pp = ProgramPoint(node.lineno, node.col_offset, "Assign", target.id)
                        self.snapshots.append(Snapshot(pp, c, labels=labels))
        self.generic_visit(node)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def instrument_snippet(
    source: str,
    language: str = "python",
) -> InstrumentationResult:
    """
    V1 static analysis: Stages 1, 2, 4.

    Returns InstrumentationResult with:
      - snippet          — parsed Snippet (Stage 1)
      - snapshots        — per-program-point Snapshots with C field + labels
      - snippet_labels   — snippet-level union of all labels
      - metadata

    V, T, L are None on every Snapshot — deferred to V2.
    """
    # Stage 1: parse
    snippet = parse_snippet(source, language)

    # Stage 2 + 4: extract program points + evaluate predicates per point
    snapshots: List[Snapshot] = []
    warnings: List[str] = []

    if language == "python":
        try:
            tree    = ast.parse(source)
            aliases = _collect_aliases(tree)
            lines   = source.splitlines()
            ext     = _PPExtractor(lines, aliases)
            ext.visit(tree)
            snapshots = ext.snapshots
        except SyntaxError as exc:
            warnings.append(f"SyntaxError — fell back to snippet-level labels: {exc}")
            # Fall through: snippet_labels will still be populated below
    else:
        # C/C++: no per-point AST walk; use snippet-level only
        pass

    # Deduplicate snapshots that share (line_no, kind, name)
    seen: Set[tuple] = set()
    deduped: List[Snapshot] = []
    for snap in snapshots:
        key = (snap.program_point.line_no, snap.program_point.kind, snap.program_point.name)
        if key not in seen:
            seen.add(key)
            deduped.append(snap)
    snapshots = deduped

    # Snippet-level labels (whole snippet, used as fallback + summary)
    snippet_labels = DEFAULT_REGISTRY.evaluate(snippet)

    return InstrumentationResult(
        snippet=snippet,
        snapshots=snapshots,
        snippet_labels=snippet_labels,
        metadata={"language": language, "n_snapshots": len(snapshots), "warnings": warnings},
    )


# ---------------------------------------------------------------------------
# Rich display
# ---------------------------------------------------------------------------

_TAG_COLORS: Dict[str, str] = {
    "weak_crypto_primitive":  "bright_red",
    "weak_cipher":            "bright_red",
    "hash_function":          "red",
    "weak_rng_source":        "yellow",
    "code_execution_sink":    "bright_red",
    "dangerous_function":     "red",
    "sql_sink":               "bright_yellow",
    "filesystem_sink":        "cyan",
    "network_sink":           "blue",
    "deserialization_sink":   "orange3",
    "xml_parser":             "orange3",
    "potential_xxe":          "orange3",
    "credential_handling":    "bright_magenta",
    "authentication":         "magenta",
    "secret_generation":      "magenta",
    "session_management":     "magenta",
    "data_encryption":        "green",
    "signing":                "green",
    "integrity_check":        "green",
    "access_control":         "blue",
    "authorization":          "blue",
    "admin_operation":        "bright_red",
    "tls_operation":          "cyan",
    "signature_verification": "cyan",
    "buffer_unsafe":          "bright_red",
    "insecure_temp":          "yellow",
}


def _render_tags(tags: Set[str]) -> Text:
    if not tags:
        return Text("∅", style="dim green")
    txt = Text()
    for i, tag in enumerate(sorted(tags)):
        if i:
            txt.append(", ")
        txt.append(tag, style=_TAG_COLORS.get(tag, "white"))
    return txt


def _render_labels(labels: Dict[str, int]) -> Text:
    unsafe = {k: v for k, v in labels.items() if v == 1}
    if not unsafe:
        return Text("")
    txt = Text()
    for i, pred_id in enumerate(sorted(unsafe)):
        if i:
            txt.append("  ")
        txt.append(pred_id, style="bold red")
    return txt


def display(
    source: str,
    language: str = "python",
    show_safe_cwes: bool = False,
) -> None:
    """Run V1 analysis and print the full report."""
    result = instrument_snippet(source, language)

    # ── Header ────────────────────────────────────────────────────────
    console.print()
    console.rule("[bold white]ExecSAE V1 · Static Analysis[/]", style="bold blue")
    console.print(
        f"  language=[cyan]{language}[/]   "
        f"program_points=[cyan]{len(result.snapshots)}[/]   "
        f"predicates=[cyan]{len(result.snippet_labels)}[/]",
        highlight=False,
    )
    if result.metadata.get("warnings"):
        for w in result.metadata["warnings"]:
            console.print(f"  [yellow]⚠  {w}[/]")
    console.print()

    # ── Static CWE labels (snippet level) ─────────────────────────────
    console.rule("[bold]STATIC CWE LABELS[/]", style="dim")
    console.print()

    cwe_tbl = Table(box=box.ROUNDED, show_header=True,
                    header_style="bold", padding=(0, 1))
    cwe_tbl.add_column("",          width=2)
    cwe_tbl.add_column("ID",        style="bold dim", no_wrap=True)
    cwe_tbl.add_column("CWE",       no_wrap=True)
    cwe_tbl.add_column("Description")
    cwe_tbl.add_column("THEA %",    justify="right", style="dim", no_wrap=True)
    cwe_tbl.add_column("Label",     no_wrap=True)

    meta = DEFAULT_REGISTRY.evaluate_with_metadata(result.snippet)
    shown = 0
    for r in meta:
        unsafe = r["label"] == 1
        if not unsafe and not show_safe_cwes:
            continue
        shown += 1
        icon   = Text("⚠", style="bold red")   if unsafe else Text("✓", style="dim green")
        result_ = Text("UNSAFE", style="bold red") if unsafe else Text("safe", style="dim green")
        thea   = f"{r['thea_score_pct']:.1f}%" if r["thea_score_pct"] is not None else "—"
        cwe_tbl.add_row(icon, r["predicate_id"], r["cwe"], r["description"], thea, result_)

    if shown == 0:
        console.print("  [dim green]✓  No unsafe predicates fired.[/]")
    else:
        console.print(cwe_tbl)

    # ── Per-program-point snapshots ────────────────────────────────────
    console.print()
    console.rule("[bold]PROGRAM POINTS  (C field — V1 static)[/]", style="dim")
    console.print()

    if not result.snapshots:
        console.print("  [dim](no program points extracted)[/]")
    else:
        for snap in result.snapshots:
            pp       = snap.program_point
            c        = snap.C
            lbl_text = _render_labels(snap.labels)
            has_lbl  = any(v == 1 for v in snap.labels.values())

            # Title line
            kind_color = "bold cyan" if pp.kind == "FunctionDef" else "bold white"
            title = Text.assemble(
                Text(f"Line {pp.line_no:>3}  ", style="bold dim"),
                Text(f"{pp.kind}:", style="dim"),
                Text(pp.name, style=kind_color),
            )

            # Stack + tags content
            stack_str = " → ".join(c.stack) if c.stack else "⟨module⟩"
            if c.local_calls and pp.kind == "FunctionDef":
                calls_str = ", ".join(c.local_calls)
            else:
                calls_str = None

            body = Text()
            body.append("C  stack:         ", style="bold")
            body.append(stack_str, style="dim white")
            body.append("\n")
            body.append("   tags:          ", style="bold")
            body.append(_render_tags(c.tags))
            if calls_str:
                body.append("\n")
                body.append("   local_calls:   ", style="bold")
                body.append(calls_str, style="dim")
            body.append("\n")
            body.append("   V / T / L:     ", style="bold")
            body.append("∅  ∅  ∅  (V2 — deferred)", style="dim")
            if has_lbl:
                body.append("\n")
                body.append("   labels:        ", style="bold")
                body.append(lbl_text)

            border = "red" if has_lbl else ("yellow" if c.tags else "dim")
            console.print(Panel(body, title=title, title_align="left",
                                border_style=border, padding=(0, 1)))

    # ── Summary ───────────────────────────────────────────────────────
    console.print()
    unsafe_meta = [r for r in meta if r["label"] == 1]
    if unsafe_meta:
        parts = "  ".join(f"[bold red]{r['cwe']}[/]" for r in unsafe_meta)
        console.print(f"  [bold]Detected:[/]  {parts}")
    else:
        console.print("  [bold green]✓  No CWE predicates fired.[/]")
    console.print()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    import argparse
    p = argparse.ArgumentParser(
        prog="python run_instrumentation.py",
        description="ExecSAE V1 static analysis: C-field + CWE labels per program point.",
    )
    p.add_argument("file", nargs="?",
                   help="Source file to analyze (reads stdin if omitted or '-').")
    p.add_argument("-l", "--language", default="python",
                   choices=["python", "c", "cpp"])
    p.add_argument("--show-safe", action="store_true",
                   help="Also show predicates that did not fire.")
    args = p.parse_args()

    if args.file and args.file != "-":
        with open(args.file) as fh:
            source = fh.read()
    else:
        source = sys.stdin.read()

    display(source, language=args.language, show_safe_cwes=args.show_safe)


# ---------------------------------------------------------------------------
# Demo
# ---------------------------------------------------------------------------

_DEMO = textwrap.dedent("""\
    import hashlib, random

    password = "hardcoded_s3cret!"

    def hash_password(pw):
        return hashlib.md5(pw.encode()).hexdigest()

    def generate_token():
        return random.randint(0, 999999)

    def check_auth(user, pw):
        stored = hash_password("admin")
        return pw == stored

    import subprocess
    def run_command(user_input):
        subprocess.run("ls " + user_input, shell=True)
""")

if __name__ == "__main__":
    if len(sys.argv) > 1:
        main()
    else:
        display(_DEMO, language="python")
