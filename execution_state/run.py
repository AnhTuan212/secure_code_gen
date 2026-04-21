"""
run.py — ExecSAE CLI entry point.

Usage:
    python run.py [file.py]            # V1: static C-field + CWE labels
    python run.py [file.py] --dynamic  # V2: adds taint + runtime execution
    python run.py --show-safe          # also show predicates that didn't fire

The display logic lives here; the analysis logic lives in pipeline/.
"""

from __future__ import annotations

import sys
import textwrap
from typing import Dict, Set

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from labeling import DEFAULT_REGISTRY
from pipeline.static import analyze_snippet_static

console = Console()


# ---------------------------------------------------------------------------
# Tag → color mapping for the rich display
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
    """Show 'predicate_id (CWE-xxx)' for every fired predicate."""
    unsafe = {k: v for k, v in labels.items() if v == 1}
    if not unsafe:
        return Text("")
    txt = Text()
    for i, pred_id in enumerate(sorted(unsafe)):
        if i:
            txt.append("  ")
        meta = DEFAULT_REGISTRY.metadata(pred_id)
        cwe = meta["cwe"] if meta else ""
        badge = f"{pred_id} ({cwe})" if cwe else pred_id
        txt.append(badge, style="bold red")
    return txt


# ---------------------------------------------------------------------------
# Main display function
# ---------------------------------------------------------------------------

def display(
    source: str,
    language: str = "python",
    show_safe_cwes: bool = False,
    dynamic: bool = False,
) -> None:
    """
    Run analysis and print the full report.

    dynamic=False → V1 static only (default).
    dynamic=True  → V2: static + taint propagation + sys.settrace execution.
    """
    v2_result = None
    if dynamic:
        try:
            from pipeline.full import analyze_snippet
            v2_result = analyze_snippet(source, language, populate_dynamic=True)
            result = v2_result.v1
            if v2_result.warnings:
                for w in v2_result.warnings:
                    console.print(f"  [yellow]⚠  V2: {w}[/]")
        except ImportError:
            console.print("  [yellow]⚠  pipeline.full not found — falling back to V1.[/]")
            result = analyze_snippet_static(source, language)
    else:
        result = analyze_snippet_static(source, language)

    # ── Header ────────────────────────────────────────────────────────
    console.print()
    console.rule("[bold white]ExecSAE · Static Analysis[/]", style="bold blue")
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
    # When V2 ran, taint-flow predicates were corrected against per-snapshot
    # evidence in _correct_labels_from_taint_evidence().  Override the static
    # predicate labels with the taint-aware snippet_labels so the top table
    # never shows a CWE that has no per-snapshot support.
    if dynamic:
        for r in meta:
            r["label"] = result.snippet_labels.get(r["predicate_id"], r["label"])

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

    # ── Verified CWE labels (Semgrep + ExecSAE verifier chains) ──────
    if v2_result is not None:
        console.print()
        console.rule("[bold]VERIFIED CWE LABELS  (Semgrep + ExecSAE)[/]", style="dim blue")
        console.print()
        verified = v2_result.verified_snippet_labels
        if verified:
            vtbl = Table(box=box.ROUNDED, show_header=True,
                         header_style="bold", padding=(0, 1))
            vtbl.add_column("",   width=2)
            vtbl.add_column("CWE", no_wrap=True)
            vtbl.add_column("Verdict", no_wrap=True)
            for cwe in sorted(verified):
                vtbl.add_row(
                    Text("⚠", style="bold red"),
                    cwe,
                    Text("CONFIRMED", style="bold red"),
                )
            console.print(vtbl)
        else:
            console.print("  [dim green]✓  No Semgrep candidates confirmed.[/]")

    # ── Per-program-point snapshots ────────────────────────────────────
    console.print()
    has_dynamic = any(
        getattr(s.V, "populated", False) or
        getattr(s.T, "populated", False) or
        getattr(s.L, "populated", False)
        for s in result.snapshots
    )
    header_mode = "V2 dynamic" if has_dynamic else "V1 static"
    console.rule(f"[bold]PROGRAM POINTS  (C + {header_mode})[/]", style="dim")
    console.print()

    if not result.snapshots:
        console.print("  [dim](no program points extracted)[/]")
    else:
        for snap in result.snapshots:
            pp       = snap.program_point
            c        = snap.C
            lbl_text = _render_labels(snap.labels)
            has_lbl  = any(v == 1 for v in snap.labels.values())

            kind_color = "bold cyan" if pp.kind == "FunctionDef" else "bold white"
            title = Text.assemble(
                Text(f"Line {pp.line_no:>3}  ", style="bold dim"),
                Text(f"{pp.kind}:", style="dim"),
                Text(pp.name, style=kind_color),
            )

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
            body.append("   V:             ", style="bold")
            v_obj = snap.V
            if v_obj is not None and getattr(v_obj, "populated", False):
                _SKIP = ("<module", "<function", "<class", "<built-in", "<method")
                meaningful = {
                    k: v for k, v in v_obj.values.items()
                    if not any(v.startswith(p) for p in _SKIP)
                }
                v_items = "  ".join(f"{k}={v}" for k, v in list(meaningful.items())[:6])
                body.append(v_items or "∅", style="dim white")
            else:
                body.append("∅  (V2)", style="dim")
            body.append("\n")
            body.append("   T:             ", style="bold")
            t_obj = snap.T
            if t_obj is not None and getattr(t_obj, "populated", False):
                tainted_vars = ", ".join(sorted(t_obj.tainted)) if t_obj.tainted else "∅"
                sink_hits    = len(t_obj.sinks_reached)
                body.append(f"tainted={{{tainted_vars}}}  sink_hits={sink_hits}", style="yellow")
            else:
                body.append("∅  (V2)", style="dim")
            body.append("\n")
            body.append("   L:             ", style="bold")
            l_obj = snap.L
            if l_obj is not None and getattr(l_obj, "populated", False):
                body.append(
                    f"open_files={len(l_obj.open_files)}  held_locks={len(l_obj.held_locks)}",
                    style="cyan",
                )
            else:
                body.append("∅  (V2)", style="dim")
            if has_lbl:
                body.append("\n")
                body.append("   labels:        ", style="bold")
                body.append(lbl_text)
            if snap.verified_labels:
                body.append("\n")
                body.append("   verified:      ", style="bold blue")
                body.append(
                    "  ".join(sorted(snap.verified_labels.keys())),
                    style="bold blue",
                )

            border = "red" if has_lbl else ("yellow" if c.tags else "dim")
            console.print(Panel(body, title=title, title_align="left",
                                border_style=border, padding=(0, 1)))

    # ── Summary ───────────────────────────────────────────────────────
    console.print()
    unsafe_meta = [r for r in meta if r["label"] == 1]
    if unsafe_meta:
        rich_parts = "  ".join(f"[bold red]{r['cwe']}[/]" for r in unsafe_meta)
        console.print(f"  [bold]Detected:[/]  {rich_parts}")
        # Plain-text summary on a single line — used by test runners that grep
        # for "Detected:" and must not be broken by rich's line-wrapping.
        cwe_plain = "  ".join(r["cwe"] for r in unsafe_meta)
        print(f"  Detected: {cwe_plain}", flush=True)
    else:
        console.print("  [bold green]✓  No CWE predicates fired.[/]")

    if v2_result is not None and v2_result.verified_snippet_labels:
        verified_plain = "  ".join(sorted(v2_result.verified_snippet_labels))
        console.print(f"  [bold blue]Verified:[/]  "
                      + "  ".join(f"[blue]{c}[/]" for c in sorted(v2_result.verified_snippet_labels)))
        print(f"  Verified: {verified_plain}", flush=True)
    console.print()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    import argparse
    p = argparse.ArgumentParser(
        prog="python run.py",
        description=(
            "ExecSAE instrumentation pipeline.  "
            "V1 (default): static C-field + CWE labels.  "
            "V2 (--dynamic): adds taint propagation + sys.settrace V/L fields."
        ),
    )
    p.add_argument("file", nargs="?",
                   help="Source file to analyze (reads stdin if omitted or '-').")
    p.add_argument("-l", "--language", default="python",
                   choices=["python", "c", "cpp"])
    p.add_argument("--show-safe", action="store_true",
                   help="Also show predicates that did not fire.")
    p.add_argument("--dynamic", action="store_true",
                   help="Enable V2: run taint propagation + sys.settrace execution "
                        "to populate V, T, L fields.")
    args = p.parse_args()

    if args.file and args.file != "-":
        with open(args.file) as fh:
            source = fh.read()
    else:
        source = sys.stdin.read()

    display(
        source,
        language=args.language,
        show_safe_cwes=args.show_safe,
        dynamic=args.dynamic,
    )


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
        # Run V1 demo by default; pass --dynamic to use V2.
        display(_DEMO, language="python", dynamic=False)
