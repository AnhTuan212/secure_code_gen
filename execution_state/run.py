"""
run.py — ExecSAE CLI entry point.

Usage:
    python run.py [file.py]            # V1: static C-field only
    python run.py [file.py] --dynamic  # V2: adds taint + runtime + Semgrep labels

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


# ---------------------------------------------------------------------------
# Main display function
# ---------------------------------------------------------------------------

_MODE_LABEL = {
    "static":  "Semgrep + C-tags",
    "taint":   "Semgrep + C-tags + Taint",
    "dynamic": "Semgrep + C-tags + Taint + Dynamic",
}


def display(
    source: str,
    language: str = "python",
    show_safe_cwes: bool = False,
    mode: str = "static",
) -> None:
    """
    Run analysis and print the full report.

    mode="static"  → Semgrep + C-tag intrinsic candidates → CWE labels (no taint/dynamic).
    mode="taint"   → adds taint propagation.
    mode="dynamic" → adds sys.settrace dynamic V/L execution.
    """
    v2_result = None
    try:
        from pipeline.full import analyze_snippet
        v2_result = analyze_snippet(
            source, language,
            populate_taint=(mode in ("taint", "dynamic")),
            populate_dynamic=(mode == "dynamic"),
        )
        result = v2_result.v1
        if v2_result.warnings:
            for w in v2_result.warnings:
                console.print(f"  [yellow]⚠  V2: {w}[/]")
    except ImportError:
        console.print("  [yellow]⚠  pipeline.full not found — falling back to V1.[/]")
        result = analyze_snippet_static(source, language)
        v2_result = None

    # ── Header ────────────────────────────────────────────────────────
    console.print()
    console.rule("[bold white]ExecSAE · Analysis[/]", style="bold blue")
    console.print(
        f"  language=[cyan]{language}[/]   "
        f"program_points=[cyan]{len(result.snapshots)}[/]   "
        f"mode=[cyan]{mode}[/]",
        highlight=False,
    )
    if result.metadata.get("warnings"):
        for w in result.metadata["warnings"]:
            console.print(f"  [yellow]⚠  {w}[/]")
    console.print()

    # ── CWE labels (Semgrep + C-tags [+ Taint [+ Dynamic]]) ───────────
    if v2_result is not None:
        console.rule(f"[bold]CWE LABELS  ({_MODE_LABEL.get(mode, mode)})[/]", style="dim blue")
        console.print()
        labels = v2_result.snippet_labels
        srcs   = v2_result.label_sources
        if labels:
            _SOURCE_STYLE = {
                "semgrep":  "blue",
                "taint":    "yellow",
                "dynamic":  "cyan",
                "static":   "magenta",
            }
            ltbl = Table(box=box.ROUNDED, show_header=True,
                         header_style="bold", padding=(0, 1))
            ltbl.add_column("",       width=2)
            ltbl.add_column("CWE",    no_wrap=True)
            ltbl.add_column("Source", no_wrap=True)
            ltbl.add_column("Detail", no_wrap=False)
            ltbl.add_column("Verdict", no_wrap=True)
            for cwe in sorted(labels):
                prov = srcs.get(cwe, {})
                src  = prov.get("source", "?")
                line = prov.get("line")
                detail_parts = []
                if line:
                    detail_parts.append(f"line {line}")
                if prov.get("sink_fn"):
                    detail_parts.append(f"sink={prov['sink_fn']}")
                elif prov.get("rule_id"):
                    rid = prov["rule_id"]
                    short = ".".join(rid.split(".")[-2:]) if "." in rid else rid
                    detail_parts.append(short)
                detail = "  ".join(detail_parts) if detail_parts else "—"
                ltbl.add_row(
                    Text("⚠", style="bold red"),
                    cwe,
                    Text(src, style=_SOURCE_STYLE.get(src, "white")),
                    Text(detail, style="dim"),
                    Text("DETECTED", style="bold red"),
                )

            # Semgrep candidates that fired but failed the verifier chain
            seen_rej: Set[tuple] = set()
            for snap in result.snapshots:
                for cand in snap.semgrep_candidates:
                    if cand.get("rule_id", "").startswith("execsae.lifecycle"):
                        continue
                    cwe = cand.get("cwe", "")
                    rid = cand.get("rule_id", "")
                    key = (cwe, rid)
                    if not cwe or key in seen_rej or cwe in labels:
                        seen_rej.add(key)
                        continue
                    seen_rej.add(key)
                    ln = cand.get("line_start")
                    short = ".".join(rid.split(".")[-2:]) if "." in rid else rid
                    parts = []
                    if ln:
                        parts.append(f"line {ln}")
                    if short:
                        parts.append(short)
                    ltbl.add_row(
                        Text("–", style="dim"),
                        Text(cwe, style="dim"),
                        Text("semgrep", style="dim"),
                        Text("  ".join(parts) if parts else "—", style="dim"),
                        Text("REJECTED", style="dim"),
                    )

            console.print(ltbl)
        else:
            console.print("  [dim green]✓  No CWEs detected.[/]")
        console.print()

    # ── Per-program-point snapshots ────────────────────────────────────
    has_dynamic = any(
        getattr(s.V, "populated", False) or
        getattr(s.T, "populated", False) or
        getattr(s.L, "populated", False)
        for s in result.snapshots
    )
    if mode == "dynamic" and has_dynamic:
        header_mode = "V2 dynamic"
    elif mode == "taint":
        header_mode = "V2 taint"
    else:
        header_mode = "V2 static"
    console.rule(f"[bold]PROGRAM POINTS  (C + {header_mode})[/]", style="dim")
    console.print()

    if not result.snapshots:
        console.print("  [dim](no program points extracted)[/]")
    else:
        for snap in result.snapshots:
            pp = snap.program_point
            c  = snap.C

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

            # Show Semgrep candidates at this line — ✓ verified (in labels), ✗ rejected
            if snap.semgrep_candidates:
                candidates = [
                    c for c in snap.semgrep_candidates
                    if not c.get("rule_id", "").startswith("execsae.lifecycle")
                ]
                if candidates:
                    body.append("\n")
                    body.append("   semgrep:       ", style="bold blue")
                    srcs = v2_result.label_sources if v2_result else {}
                    for i, cand in enumerate(candidates):
                        if i:
                            body.append("  ")
                        cwe = cand["cwe"]
                        verified = cwe in srcs and srcs[cwe].get("source") == "semgrep"
                        if verified:
                            body.append("✓ ", style="bold green")
                            body.append(cwe, style="green")
                        else:
                            body.append("✗ ", style="dim red")
                            body.append(cwe, style="dim")

            border = "yellow" if c.tags else "dim"
            console.print(Panel(body, title=title, title_align="left",
                                border_style=border, padding=(0, 1)))

    # ── Summary ───────────────────────────────────────────────────────
    console.print()
    if v2_result is not None:
        labels = v2_result.snippet_labels
        if labels:
            rich_parts = "  ".join(f"[bold red]{cwe}[/]" for cwe in sorted(labels))
            console.print(f"  [bold]Labels:[/]  {rich_parts}")
            # Plain-text summary — used by test runners that grep for "Labels:"
            cwe_plain = "  ".join(sorted(labels))
            print(f"  Labels: {cwe_plain}", flush=True)
        else:
            console.print("  [bold green]✓  No CWEs detected.[/]")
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
            "static (default): Semgrep + C-tag intrinsic candidates → CWE labels.  "
            "--taint: adds shadow taint propagation.  "
            "--dynamic: adds sys.settrace V/L execution."
        ),
    )
    p.add_argument("file", nargs="?",
                   help="Source file to analyze (reads stdin if omitted or '-').")
    p.add_argument("-l", "--language", default="python",
                   choices=["python", "c", "cpp"])
    p.add_argument("--show-safe", action="store_true",
                   help="(no-op; kept for backwards compatibility)")
    mode_group = p.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--taint", action="store_true",
        help="Taint mode: Semgrep + C-tag intrinsic candidates + taint propagation. "
             "No dynamic execution.",
    )
    mode_group.add_argument(
        "--dynamic", action="store_true",
        help="Dynamic mode: taint + sys.settrace execution to populate V/L fields.",
    )
    args = p.parse_args()

    if args.file and args.file != "-":
        with open(args.file) as fh:
            source = fh.read()
    else:
        source = sys.stdin.read()

    if args.dynamic:
        mode = "dynamic"
    elif args.taint:
        mode = "taint"
    else:
        mode = "static"

    display(
        source,
        language=args.language,
        show_safe_cwes=args.show_safe,
        mode=mode,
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
        display(_DEMO, language="python", mode="static")
