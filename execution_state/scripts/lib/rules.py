"""Per-language rule discovery and target-file globbing.

Layout convention:

    rules/<LangSubdir>/*.yaml      ← Semgrep rule files for that language

Each language gets one or more rule subdirectories (so a language can have
both generic and OWASP-overfit rules). The same language entry tells the
target-expander which file extensions to scan inside a directory.

To add a new language:
    1. Create rules/<MyLang>/ with one or more *.yaml rule files.
    2. Add an entry to LANG_CONFIG below (and SOURCE_EXT for benchmarking).
"""
from __future__ import annotations

from pathlib import Path

# rules/ lives next to scripts/, two levels up from this file
RULES_DIR = Path(__file__).resolve().parent.parent.parent / "rules"

# rule_dirs:  subdirs of rules/ to load YAML rules from
# file_globs: file patterns to scan when given a directory target
LANG_CONFIG: dict[str, dict] = {
    "python": {
        "rule_dirs":  ["python", "OWASP_Python"],
        "file_globs": ["*.py"],
    },
    "java": {
        "rule_dirs":  ["Java_strict", "OWASP_Java"],
        "file_globs": ["*.java"],
    },
    "javascript": {
        "rule_dirs":  ["JavaScript", "javascript"],
        "file_globs": ["*.js", "*.jsx", "*.mjs", "*.cjs"],
    },
    "typescript": {
        "rule_dirs":  ["TypeScript", "typescript"],
        "file_globs": ["*.ts", "*.tsx"],
    },
    "go": {
        "rule_dirs":  ["Go", "go"],
        "file_globs": ["*.go"],
    },
    "ruby": {
        "rule_dirs":  ["Ruby", "ruby"],
        "file_globs": ["*.rb"],
    },
}

# Source-file extension for benchmark name → path lookup (used by evaluate.py)
SOURCE_EXT: dict[str, str] = {
    "python":     ".py",
    "java":       ".java",
    "javascript": ".js",
    "typescript": ".ts",
    "go":         ".go",
    "ruby":       ".rb",
}


def supported_languages() -> list[str]:
    """Return the alphabetically sorted list of supported languages."""
    return sorted(LANG_CONFIG.keys())


def get_rule_files(language: str) -> list[Path]:
    """Return all *.yaml/*.yml rule files for the given language.

    Walks every configured rule subdirectory (skipping ones that don't
    exist yet) and returns absolute paths.
    """
    cfg = LANG_CONFIG.get(language)
    if not cfg:
        raise SystemExit(
            f"Unknown language {language!r}. Known: {supported_languages()}"
        )
    files: list[Path] = []
    for sub in cfg["rule_dirs"]:
        sub_dir = RULES_DIR / sub
        if not sub_dir.exists():
            continue
        files.extend(sorted(sub_dir.rglob("*.yaml")))
        files.extend(sorted(sub_dir.rglob("*.yml")))
    return files


def expand_targets(args: list[str], file_globs: list[str]) -> list[str]:
    """Resolve CLI targets to a list of files.

    - A directory is expanded recursively using `file_globs`.
    - A file is kept regardless of extension (so `--language java foo.txt`
      still tries to scan foo.txt).
    """
    out: list[str] = []
    for arg in args:
        path = Path(arg)
        if path.is_dir():
            for glob in file_globs:
                out.extend(str(f) for f in path.rglob(glob))
        else:
            out.append(str(path))
    return out
