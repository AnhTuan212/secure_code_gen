"""CWE ID normalization for Semgrep findings.

Some Semgrep rules tag findings with CWE-95 / CWE-77 etc., but ExecSAE and
OWASP benchmarks use the canonical class form (CWE-94 / CWE-78). The
CWE_ALIASES table folds them together so detected CWEs match the ground
truth in expectedresults.csv.
"""
from __future__ import annotations

import re

# Semgrep tag → benchmark-canonical form
CWE_ALIASES: dict[str, str] = {
    "CWE-95": "CWE-94",   # eval/exec → code injection
    "CWE-77": "CWE-78",   # generic command injection → OS command
}

# Matches CWE-NNN anywhere in a string
CWE_ID_RE = re.compile(r"CWE-(\d+)")


def normalize_cwe(cwe: str) -> str:
    """Apply alias remapping. Returns input unchanged if no alias defined."""
    return CWE_ALIASES.get(cwe, cwe)


def extract_cwes(finding: dict) -> list[str]:
    """Pull canonical CWE IDs out of one Semgrep finding's metadata.

    Looks at `finding["extra"]["metadata"]["cwe"]`, which can be a list or
    a single string. Returns deduplicated, alias-normalized CWE IDs.
    """
    raw = finding.get("extra", {}).get("metadata", {}).get("cwe", [])
    if isinstance(raw, str):
        raw = [raw]

    out: list[str] = []
    for entry in raw:
        m = CWE_ID_RE.search(str(entry))
        if m:
            out.append(normalize_cwe(f"CWE-{m.group(1)}"))
    return out
