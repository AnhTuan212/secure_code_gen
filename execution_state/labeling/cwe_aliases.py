_ALIASES = {
    "CWE-95": "CWE-94",  # eval/exec: Semgrep uses CWE-95, ExecSAE uses CWE-94
    "CWE-77": "CWE-78",  # shell injection variant
}


def normalize(cwe: str) -> str:
    return _ALIASES.get(cwe, cwe)
