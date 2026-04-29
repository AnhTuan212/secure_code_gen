"""Per-file Semgrep JSON dumping."""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path


def dump_per_file_json(raw: dict, targets: list[str], out_dir: Path) -> None:
    """Write one `<basename>.json` per target into `out_dir`.

    Each per-file JSON keeps Semgrep's top-level metadata (`version`,
    `errors`, `time`, etc.) but `results` and `paths` are filtered to that
    one target so each file only references itself.
    """
    out_dir.mkdir(parents=True, exist_ok=True)

    by_path: dict[str, list[dict]] = defaultdict(list)
    for r in raw.get("results", []):
        by_path[r["path"]].append(r)
        by_path[str(Path(r["path"]).resolve())].append(r)

    common = {k: v for k, v in raw.items() if k not in ("results", "paths")}
    raw_paths = raw.get("paths", {}) or {}

    for target in targets:
        target_findings = _dedup_findings(
            by_path.get(target, [])
            + by_path.get(str(Path(target).resolve()), [])
        )
        per_file = {
            **common,
            "results": target_findings,
            "paths":   _filter_paths(raw_paths, target),
        }
        out_path = out_dir / (Path(target).stem + ".json")
        out_path.write_text(json.dumps(per_file, indent=2))

    print(f"[json] wrote {len(targets)} files to {out_dir}", file=sys.stderr)


def _dedup_findings(results: list[dict]) -> list[dict]:
    """Drop duplicates that arise from indexing by both raw and resolved paths."""
    seen: set[tuple] = set()
    out: list[dict] = []
    for r in results:
        sig = (r["check_id"], r["start"]["line"], r["start"]["col"])
        if sig in seen:
            continue
        seen.add(sig)
        out.append(r)
    return out


def _filter_paths(paths_obj: dict, target: str) -> dict:
    """Keep only entries from paths.scanned/skipped that match `target`."""
    target_resolved = str(Path(target).resolve())
    out = dict(paths_obj)
    for key in ("scanned", "skipped"):
        entries = paths_obj.get(key)
        if not entries:
            continue
        kept = []
        for entry in entries:
            p = entry if isinstance(entry, str) else entry.get("path", "")
            if p == target or p == target_resolved:
                kept.append(entry)
        out[key] = kept
    return out
