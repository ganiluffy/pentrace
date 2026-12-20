"""Nuclei live output: JSONL results (stdout, -jsonl) and -stats-json progress (stderr)."""

import json
from typing import Any


def live(line: str) -> list[tuple[str, dict[str, Any]]]:
    if not line.startswith("{"):
        return []
    try:
        obj = json.loads(line)
    except ValueError:
        return []
    if not isinstance(obj, dict):
        return []
    if "template-id" in obj:
        info = obj.get("info") or {}
        return [
            (
                "job.finding",
                {
                    "severity": str(info.get("severity", "info")),
                    "name": str(info.get("name", obj["template-id"])),
                    "where": str(obj.get("matched-at") or obj.get("host", "")),
                },
            )
        ]
    if "percent" in obj:
        try:
            return [("job.progress", {"percent": float(obj["percent"]), "remaining": None})]
        except (TypeError, ValueError):
            return []
    return []
