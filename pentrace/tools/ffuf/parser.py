"""FFUF live output: results on stdout, ':: Progress: [n/total]' on stderr."""

import re
from typing import Any

_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_PROGRESS = re.compile(r"Progress: \[(\d+)/(\d+)\]")
_RESULT = re.compile(r"^(\S.*?)\s+\[Status: (\d+), Size: (\d+)")


def live(line: str) -> list[tuple[str, dict[str, Any]]]:
    line = _ANSI.sub("", line).strip()
    if m := _PROGRESS.search(line):
        done, total = int(m.group(1)), int(m.group(2))
        return [
            ("job.progress", {"percent": 100 * done / total if total else 0, "remaining": None})
        ]
    if m := _RESULT.match(line):
        return [("job.found", {"what": f"{m.group(2)} {m.group(1)}", "where": f"{m.group(3)} B"})]
    return []
