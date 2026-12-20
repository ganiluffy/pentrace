"""Live events from the screenshot driver's stdout."""

from typing import Any


def live(line: str) -> list[tuple[str, dict[str, Any]]]:
    kind, _, rest = line.partition(" ")
    if kind == "FOUND":
        return [("job.found", {"what": "screenshot", "where": rest})]
    if kind == "BLOCKED":
        return [("job.found", {"what": "blocked (out of scope)", "where": rest})]
    return []
