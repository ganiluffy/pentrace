"""Live events from the HTTP check's stdout ("FINDING {...}")."""

import json
from typing import Any


def live(line: str) -> list[tuple[str, dict[str, Any]]]:
    kind, _, rest = line.partition(" ")
    if kind == "FINDING":
        try:
            return [("job.finding", json.loads(rest))]
        except ValueError:
            return []
    return []
