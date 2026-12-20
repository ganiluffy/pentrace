"""Scope for helper processes: the job folder's scope.json, written by PENTRACE at start."""

import json
from pathlib import Path

from pentrace.core import scope


class Scope:
    def __init__(self, path: Path = Path("scope.json")) -> None:
        data = json.loads(path.read_text(encoding="utf-8"))
        self.rules = [scope.Rule(kind, value) for kind, value in data["rules"]]
        self.ports = data.get("allowed_ports", "")
        self._cache: dict[str, scope.Decision] = {}

    def check(self, url: str) -> scope.Decision:
        if url not in self._cache:
            try:
                self._cache[url] = scope.check(self.rules, url, allowed_ports=self.ports)
            except scope.ScopeError as e:
                self._cache[url] = scope.Decision(False, str(e))
        return self._cache[url]
