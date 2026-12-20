"""WhatWeb --log-json -> one Info finding per URL listing the technologies found."""

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from pentrace.core import findings
from pentrace.core.findings import IngestResult
from pentrace.db import Evidence, Job

SKIP = {"IP", "Country", "Title", "RedirectLocation", "UncommonHeaders"}


def _records(text: str) -> list[dict[str, Any]]:
    text = text.strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except ValueError:  # an interrupted run leaves an unterminated JSON array
        rows = []
        for line in text.splitlines():
            line = line.strip().strip(",[]")
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue
        if not rows:
            raise ValueError("no WhatWeb JSON records found") from None
        return [r for r in rows if isinstance(r, dict)]
    return [r for r in (data if isinstance(data, list) else [data]) if isinstance(r, dict)]


def ingest(s: Session, job: Job, path: Path, evidence: list[Evidence]) -> IngestResult:
    res = IngestResult()
    in_scope = findings.ScopeFilter(s, job.assessment_id)
    hosts = set()
    for r in _records(path.read_text(encoding="utf-8", errors="replace")):
        target = str(r.get("target", ""))
        if not target or not in_scope(target):
            res.out_of_scope += 1
            continue
        techs = []
        for name, info in sorted((r.get("plugins") or {}).items()):
            if name in SKIP or not isinstance(info, dict):
                continue
            detail = ", ".join(str(x) for x in (info.get("version") or info.get("string") or []))
            techs.append(f"{name}" + (f" ({detail})" if detail else ""))
        if not techs:
            continue
        u = urlsplit(target)
        host = u.hostname or ""
        hosts.add(host)
        asset = findings.asset(s, job.assessment_id, host)
        _, new = findings.upsert(
            s,
            assessment_id=job.assessment_id,
            dedupe_key=f"whatweb:technologies:{target}",
            evidence=evidence,
            title=f"Web technologies identified at {target}",
            category="fingerprint",
            severity="info",
            confidence="tentative",  # banners can be wrong or deliberately misleading
            source_id="whatweb",
            description=(
                f"WhatWeb (HTTP {r.get('http_status', '?')}) identified:\n- "
                + "\n- ".join(techs)
                + "\n\nLook up the versions for known vulnerabilities."
            ),
            reproduction=f"whatweb -a 1 {target}",
            url=target,
            asset_id=asset.id,
            ip=host,
            port=u.port or (443 if u.scheme == "https" else 80),
            protocol="tcp",
            tool="whatweb",
        )
        res.count(new)
    res.hosts = len(hosts)
    return res
