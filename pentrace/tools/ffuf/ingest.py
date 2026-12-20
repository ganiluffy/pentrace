"""FFUF -of json -> one Info finding per base URL listing what was found.

Content discovery finds paths, not vulnerabilities: each path still needs a manual look.
"""

import json
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from pentrace.core import findings
from pentrace.core.findings import IngestResult
from pentrace.db import Evidence, Job

SHOW = 200


def ingest(s: Session, job: Job, path: Path, evidence: list[Evidence]) -> IngestResult:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as e:
        raise ValueError(f"cannot parse FFUF JSON: {e}") from e
    res = IngestResult()
    in_scope = findings.ScopeFilter(s, job.assessment_id)
    rows = []
    for r in data.get("results") or []:
        url = str(r.get("url", ""))
        if not url or not in_scope(url):
            res.out_of_scope += 1
            continue
        rows.append(
            (
                int(r.get("status", 0)),
                url,
                int(r.get("length", 0)),
                str(r.get("redirectlocation") or ""),
            )
        )
    if not rows:
        return res
    rows.sort()
    base = str((data.get("config") or {}).get("url") or rows[0][1]).replace("FUZZ", "")
    u = urlsplit(rows[0][1])
    host = u.hostname or ""
    asset = findings.asset(s, job.assessment_id, host)
    listing = "\n".join(
        f"- {st} {url} ({ln} B)" + (f" -> {loc}" if loc else "") for st, url, ln, loc in rows[:SHOW]
    )
    more = f"\n... and {len(rows) - SHOW} more (see evidence)" if len(rows) > SHOW else ""
    _, new = findings.upsert(
        s,
        assessment_id=job.assessment_id,
        dedupe_key=f"ffuf:content:{base}",
        evidence=evidence,
        title=f"Content discovery: {len(rows)} path(s) found under {base}",
        category="content-discovery",
        severity="info",
        confidence="firm",
        source_id="ffuf",
        description=(
            "FFUF found these paths (status, URL, size). Review each one - admin panels, backups, "
            "configuration files and 401/403 areas deserve a manual look.\n\n" + listing + more
        ),
        reproduction=str(data.get("commandline") or f"ffuf -u {base}FUZZ -w <wordlist>"),
        url=base,
        asset_id=asset.id,
        ip=host,
        port=u.port or (443 if u.scheme == "https" else 80),
        protocol="tcp",
        tool="ffuf",
    )
    res.hosts = 1
    res.count(new)
    return res
