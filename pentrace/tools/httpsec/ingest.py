"""HTTP security check JSON -> findings (one per failed check and origin)."""

import json
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from pentrace.core import findings
from pentrace.core.findings import IngestResult
from pentrace.db import SEVERITIES, Evidence, Job

REFERENCE = "https://owasp.org/www-project-secure-headers/"


def ingest(s: Session, job: Job, path: Path, evidence: list[Evidence]) -> IngestResult:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        final = str(data["final_url"])
    except (ValueError, KeyError) as e:
        raise ValueError(f"cannot read HTTP check output: {e}") from e
    res = IngestResult()
    u = urlsplit(final)
    host = u.hostname or ""
    if not findings.ScopeFilter(s, job.assessment_id)(final):
        res.out_of_scope = len(data.get("checks", []))
        return res
    origin = f"{u.scheme}://{u.netloc}"
    asset = findings.asset(s, job.assessment_id, host)
    res.hosts = 1
    for c in data.get("checks", []):
        sev = str(c.get("severity", "info"))
        _, new = findings.upsert(
            s,
            assessment_id=job.assessment_id,
            dedupe_key=f"httpsec:{c['id']}:{origin}",
            evidence=evidence,
            title=str(c["title"]),
            category="http-security",
            severity=sev if sev in SEVERITIES else "info",
            confidence="firm",  # read directly from the server's response
            cwe=str(c.get("cwe", "")),
            source_id=f"httpsec:{c['id']}",
            description=(
                f"{c.get('detail', '')}\n\nObserved at {final} (HTTP {data.get('status')})."
            ),
            reproduction=f"curl -sI {final}",
            references=REFERENCE,
            url=final,
            asset_id=asset.id,
            ip=host,
            port=u.port or (443 if u.scheme == "https" else 80),
            protocol="tcp",
            tool="httpsec",
        )
        res.count(new)
    return res
