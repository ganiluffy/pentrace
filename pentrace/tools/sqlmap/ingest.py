"""sqlmap injection points -> High CWE-89 findings.

sqlmap prints (and logs to <output-dir>/<host>/log) one block per injectable parameter:
    Parameter: id (GET)
        Type: boolean-based blind
        Title: AND boolean-based blind - WHERE or HAVING clause
        Payload: id=1 AND 5523=5523
"""

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from pentrace.core import findings
from pentrace.core.findings import IngestResult
from pentrace.db import Evidence, Job

_PARAM = re.compile(r"^Parameter: (.+?) \((\S+)\)\s*$")
_FIELD = re.compile(r"^\s+(Type|Title|Payload): (.*)$")


def points(text: str) -> dict[tuple[str, str], list[dict[str, str]]]:
    """{(parameter, place): [{Type, Title, Payload}, ...]}"""
    out: dict[tuple[str, str], list[dict[str, str]]] = {}
    cur: list[dict[str, str]] | None = None
    for line in text.splitlines():
        if m := _PARAM.match(line):
            cur = out.setdefault((m.group(1), m.group(2)), [])
        elif line.strip() == "---":
            cur = None
        elif cur is not None and (m := _FIELD.match(line)):
            if m.group(1) == "Type" or not cur:
                cur.append({})
            cur[-1].setdefault(m.group(1), m.group(2))
    return {k: [t for t in v if t] for k, v in out.items()}


def ingest(s: Session, job: Job, path: Path, evidence: list[Evidence]) -> IngestResult:
    logs = sorted(path.rglob("log")) if path.is_dir() else []
    sources = logs or [Path(job.workdir) / "stdout.log"]
    text = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in sources)
    res = IngestResult()
    url = (json.loads(job.targets or "[]") or [""])[0]
    if not findings.ScopeFilter(s, job.assessment_id)(url):
        res.out_of_scope += 1
        return res
    u = urlsplit(url)
    host = u.hostname or ""
    found = points(text)
    if found:
        asset = findings.asset(s, job.assessment_id, host)
        res.hosts = 1
    for (param, place), techs in found.items():
        shown = "\n".join(
            f"- {t.get('Type', '?')}: {t.get('Title', '')}\n  Payload: {t.get('Payload', '')}"
            for t in techs
        )
        _, new = findings.upsert(
            s,
            assessment_id=job.assessment_id,
            dedupe_key=f"sqlmap:sqli:{u.scheme}://{u.netloc}{u.path}:{place}:{param}",
            evidence=evidence,
            title=f"SQL injection in {place} parameter '{param}'",
            category="injection",
            severity="high",
            confidence="firm",  # sqlmap confirmed a working payload
            cwe="CWE-89",
            source_id="sqlmap",
            description=f"sqlmap confirmed {param} ({place}) at {url} is injectable:\n{shown}",
            reproduction=f'sqlmap -u "{url}" -p {param} --batch --level 1 --risk 1',
            remediation=(
                "Use parameterized queries / prepared statements for every database call; "
                "never build SQL from request data."
            ),
            references="https://cwe.mitre.org/data/definitions/89.html\n"
            "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
            url=url,
            asset_id=asset.id,
            ip=host,
            port=u.port or (443 if u.scheme == "https" else 80),
            protocol="tcp",
            tool="sqlmap",
        )
        res.count(new)
    return res
