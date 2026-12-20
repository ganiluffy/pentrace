"""ZAP traditional-json report -> findings, one per alert type per site.

riskcode 0-3 = Informational/Low/Medium/High. Confidence 0 means ZAP itself marked the alert
a false positive - skipped. Only High/Confirmed confidence counts as "firm".
"""

import json
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from pentrace.core import findings
from pentrace.core.findings import IngestResult
from pentrace.db import Evidence, Job

RISK = {"0": "info", "1": "low", "2": "medium", "3": "high"}
text = findings.html_text


def ingest(s: Session, job: Job, path: Path, evidence: list[Evidence]) -> IngestResult:
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    if not isinstance(data, dict) or not isinstance(data.get("site"), list):
        raise ValueError("no 'site' list - not a ZAP traditional-json report")
    res = IngestResult()
    in_scope = findings.ScopeFilter(s, job.assessment_id)
    hosts = set()
    for site in data.get("site") or []:
        for al in site.get("alerts") or []:
            conf = str(al.get("confidence", "1"))
            if conf == "0":
                continue
            urls = [i.get("uri", "") for i in al.get("instances") or []]
            kept = [u for u in urls if u and in_scope(u)]
            res.out_of_scope += len(urls) - len(kept)
            if not kept:
                continue
            u = urlsplit(kept[0])
            host = u.hostname or ""
            origin = f"{u.scheme}://{u.netloc}"
            hosts.add(host)
            asset = findings.asset(s, job.assessment_id, host)
            cwe = str(al.get("cweid", ""))
            rule = str(al.get("alertRef") or al.get("pluginid", ""))
            shown = "\n".join(f"- {x}" for x in kept[:20])
            more = f"\n- ... and {len(kept) - 20} more" if len(kept) > 20 else ""
            _, new = findings.upsert(
                s,
                assessment_id=job.assessment_id,
                dedupe_key=f"zap:{rule}:{origin}",
                evidence=evidence,
                title=str(al.get("alert") or al.get("name") or f"ZAP alert {rule}"),
                category="web",
                severity=RISK.get(str(al.get("riskcode", "0")), "info"),
                confidence="firm" if conf in ("3", "4") else "tentative",
                cwe=f"CWE-{cwe}" if cwe.isdigit() and cwe != "0" else "",
                source_id=f"zap:{rule}",
                description=text(al.get("desc"))
                + (f"\n\n{text(al.get('otherinfo'))}" if al.get("otherinfo") else "")
                + f"\n\nAffected URLs ({len(kept)}):\n{shown}{more}",
                remediation=text(al.get("solution")),
                references=text(al.get("reference")),
                reproduction=f"Open {kept[0]} through ZAP and check the '{al.get('alert')}' alert.",
                url=kept[0],
                asset_id=asset.id,
                ip=host,
                port=u.port or (443 if u.scheme == "https" else 80),
                protocol="tcp",
                tool="zap",
            )
            res.count(new)
    res.hosts = len(hosts)
    return res
