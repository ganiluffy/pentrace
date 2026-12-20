"""Burp Suite issues -> findings. Two inputs, one mapping:

- XML from Burp's "Report selected issues" (XML format), via `pentrace import burp file.xml`
- JSON posted by the PENTRACE Burp extension (extensions/burp) to the local API

Burp's severity and confidence are kept ("Certain" and "Firm" both become "firm"); issues Burp
marks as false positives are skipped. Request/response data is never copied into findings -
it stays in the hashed evidence file only.
"""

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from defusedxml import ElementTree as SafeET
from sqlalchemy.orm import Session

from pentrace.core import findings
from pentrace.core.findings import IngestResult
from pentrace.db import Evidence, Job

SEVERITY = {"high": "high", "medium": "medium", "low": "low", "information": "info"}
SKIP = {"false positive", "false_positive"}
_CWE = re.compile(r"CWE-(\d+)")
_URL = re.compile(r"https?://[^\s\"'<>]+")


def _xml_issues(raw: bytes) -> list[dict[str, str]]:
    try:
        root = SafeET.fromstring(raw)  # inline DTD allowed, entities (XXE) refused
    except Exception as e:  # noqa: BLE001 - defusedxml raises several types
        raise ValueError(f"cannot parse XML: {e}") from e
    if root.tag != "issues":
        raise ValueError("root element is not <issues>")
    out = []
    for i in root.iter("issue"):

        def f(tag: str, i: Any = i) -> str:
            return (i.findtext(tag) or "").strip()

        out.append(
            {
                "name": f("name"),
                "typeIndex": f("type"),
                "baseUrl": f("host").rstrip("/") + f("path"),
                "location": f("location"),
                "severity": f("severity"),
                "confidence": f("confidence"),
                "detail": f("issueDetail"),
                "background": f("issueBackground"),
                "remediation": f("remediationDetail"),
                "remediationBackground": f("remediationBackground"),
                "references": f("references"),
                "classifications": f("vulnerabilityClassifications"),
            }
        )
    return out


def issues(raw: bytes) -> list[dict[str, str]]:
    if raw.lstrip()[:1] == b"<":
        return _xml_issues(raw)
    try:
        data = json.loads(raw)
    except ValueError as e:
        raise ValueError(f"neither Burp XML nor PENTRACE extension JSON: {e}") from e
    if not isinstance(data, dict) or not isinstance(data.get("issues"), list):
        raise ValueError("JSON has no 'issues' list")
    return [{k: str(v or "") for k, v in i.items()} for i in data["issues"] if isinstance(i, dict)]


def ingest(s: Session, job: Job, path: Path, evidence: list[Evidence]) -> IngestResult:
    res = IngestResult()
    in_scope = findings.ScopeFilter(s, job.assessment_id)
    hosts = set()
    for i in issues(path.read_bytes()):
        sev = i.get("severity", "").strip().lower()
        url = i.get("baseUrl", "")
        if sev in SKIP or not i.get("name"):
            continue
        if not url or not in_scope(url):
            res.out_of_scope += 1
            continue
        u = urlsplit(url)
        host = u.hostname or ""
        hosts.add(host)
        asset = findings.asset(s, job.assessment_id, host)
        text = findings.html_text
        classes = i.get("classifications", "")
        cwe = _CWE.search(classes)
        refs = _URL.findall(i.get("references", "") + " " + classes)
        description = "\n\n".join(
            x for x in (text(i.get("detail")), text(i.get("background"))) if x
        )
        where = f" ({i['location']})" if i.get("location") else ""
        _, new = findings.upsert(
            s,
            assessment_id=job.assessment_id,
            dedupe_key=f"burp:{i.get('typeIndex') or i['name']}:{u.scheme}://{u.netloc}{u.path}",
            evidence=evidence,
            title=i["name"],
            category="web",
            severity=SEVERITY.get(sev, "info"),
            confidence="tentative" if i.get("confidence", "").lower() == "tentative" else "firm",
            cwe=f"CWE-{cwe.group(1)}" if cwe else "",
            source_id=f"burp:{i.get('typeIndex') or i['name']}",
            description=(description or i["name"]) + f"\n\nReported by Burp at {url}{where}.",
            remediation="\n\n".join(
                x for x in (text(i.get("remediation")), text(i.get("remediationBackground"))) if x
            ),
            references="\n".join(dict.fromkeys(r.rstrip("\"'<>.,") for r in refs)),
            reproduction=f"Open {url} in Burp and repeat the request from the issue's evidence.",
            url=url,
            asset_id=asset.id,
            ip=host,
            port=u.port or (443 if u.scheme == "https" else 80),
            protocol="tcp",
            tool="burp",
        )
        res.count(new)
    res.hosts = len(hosts)
    return res
