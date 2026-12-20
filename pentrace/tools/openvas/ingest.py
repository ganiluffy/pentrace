"""OpenVAS / Greenbone (GVM) XML report import -> findings.

Severity comes from the numeric score (CVSS bands: 9.0+ critical, 7.0+ high, 4.0+ medium,
0.1+ low, 0 = log/info). Negative scores (false positive, debug, error) are skipped.
QoD (quality of detection) 70+ -> "firm", lower -> "tentative".
"""

from pathlib import Path
from xml.etree.ElementTree import Element  # noqa: S405 - type only; parsing uses defusedxml

from defusedxml import ElementTree as SafeET
from sqlalchemy.orm import Session

from pentrace.core import findings
from pentrace.core.findings import IngestResult
from pentrace.db import Evidence, Job


def _text(e: Element | None, path: str = "") -> str:
    node = e.find(path) if (e is not None and path) else e
    return (node.text or "").strip() if node is not None else ""


def _severity(score: float) -> str:
    for limit, name in ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low")):
        if score >= limit:
            return name
    return "info"


def _tags(raw: str) -> dict[str, str]:
    out = {}
    for part in raw.split("|"):
        key, sep, value = part.partition("=")
        if sep:
            out[key.strip()] = value.strip()
    return out


def ingest(s: Session, job: Job, path: Path, evidence: list[Evidence]) -> IngestResult:
    try:
        root = SafeET.parse(path).getroot()
    except Exception as e:  # defusedxml raises several types
        raise ValueError(f"cannot parse XML: {e}") from e
    if root is None or root.tag != "report":
        raise ValueError("not a GVM report (root element must be <report>)")
    res = IngestResult()
    in_scope = findings.ScopeFilter(s, job.assessment_id)
    hosts: set[str] = set()
    for r in root.iter("result"):
        nvt = r.find("nvt")
        if nvt is None:
            continue
        try:
            score = float(_text(r, "severity") or _text(nvt, "cvss_base") or 0)
        except ValueError:
            score = 0.0
        if score < 0:  # -1 false positive, -2 debug, -3 error
            continue
        host_el = r.find("host")
        ip = (host_el.text or "").strip() if host_el is not None else ""
        hostname = _text(host_el, "hostname")
        port_s, _, proto = _text(r, "port").partition("/")  # "443/tcp" or "general/tcp"
        port = int(port_s) if port_s.isdigit() else None
        if not ip or not in_scope(ip, port):
            res.out_of_scope += 1
            continue
        hosts.add(ip)
        oid = nvt.get("oid", "")
        tags = _tags(_text(nvt, "tags"))
        refs = nvt.findall("refs/ref")
        cves = [x.get("id", "") for x in refs if x.get("type", "").lower() == "cve"]
        urls = [x.get("id", "") for x in refs if x.get("type", "").lower() == "url"]
        qod = _text(r, "qod/value")
        name = _text(r, "name") or _text(nvt, "name") or oid
        asset = findings.asset(s, job.assessment_id, ip, hostname)
        _, new = findings.upsert(
            s,
            assessment_id=job.assessment_id,
            dedupe_key=f"openvas:{oid}:{ip}:{port_s}/{proto}",
            evidence=evidence,
            title=name,
            category=_text(nvt, "family") or "vulnerability-test",
            severity=_severity(score),
            confidence="firm" if qod.isdigit() and int(qod) >= 70 else "tentative",
            cve=", ".join(c for c in cves if c),
            cvss=score,
            source_id=oid,
            description="\n\n".join(
                x
                for x in (
                    tags.get("summary", ""),
                    tags.get("insight", ""),
                    ("Detection result:\n" + _text(r, "description"))
                    if _text(r, "description")
                    else "",
                    f"OpenVAS QoD {qod}%." if qod else "",
                )
                if x
            ),
            reproduction=tags.get("vuldetect", "") or f"OpenVAS NVT {oid}",
            remediation=_text(nvt, "solution") or tags.get("solution", ""),
            references="\n".join(u for u in urls if u),
            asset_id=asset.id,
            ip=ip,
            port=port,
            protocol=proto if port else "",
            tool="openvas",
        )
        res.count(new)
    res.hosts = len(hosts)
    return res
