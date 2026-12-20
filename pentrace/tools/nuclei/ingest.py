"""Nuclei JSONL -> findings. A template match is a lead, not proof: confidence "tentative"."""

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from pentrace.core import findings
from pentrace.core.findings import IngestResult
from pentrace.db import SEVERITIES, Evidence, Job


def _list(v: Any) -> list[str]:
    if v is None:
        return []
    return [str(x) for x in v] if isinstance(v, list) else [str(v)]


def _target(r: dict[str, Any]) -> tuple[str, str, int | None]:
    """(host for the scope check, url or host:port shown, port)."""
    where = str(r.get("matched-at") or r.get("host") or "")
    parts = urlsplit(where if "://" in where else f"//{where}")
    host = parts.hostname or str(r.get("ip") or "")
    try:
        port = parts.port or (int(r["port"]) if str(r.get("port", "")).isdigit() else None)
    except ValueError:
        port = None
    return host, where, port


def ingest(s: Session, job: Job, path: Path, evidence: list[Evidence]) -> IngestResult:
    res = IngestResult()
    in_scope = findings.ScopeFilter(s, job.assessment_id)
    rows, bad, hosts = 0, 0, set()
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not raw.strip():
            continue
        try:
            r = json.loads(raw)
        except ValueError:
            bad += 1
            continue
        if not isinstance(r, dict) or "template-id" not in r:
            continue
        rows += 1
        host, where, port = _target(r)
        if not host or not in_scope(host):
            res.out_of_scope += 1
            continue
        info = r.get("info") or {}
        cls = info.get("classification") or {}
        severity = str(info.get("severity", "info")).lower()
        tid = str(r["template-id"])
        matcher = str(r.get("matcher-name") or "")
        cvss = cls.get("cvss-score")
        ip = str(r.get("ip") or host)
        hosts.add(ip)
        asset = findings.asset(s, job.assessment_id, ip)
        _, new = findings.upsert(
            s,
            assessment_id=job.assessment_id,
            dedupe_key=f"nuclei:{tid}:{matcher}:{where}",
            evidence=evidence,
            title=str(info.get("name") or tid) + (f" ({matcher})" if matcher else ""),
            category=str(r.get("type") or "template-match"),
            severity=severity if severity in SEVERITIES else "info",
            confidence="tentative",
            cve=", ".join(_list(cls.get("cve-id"))).upper(),
            cwe=", ".join(_list(cls.get("cwe-id"))).upper(),
            cvss=float(cvss) if isinstance(cvss, int | float) else None,
            source_id=tid,
            description=(
                str(info.get("description") or "").strip()
                + f"\n\nNuclei template {tid} matched at {where}."
                + (
                    "\nExtracted: " + ", ".join(_list(r.get("extracted-results")))
                    if r.get("extracted-results")
                    else ""
                )
            ).strip(),
            reproduction=str(r.get("curl-command") or f"nuclei -u {where} -id {tid}"),
            remediation=str(info.get("remediation") or ""),
            references="\n".join(_list(info.get("reference"))),
            url=where if "://" in where else "",
            asset_id=asset.id,
            ip=ip,
            port=port,
            protocol="tcp" if port else "",
            tool="nuclei",
        )
        res.count(new)
    if rows == 0 and bad:
        raise ValueError("no Nuclei JSON results found (was it run with -jsonl?)")
    res.hosts = len(hosts)
    return res
