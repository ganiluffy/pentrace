"""Turn Nmap XML into assets, services and findings.

Findings are deliberately modest: an open port is an *exposure* (informational), and a
cleartext remote-access protocol is Low (CWE-319). Nothing is called a vulnerability unless
evidence supports it.
"""

from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from pentrace.core import findings
from pentrace.core.findings import IngestResult
from pentrace.db import Evidence, Job, Service, utcnow
from pentrace.tools.nmap.parser import parse_xml

CLEARTEXT = {"telnet", "ftp", "tftp", "rlogin", "login", "rsh", "shell", "exec", "rexec"}
CWE_319 = "https://cwe.mitre.org/data/definitions/319.html"


def ingest(s: Session, job: Job, xml_path: Path, evidence: list[Evidence]) -> IngestResult:
    scan = parse_xml(xml_path)
    res = IngestResult(complete=scan.finished)
    now = utcnow()
    in_scope = findings.ScopeFilter(s, job.assessment_id)
    for h in scan.hosts:
        if h.status != "up":
            continue
        if not in_scope(h.address):
            res.out_of_scope += 1
            continue
        asset = findings.asset(s, job.assessment_id, h.address, h.hostname)
        asset.os_guess = h.os_guess or asset.os_guess
        res.hosts += 1

        for p in h.ports:
            if not p.state.startswith("open"):
                continue
            svc = s.scalars(
                select(Service).where(
                    Service.asset_id == asset.id,
                    Service.port == p.port,
                    Service.protocol == p.protocol,
                )
            ).first()
            if svc is None:
                svc = Service(asset_id=asset.id, port=p.port, protocol=p.protocol)
                s.add(svc)
            svc.state, svc.last_seen, svc.last_job_id = p.state, now, job.id
            # keep richer earlier data when a later quick scan has no -sV details
            svc.name = p.name or svc.name
            svc.product = p.product or svc.product
            svc.version = p.version or svc.version
            svc.extrainfo = p.extrainfo or svc.extrainfo
            svc.cpe = "\n".join(p.cpes) or svc.cpe
            res.services += 1

            where = f"{h.address}:{p.port}/{p.protocol}"
            software = " ".join(x for x in (p.product, p.version, p.extrainfo) if x)
            guessed = p.method != "probed"
            common = {
                "asset_id": asset.id,
                "ip": h.address,
                "port": p.port,
                "protocol": p.protocol,
                "tool": "nmap",
            }
            f, new = findings.upsert(
                s,
                assessment_id=job.assessment_id,
                dedupe_key=f"nmap:exposed-service:{where}",
                evidence=evidence,
                title=f"Open port {p.port}/{p.protocol} ({p.name or 'unknown service'})",
                category="exposed-service",
                severity="info",
                confidence="firm",
                source_id="nmap:open-port",
                description=(
                    f"Nmap reported {p.port}/{p.protocol} as {p.state} on {h.address}."
                    + (f" Service: {software}." if software else "")
                    + (
                        " Service name is a guess from the port number (no -sV)."
                        if guessed and p.name
                        else ""
                    )
                ),
                reproduction=f"nmap -sT -sV -p {p.port} {h.address}",
                remediation=(
                    "Confirm this service is required. If not, disable it or restrict access "
                    "with a firewall."
                ),
                **common,
            )
            res.count(new)
            if p.name in CLEARTEXT:
                _, new = findings.upsert(
                    s,
                    assessment_id=job.assessment_id,
                    dedupe_key=f"nmap:cleartext-protocol:{where}",
                    evidence=evidence,
                    title=f"Cleartext protocol {p.name} exposed on {p.port}/{p.protocol}",
                    category="cleartext-protocol",
                    severity="low",
                    confidence="tentative" if guessed else "firm",
                    cwe="CWE-319",
                    source_id="nmap:cleartext-service",
                    description=(
                        f"{p.name} sends data, including credentials, unencrypted. "
                        + (
                            "Identified by service probing (-sV)."
                            if not guessed
                            else "Name guessed from the port number only - confirm with -sV."
                        )
                    ),
                    reproduction=f"nmap -sT -sV -p {p.port} {h.address}",
                    remediation=(
                        "Disable the service or replace it with an encrypted alternative "
                        "(SSH instead of Telnet/rlogin/rsh, SFTP/FTPS instead of FTP)."
                    ),
                    references=CWE_319,
                    **common,
                )
                res.count(new)
    s.flush()
    return res
