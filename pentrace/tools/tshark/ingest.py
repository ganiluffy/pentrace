"""TShark results: the analysed capture becomes evidence; the "cleartext" profile -> findings.

Only addresses, ports and frame numbers are read from the output - PENTRACE never stores the
credentials themselves. They stay in the capture file, which is hashed as evidence.
"""

import json
from collections import defaultdict
from pathlib import Path

from sqlalchemy.orm import Session

from pentrace.core import findings, jobs
from pentrace.core.findings import IngestResult
from pentrace.db import Evidence, Job

CWE_523 = "https://cwe.mitre.org/data/definitions/523.html"
FILTERS = {  # protocol column -> display filter that shows the login packets
    "FTP": 'ftp.request.command == "PASS"',
    "HTTP": "http.authbasic",
    "POP": 'pop.request.command == "PASS"',
    "IMAP": 'imap.request.command == "LOGIN"',
    "SMTP": 'smtp.req.command == "AUTH"',
}
FIX = {
    "FTP": "Use SFTP or FTPS instead of FTP.",
    "HTTP": "Serve the site only over HTTPS (and send HSTS) so Basic credentials are encrypted.",
    "POP": "Require POP3S (995) or STARTTLS before authentication.",
    "IMAP": "Require IMAPS (993) or STARTTLS before authentication.",
    "SMTP": "Require STARTTLS (or SMTPS) before AUTH.",
}


def _first(v: str) -> str:
    return v.split(",")[0].strip()


def ingest(s: Session, job: Job, path: Path, evidence: list[Evidence]) -> IngestResult:
    res = IngestResult()
    argv = json.loads(job.argv)
    pcap = Path(argv[argv.index("-r") + 1]) if "-r" in argv else None
    if pcap is not None and pcap.is_file():
        evidence = [*evidence, jobs.add_evidence(s, job, "pcap", pcap)]
    if job.profile != "cleartext":
        return res

    hits: dict[tuple[str, str, int], list[tuple[str, str]]] = defaultdict(list)
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        cols = line.split("\t")
        if len(cols) != 7:
            continue
        frame, src4, src6, dst4, dst6, dport, proto = (_first(c) for c in cols)
        proto = proto.upper()
        proto = next((p for p in FILTERS if proto.startswith(p)), proto)
        if proto in FILTERS and dport.isdigit():
            hits[(proto, dst4 or dst6, int(dport))].append((frame, src4 or src6))

    in_scope = findings.ScopeFilter(s, job.assessment_id)
    hosts: set[str] = set()
    for (proto, dst, port), seen in sorted(hits.items()):
        if not dst or not in_scope(dst):
            res.out_of_scope += 1
            continue
        hosts.add(dst)
        asset = findings.asset(s, job.assessment_id, dst)
        frames = ", ".join(f for f, _ in seen[:20]) + (" ..." if len(seen) > 20 else "")
        clients = ", ".join(sorted({c for _, c in seen}))
        _, new = findings.upsert(
            s,
            assessment_id=job.assessment_id,
            dedupe_key=f"tshark:cleartext-auth:{proto}:{dst}:{port}/tcp",
            evidence=evidence,
            title=f"Cleartext {proto} credentials observed to {dst}:{port}/tcp",
            category="cleartext-credentials",
            severity="medium",
            confidence="firm",
            cwe="CWE-523",
            source_id=f"tshark:{proto.lower()}-auth",
            description=(
                f"{len(seen)} packet(s) in the capture carry {proto} authentication without "
                f"encryption (frames {frames}; clients {clients}). Anyone on the path can read "
                "these credentials. PENTRACE does not store them - see the capture evidence."
            ),
            reproduction=f"tshark -r \"{pcap}\" -Y '{FILTERS[proto]}'",
            remediation=FIX[proto],
            references=CWE_523,
            asset_id=asset.id,
            ip=dst,
            port=port,
            protocol="tcp",
            tool="tshark",
        )
        res.count(new)
    res.hosts = len(hosts)
    return res
