"""Findings: de-duplicated, evidence-linked, never auto-confirmed.

A scanner result always starts as "new". Seeing the same issue again (same dedupe key) updates
last_seen / seen_count and links the new evidence; it never changes the status a human set.
"""

import html
import re
from dataclasses import dataclass

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from pentrace.core import scope
from pentrace.core.assessments import audit, rules_of
from pentrace.db import SEVERITIES, STATUSES, Assessment, Asset, Evidence, Finding, utcnow

_BLOCK = re.compile(r"<\s*(br|/?p|/?div|/?li|/?ul|/?ol|/?tr|/?h\d)\b[^>]*>", re.I)
_TAG = re.compile(r"<[^>]+>")


def html_text(v: object) -> str:
    """Scanner HTML (ZAP, Burp) -> plain text. Reports autoescape it again on output."""
    text = _TAG.sub("", _BLOCK.sub("\n", str(v or "")))  # <b>q</b> stays inline
    return re.sub(r"\n\s*\n\s*\n+", "\n\n", html.unescape(text)).strip()


@dataclass
class IngestResult:
    hosts: int = 0
    services: int = 0
    new_findings: int = 0
    seen_again: int = 0
    out_of_scope: int = 0  # results about targets outside the assessment - skipped
    complete: bool = True

    def count(self, new: bool) -> None:
        self.new_findings += new
        self.seen_again += not new


class ScopeFilter:
    """Is a host/URL from tool output in the assessment's scope? Cached; DNS as in scope.check."""

    def __init__(self, s: Session, assessment_id: int) -> None:
        a = s.get(Assessment, assessment_id)
        assert a is not None  # noqa: S101
        self.rules, self.ports = rules_of(a), a.allowed_ports
        self.cache: dict[tuple[str, int | None], bool] = {}

    def __call__(self, target: str, port: int | None = None) -> bool:
        key = (target, port)
        if key not in self.cache:
            try:
                d = scope.check(self.rules, target, port=port, allowed_ports=self.ports)
                self.cache[key] = d.allowed
            except scope.ScopeError:
                self.cache[key] = False
        return self.cache[key]


def asset(s: Session, assessment_id: int, address: str, hostname: str = "") -> Asset:
    a = s.scalars(
        select(Asset).where(Asset.assessment_id == assessment_id, Asset.address == address)
    ).first()
    if a is None:
        a = Asset(assessment_id=assessment_id, address=address)
        s.add(a)
    a.hostname = hostname or a.hostname
    a.status, a.last_seen = "up", utcnow()
    s.flush()
    return a


def upsert(
    s: Session,
    *,
    assessment_id: int,
    dedupe_key: str,
    evidence: list[Evidence],
    **fields: object,
) -> tuple[Finding, bool]:
    f = s.scalars(
        select(Finding).where(
            Finding.assessment_id == assessment_id, Finding.dedupe_key == dedupe_key
        )
    ).first()
    created = f is None
    if f is None:
        f = Finding(assessment_id=assessment_id, dedupe_key=dedupe_key, **fields)
        s.add(f)
    else:
        f.seen_count += 1
        f.last_seen = utcnow()
        for k in ("description", "confidence", "title"):  # refresh scanner-owned text only
            if k in fields:
                setattr(f, k, fields[k])
    for ev in evidence:
        if ev not in f.evidence:
            f.evidence.append(ev)
    s.flush()
    return f, created


def query(
    s: Session,
    assessment_id: int,
    *,
    severity: str | None = None,
    status: str | None = None,
    tool: str | None = None,
) -> list[Finding]:
    q = select(Finding).where(Finding.assessment_id == assessment_id)
    if severity:
        q = q.where(Finding.severity == severity)
    if status:
        q = q.where(Finding.status == status)
    if tool:
        q = q.where(Finding.tool == tool)
    rows = list(s.scalars(q))
    rows.sort(key=lambda f: (SEVERITIES.index(f.severity), f.ip, f.port or 0))
    return rows


def counts(s: Session, assessment_id: int) -> dict[str, int]:
    rows = s.execute(
        select(Finding.severity, func.count())
        .where(Finding.assessment_id == assessment_id, Finding.status != "false_positive")
        .group_by(Finding.severity)
    ).all()
    found = {sev: n for sev, n in rows}
    return {sev: found.get(sev, 0) for sev in SEVERITIES}


def set_status(s: Session, f: Finding, status: str, note: str = "") -> None:
    if status not in STATUSES:
        raise ValueError(f"status must be one of: {', '.join(STATUSES)}")
    old = f.status
    f.status = status
    audit(
        s,
        "finding.status",
        assessment_id=f.assessment_id,
        target=f.code,
        old=old,
        new=status,
        note=note,
    )
    s.commit()
