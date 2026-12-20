"""Assessments: creation, authorization checks, scope checks and audit logging.

Both the CLI and the TUI call these functions - no business logic lives in the UI.
"""

import getpass
import json
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from pentrace.config import Settings
from pentrace.core import scope
from pentrace.db import Assessment, AuditLog, ScopeTarget, utcnow

Category = Literal["network", "web"]


class NotAuthorized(Exception):
    pass


class AssessmentIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = ""
    organization: str = Field(min_length=1, max_length=200)
    authorized_by: str = Field(min_length=1, max_length=200)
    targets: list[str] = Field(min_length=1)
    allowed_ports: str = ""
    valid_days: int = Field(default=30, ge=1, le=365)
    intrusive_allowed: bool = False
    is_lab: bool = False
    categories: list[Category] = ["network", "web"]
    rate_limit: int = Field(default=10, ge=1, le=1000)
    max_concurrency: int = Field(default=2, ge=1, le=20)

    @field_validator("name", "organization", "authorized_by")
    @classmethod
    def _strip(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("must not be blank")
        return v

    @field_validator("targets")
    @classmethod
    def _targets(cls, v: list[str]) -> list[str]:
        for t in v:
            scope.parse(t)  # raises ScopeError (a ValueError) with a readable message
        return v

    @field_validator("allowed_ports")
    @classmethod
    def _ports(cls, v: str) -> str:
        scope.parse_ports(v)
        return v.replace(" ", "")


def actor() -> str:
    try:
        return getpass.getuser()
    except Exception:  # no login name (some containers)
        return "unknown"


def audit(
    s: Session,
    action: str,
    *,
    assessment_id: int | None = None,
    target: str = "",
    decision: str = "",
    **detail: Any,
) -> None:
    s.add(
        AuditLog(
            actor=actor(),
            action=action,
            assessment_id=assessment_id,
            target=target,
            decision=decision,
            detail=json.dumps(detail, default=str) if detail else "",
        )
    )


def create(s: Session, data: AssessmentIn) -> Assessment:
    now = utcnow()
    rules = {scope.parse(t) for t in data.targets}  # set = de-duplicated
    a = Assessment(
        name=data.name,
        description=data.description,
        organization=data.organization,
        authorized_by=data.authorized_by,
        valid_from=now,
        valid_until=now + timedelta(days=data.valid_days),
        categories=",".join(data.categories),
        allowed_ports=data.allowed_ports,
        intrusive_allowed=data.intrusive_allowed,
        is_lab=data.is_lab,
        rate_limit=data.rate_limit,
        max_concurrency=data.max_concurrency,
        targets=[ScopeTarget(kind=r.kind, value=r.value) for r in sorted(rules, key=str)],
    )
    s.add(a)
    try:
        s.flush()
    except IntegrityError as e:
        s.rollback()
        raise ValueError(f"an assessment named {data.name!r} already exists") from e
    audit(s, "assessment.create", assessment_id=a.id, scope=[r.value for r in rules])
    s.commit()
    return a


def list_all(s: Session) -> list[Assessment]:
    return list(s.scalars(select(Assessment).order_by(Assessment.id)))


def get(s: Session, ref: str | int) -> Assessment | None:
    """Look up by id, 'A-0001' code, or exact name."""
    text = str(ref).strip()
    num = text.upper().removeprefix("A-")
    if num.isdigit():
        return s.get(Assessment, int(num))
    return s.scalars(select(Assessment).where(Assessment.name == text)).first()


def close(s: Session, a: Assessment) -> None:
    a.status = "closed"
    audit(s, "assessment.close", assessment_id=a.id)
    s.commit()


def rules_of(a: Assessment) -> list[scope.Rule]:
    return [scope.Rule(t.kind, t.value) for t in a.targets]  # type: ignore[arg-type]


def _utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)  # SQLite returns naive datetimes


def authorize(
    a: Assessment,
    *,
    intrusive: bool = False,
    category: Category | None = None,
    now: datetime | None = None,
) -> None:
    """Raise NotAuthorized unless the assessment permits this kind of activity right now."""
    now = now or utcnow()
    if a.status != "active":
        raise NotAuthorized(f"{a.code} is {a.status}")
    if now < _utc(a.valid_from):
        raise NotAuthorized(f"{a.code} is not valid until {_utc(a.valid_from):%Y-%m-%d}")
    if now > _utc(a.valid_until):
        raise NotAuthorized(f"{a.code} expired on {_utc(a.valid_until):%Y-%m-%d}")
    if category and category not in a.categories.split(","):
        raise NotAuthorized(f"{a.code} does not permit {category} testing")
    if intrusive and not a.intrusive_allowed:
        raise NotAuthorized(f"{a.code} does not permit intrusive testing")


def check_target(
    s: Session,
    a: Assessment,
    target: str,
    *,
    port: int | None = None,
    intrusive: bool = False,
    category: Category | None = None,
    resolve: scope.Resolver = scope.resolve_host,
) -> scope.Decision:
    """Authorization + scope check, always written to the audit log."""
    try:
        authorize(a, intrusive=intrusive, category=category)
        d = scope.check(
            rules_of(a), target, port=port, allowed_ports=a.allowed_ports, resolve=resolve
        )
    except NotAuthorized as e:
        d = scope.Decision(False, str(e))
    audit(
        s,
        "scope.check",
        assessment_id=a.id,
        target=target,
        decision="allowed" if d.allowed else "blocked",
        reason=d.reason,
        ips=d.ips,
    )
    s.commit()
    return d


def recent_audit(s: Session, limit: int = 50) -> list[AuditLog]:
    return list(s.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)))


def set_active(settings: Settings, a: Assessment) -> None:
    settings.active_file.write_text(str(a.id), encoding="utf-8")


def get_active(s: Session, settings: Settings) -> Assessment | None:
    try:
        return get(s, settings.active_file.read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError):
        return None
