"""Database models and session factory (SQLite now, PostgreSQL-compatible models)."""

from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Table,
    Text,
    UniqueConstraint,
    create_engine,
    event,
    text,
)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    mapped_column,
    relationship,
    sessionmaker,
)


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class Assessment(Base):
    __tablename__ = "assessments"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True, index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    organization: Mapped[str] = mapped_column(String(200))
    authorized_by: Mapped[str] = mapped_column(String(200))
    valid_from: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    valid_until: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    categories: Mapped[str] = mapped_column(String(100), default="network,web")
    allowed_ports: Mapped[str] = mapped_column(String(500), default="")  # "" = any port
    intrusive_allowed: Mapped[bool] = mapped_column(Boolean, default=False)
    is_lab: Mapped[bool] = mapped_column(Boolean, default=False)  # isolated lab (SQLMap)
    rate_limit: Mapped[int] = mapped_column(Integer, default=10)  # requests/second
    max_concurrency: Mapped[int] = mapped_column(Integer, default=2)
    status: Mapped[str] = mapped_column(String(20), default="active")  # active | closed
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    targets: Mapped[list["ScopeTarget"]] = relationship(
        back_populates="assessment", cascade="all, delete-orphan", lazy="selectin"
    )

    @property
    def code(self) -> str:
        return f"A-{self.id:04d}"


class ScopeTarget(Base):
    __tablename__ = "scope_targets"

    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"), index=True)
    kind: Mapped[str] = mapped_column(String(10))  # ip | cidr | domain | url
    value: Mapped[str] = mapped_column(String(500))

    assessment: Mapped[Assessment] = relationship(back_populates="targets")


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(100))
    action: Mapped[str] = mapped_column(String(50), index=True)
    assessment_id: Mapped[int | None] = mapped_column(Integer, index=True)
    target: Mapped[str] = mapped_column(String(500), default="")
    decision: Mapped[str] = mapped_column(String(20), default="")  # allowed | blocked | ""
    detail: Mapped[str] = mapped_column(Text, default="")


class Job(Base):
    """One execution of a tool (ToolExecution)."""

    __tablename__ = "jobs"

    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"), index=True)
    tool: Mapped[str] = mapped_column(String(50))
    tool_version: Mapped[str] = mapped_column(String(100), default="")
    profile: Mapped[str] = mapped_column(String(50))
    argv: Mapped[str] = mapped_column(Text)  # JSON list - exact command executed
    targets: Mapped[str] = mapped_column(Text, default="")  # JSON list, pinned addresses
    impact: Mapped[str] = mapped_column(String(20), default="low")
    # queued | running | cancelling | completed | failed | cancelled | timeout | interrupted
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    workdir: Mapped[str] = mapped_column(Text)
    pid: Mapped[int | None] = mapped_column(Integer)
    proc_created: Mapped[float | None] = mapped_column(Float)  # guards against PID reuse
    exit_code: Mapped[int | None] = mapped_column(Integer)
    timeout_s: Mapped[int] = mapped_column(Integer, default=3600)
    error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    evidence: Mapped[list["Evidence"]] = relationship(back_populates="job", lazy="selectin")

    @property
    def code(self) -> str:
        return f"J-{self.id:04d}"


finding_evidence = Table(
    "finding_evidence",
    Base.metadata,
    Column("finding_id", ForeignKey("findings.id"), primary_key=True),
    Column("evidence_id", ForeignKey("evidence.id"), primary_key=True),
)


class Evidence(Base):
    __tablename__ = "evidence"

    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"), index=True)
    job_id: Mapped[int | None] = mapped_column(ForeignKey("jobs.id"), index=True)
    kind: Mapped[str] = mapped_column(String(20))  # stdout | stderr | xml | json | ...
    path: Mapped[str] = mapped_column(Text)
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(Integer)
    tool: Mapped[str] = mapped_column(String(50))
    tool_version: Mapped[str] = mapped_column(String(100), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    job: Mapped[Job | None] = relationship(back_populates="evidence")

    @property
    def code(self) -> str:
        return f"E-{self.id:04d}"


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("assessment_id", "address"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"), index=True)
    address: Mapped[str] = mapped_column(String(64))
    hostname: Mapped[str] = mapped_column(String(255), default="")
    status: Mapped[str] = mapped_column(String(20), default="up")
    os_guess: Mapped[str] = mapped_column(String(255), default="")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    services: Mapped[list["Service"]] = relationship(
        back_populates="asset", lazy="selectin", order_by="Service.port"
    )


class Service(Base):
    __tablename__ = "services"
    __table_args__ = (UniqueConstraint("asset_id", "port", "protocol"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(10))
    state: Mapped[str] = mapped_column(String(20))
    name: Mapped[str] = mapped_column(String(100), default="")
    product: Mapped[str] = mapped_column(String(255), default="")
    version: Mapped[str] = mapped_column(String(255), default="")
    extrainfo: Mapped[str] = mapped_column(String(255), default="")
    cpe: Mapped[str] = mapped_column(Text, default="")
    last_job_id: Mapped[int | None] = mapped_column(ForeignKey("jobs.id"))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    asset: Mapped[Asset] = relationship(back_populates="services")

    @property
    def label(self) -> str:
        return " ".join(x for x in (self.product, self.version, self.extrainfo) if x)


SEVERITIES = ("critical", "high", "medium", "low", "info")
STATUSES = (
    "new",
    "open",
    "under_review",
    "confirmed",
    "false_positive",
    "accepted_risk",
    "resolved",
)


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("assessment_id", "dedupe_key"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"), index=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"), index=True)
    title: Mapped[str] = mapped_column(String(300))
    category: Mapped[str] = mapped_column(String(100))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(20), index=True)
    confidence: Mapped[str] = mapped_column(String(20), default="tentative")
    cve: Mapped[str] = mapped_column(String(200), default="")
    cvss: Mapped[float | None] = mapped_column(Float)
    cwe: Mapped[str] = mapped_column(String(50), default="")
    url: Mapped[str] = mapped_column(Text, default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    port: Mapped[int | None] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(10), default="")
    tool: Mapped[str] = mapped_column(String(50))
    source_id: Mapped[str] = mapped_column(String(200), default="")  # scanner rule/template id
    dedupe_key: Mapped[str] = mapped_column(String(500))
    reproduction: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    references: Mapped[str] = mapped_column(Text, default="")  # newline-separated URLs
    status: Mapped[str] = mapped_column(String(20), default="new", index=True)
    seen_count: Mapped[int] = mapped_column(Integer, default=1)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    evidence: Mapped[list[Evidence]] = relationship(secondary=finding_evidence, lazy="selectin")
    asset: Mapped[Asset | None] = relationship(lazy="selectin")

    @property
    def code(self) -> str:
        return f"F-{self.id:04d}"


# Audit log is append-only: the database itself refuses UPDATE and DELETE.
_APPEND_ONLY = [
    "CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log "
    "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log "
    "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END",
]


def make_engine(db_path: Path) -> Engine:
    engine = create_engine(f"sqlite:///{db_path}")

    @event.listens_for(engine, "connect")
    def _pragmas(dbapi_conn, _record):  # type: ignore[no-untyped-def]
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    with engine.begin() as conn:
        # ponytail: hand-written ADD COLUMN migrations; switch to Alembic when a change needs
        # more than adding nullable/defaulted columns.
        cols = {r[1] for r in conn.execute(text("PRAGMA table_info(assessments)"))}
        if "is_lab" not in cols:
            conn.execute(text("ALTER TABLE assessments ADD COLUMN is_lab BOOLEAN DEFAULT 0"))
        for ddl in _APPEND_ONLY:
            conn.execute(text(ddl))
    return engine


def make_session_factory(db_path: Path) -> sessionmaker[Session]:
    return sessionmaker(make_engine(db_path), expire_on_commit=False)


def by_ref[M: Base](s: Session, model: type[M], ref: str | int) -> M | None:
    """Look up by numeric id or display code: 7, "7", "J-0007", "j-7"."""
    num = str(ref).strip().upper().rpartition("-")[2]
    return s.get(model, int(num)) if num.isdigit() else None
