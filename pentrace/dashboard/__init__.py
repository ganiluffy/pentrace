"""Local web dashboard: FastAPI JSON API + Server-Sent Events + the built React app.

Security model (local only):
- binds to 127.0.0.1; a new random token is made for every launch and handed to the browser in
  the URL fragment (never sent to the server, never logged); every /api call needs
  `Authorization: Bearer <token>`
- Host header must be 127.0.0.1 or localhost (blocks DNS rebinding from web pages)
- strict CSP, no framing; evidence is shown redacted; every status change and evidence view is
  audited exactly like the CLI
- AI: the browser first fetches the exact redacted text, and the send must quote its SHA-256
"""

import asyncio
import hmac
import json
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from starlette.middleware.trustedhost import TrustedHostMiddleware

from pentrace import __version__, ai, reporting
from pentrace.config import Settings
from pentrace.core import assessments as svc
from pentrace.core import findings, jobs
from pentrace.core.redact import redact
from pentrace.db import (
    STATUSES,
    Assessment,
    Asset,
    Evidence,
    Finding,
    Job,
    Service,
    by_ref,
    make_session_factory,
)

STATIC = Path(__file__).parent / "static"
MAX_VIEW = 1024 * 1024  # evidence shown in the browser; the full file is downloadable
TAIL_LINES = 300
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' blob: data:; connect-src 'self'; frame-ancestors 'none'; "
    "base-uri 'none'; form-action 'none'"
)


def iso(dt: Any) -> str | None:
    return dt.isoformat() if dt else None


def assessment_out(s: Session, a: Assessment, active_id: int | None) -> dict[str, Any]:
    return {
        "code": a.code,
        "name": a.name,
        "organization": a.organization,
        "authorized_by": a.authorized_by,
        "status": a.status,
        "valid_from": iso(a.valid_from),
        "valid_until": iso(a.valid_until),
        "targets": [t.value for t in a.targets],
        "allowed_ports": a.allowed_ports,
        "intrusive_allowed": a.intrusive_allowed,
        "is_lab": a.is_lab,
        "rate_limit": a.rate_limit,
        "active": a.id == active_id,
        "findings": s.scalar(select(func.count()).where(Finding.assessment_id == a.id)) or 0,
    }


def job_out(j: Job) -> dict[str, Any]:
    return {
        "code": j.code,
        "tool": j.tool,
        "tool_version": j.tool_version,
        "profile": j.profile,
        "status": j.status,
        "impact": j.impact,
        "argv": json.loads(j.argv or "[]"),
        "targets": json.loads(j.targets or "[]"),
        "exit_code": j.exit_code,
        "error": j.error,
        "created_at": iso(j.created_at),
        "started_at": iso(j.started_at),
        "finished_at": iso(j.finished_at),
    }


def evidence_out(e: Evidence, check: bool = False) -> dict[str, Any]:
    out = {
        "code": e.code,
        "kind": e.kind,
        "tool": e.tool,
        "size": e.size,
        "sha256": e.sha256,
        "job": e.job.code if e.job else None,
        "name": Path(e.path).name,
        "created_at": iso(e.created_at),
    }
    if check:
        out["intact"] = jobs.intact(e)
    return out


def finding_out(f: Finding, full: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {
        "code": f.code,
        "title": f.title,
        "severity": f.severity,
        "confidence": f.confidence,
        "status": f.status,
        "tool": f.tool,
        "category": f.category,
        "ip": f.ip,
        "port": f.port,
        "protocol": f.protocol,
        "url": f.url,
        "cve": f.cve,
        "cwe": f.cwe,
        "cvss": f.cvss,
        "seen_count": f.seen_count,
        "detected_at": iso(f.detected_at),
        "last_seen": iso(f.last_seen),
    }
    if full:
        out |= {
            "description": f.description,
            "reproduction": f.reproduction,
            "remediation": f.remediation,
            "references": [r for r in f.references.split("\n") if r],
            "source_id": f.source_id,
            "evidence": [evidence_out(e, check=True) for e in f.evidence],
        }
    return out


def tail(path: Path, lines: int = TAIL_LINES) -> list[str]:
    try:
        with path.open("rb") as fh:
            fh.seek(0, 2)
            fh.seek(max(0, fh.tell() - 256 * 1024))
            text = fh.read().decode("utf-8", errors="replace")
    except OSError:
        return []
    return redact(text).splitlines()[-lines:]


class StatusIn(BaseModel):
    status: str
    note: str = ""


class SendIn(BaseModel):
    sha256: str  # of the preview the user saw: only that exact text is sent


def ai_preview(req: ai.Request, model: str) -> dict[str, Any]:
    return {
        "prompt": req.prompt,
        "chars": len(req.prompt),
        "sha256": req.sha256,
        "refs": sorted(req.refs),
        "notes": req.notes,
        "model": model,
    }


def create_app(settings: Settings, token: str) -> FastAPI:
    Session_ = make_session_factory(settings.db_path)
    expected = f"Bearer {token}".encode()
    app = FastAPI(
        title="PENTRACE", version=__version__, docs_url=None, redoc_url=None, openapi_url=None
    )
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    @app.middleware("http")
    async def headers(request: Request, call_next: Any) -> Response:
        resp: Response = await call_next(request)
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    def auth(request: Request) -> None:
        if not hmac.compare_digest(request.headers.get("Authorization", "").encode(), expected):
            raise HTTPException(
                401,
                "missing or wrong dashboard token - reopen the link "
                "printed by 'pentrace dashboard'",
            )

    def db() -> Iterator[Session]:
        with Session_() as s:
            yield s

    S = Annotated[Session, Depends(db)]

    def pick(s: Session, ref: str | None) -> Assessment:
        a = svc.get(s, ref) if ref else svc.get_active(s, settings)
        if a is None:
            raise HTTPException(404, "no such assessment" if ref else "no active assessment")
        return a

    def one[M: (Finding, Evidence, Job)](s: Session, model: type[M], ref: str) -> M:
        row = by_ref(s, model, ref)
        if row is None:
            raise HTTPException(404, f"{ref} not found")
        return row

    api = FastAPI(dependencies=[Depends(auth)], docs_url=None, redoc_url=None, openapi_url=None)

    @api.get("/overview")
    def overview(s: S, assessment: str | None = None) -> dict[str, Any]:
        active = svc.get_active(s, settings)
        if assessment is None and active is None:
            return {"assessment": None}
        a = pick(s, assessment)
        jobs.reconcile(s)
        by_status = dict(
            s.execute(
                select(Finding.status, func.count())
                .where(Finding.assessment_id == a.id)
                .group_by(Finding.status)
            ).all()
        )
        by_tool = dict(
            s.execute(
                select(Finding.tool, func.count())
                .where(Finding.assessment_id == a.id)
                .group_by(Finding.tool)
            ).all()
        )
        job_status = dict(
            s.execute(
                select(Job.status, func.count())
                .where(Job.assessment_id == a.id)
                .group_by(Job.status)
            ).all()
        )
        recent = s.scalars(
            select(Finding)
            .where(Finding.assessment_id == a.id)
            .order_by(Finding.last_seen.desc())
            .limit(8)
        )
        recent_jobs = s.scalars(
            select(Job).where(Job.assessment_id == a.id).order_by(Job.id.desc()).limit(6)
        )
        return {
            "assessment": assessment_out(s, a, active.id if active else None),
            "severity": findings.counts(s, a.id),
            "status": {st: by_status.get(st, 0) for st in STATUSES},
            "tools": by_tool,
            "jobs": job_status,
            "assets": s.scalar(select(func.count()).where(Asset.assessment_id == a.id)) or 0,
            "services": s.scalar(
                select(func.count())
                .select_from(Service)
                .join(Asset)
                .where(Asset.assessment_id == a.id)
            )
            or 0,
            "recent_findings": [finding_out(f) for f in recent],
            "recent_jobs": [job_out(j) for j in recent_jobs],
        }

    @api.get("/assessments")
    def assessments(s: S) -> list[dict[str, Any]]:
        active = svc.get_active(s, settings)
        return [assessment_out(s, a, active.id if active else None) for a in svc.list_all(s)]

    @api.get("/assets")
    def assets(s: S, assessment: str | None = None) -> list[dict[str, Any]]:
        a = pick(s, assessment)
        rows = s.scalars(select(Asset).where(Asset.assessment_id == a.id).order_by(Asset.address))
        return [
            {
                "address": x.address,
                "hostname": x.hostname,
                "status": x.status,
                "os_guess": x.os_guess,
                "last_seen": iso(x.last_seen),
                "findings": s.scalar(select(func.count()).where(Finding.asset_id == x.id)) or 0,
                "services": [
                    {
                        "port": v.port,
                        "protocol": v.protocol,
                        "state": v.state,
                        "name": v.name,
                        "software": " ".join(p for p in (v.product, v.version) if p),
                    }
                    for v in sorted(x.services, key=lambda v: (v.protocol, v.port))
                ],
            }
            for x in rows
        ]

    @api.get("/findings")
    def finding_list(
        s: S,
        assessment: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        tool: str | None = None,
    ) -> list[dict[str, Any]]:
        a = pick(s, assessment)
        rows = findings.query(s, a.id, severity=severity, status=status, tool=tool)
        return [finding_out(f) for f in rows]

    @api.get("/findings/{ref}")
    def finding_detail(s: S, ref: str) -> dict[str, Any]:
        return finding_out(one(s, Finding, ref), full=True)

    @api.post("/findings/{ref}/status")
    def finding_status(s: S, ref: str, body: StatusIn) -> dict[str, Any]:
        f = one(s, Finding, ref)
        try:
            findings.set_status(s, f, body.status, body.note + " (dashboard)")
        except ValueError as e:
            raise HTTPException(422, str(e)) from e
        return finding_out(f, full=True)

    @api.get("/evidence")
    def evidence_list(s: S, assessment: str | None = None) -> list[dict[str, Any]]:
        a = pick(s, assessment)
        rows = s.scalars(
            select(Evidence).where(Evidence.assessment_id == a.id).order_by(Evidence.id)
        )
        return [evidence_out(e) for e in rows]

    @api.get("/evidence/{ref}")
    def evidence_view(s: S, ref: str) -> dict[str, Any]:
        e = one(s, Evidence, ref)
        ok = jobs.intact(e)
        svc.audit(
            s,
            "evidence.view",
            assessment_id=e.assessment_id,
            target=e.code,
            decision="ok" if ok else "modified",
            via="dashboard",
        )
        s.commit()
        out = evidence_out(e) | {"intact": ok, "content": None, "truncated": False}
        if ok and e.kind != "png":
            raw = Path(e.path).read_bytes()[:MAX_VIEW]
            if b"\x00" not in raw[:4096]:  # text, not binary
                out["content"] = redact(raw.decode("utf-8", errors="replace"))
                out["truncated"] = e.size > MAX_VIEW
        return out

    @api.get("/evidence/{ref}/raw")
    def evidence_raw(s: S, ref: str) -> FileResponse:
        e = one(s, Evidence, ref)
        if not jobs.intact(e):
            raise HTTPException(409, f"{e.code} was modified or is missing - not served")
        svc.audit(
            s,
            "evidence.download",
            assessment_id=e.assessment_id,
            target=e.code,
            decision="ok",
            via="dashboard",
        )
        s.commit()
        media = "image/png" if e.kind == "png" else "application/octet-stream"
        return FileResponse(e.path, media_type=media, filename=Path(e.path).name)

    @api.get("/jobs")
    def job_list(s: S, assessment: str | None = None) -> list[dict[str, Any]]:
        a = pick(s, assessment)
        jobs.reconcile(s)
        rows = s.scalars(select(Job).where(Job.assessment_id == a.id).order_by(Job.id.desc()))
        return [job_out(j) for j in rows]

    @api.get("/jobs/{ref}")
    def job_detail(s: S, ref: str) -> dict[str, Any]:
        j = one(s, Job, ref)
        return job_out(j) | {
            "stdout": tail(Path(j.workdir) / "stdout.log"),
            "stderr": tail(Path(j.workdir) / "stderr.log", 50),
            "evidence": [evidence_out(e) for e in j.evidence],
        }

    @api.get("/report.html")
    def report_html(s: S, assessment: str | None = None) -> HTMLResponse:
        a = pick(s, assessment)
        html = reporting.render_html(s, a)
        svc.audit(s, "report.export", assessment_id=a.id, target="dashboard", decision="html")
        s.commit()
        return HTMLResponse(html)

    @api.get("/report.pdf")
    def report_pdf(s: S, assessment: str | None = None) -> Response:
        a = pick(s, assessment)
        try:
            pdf = reporting.pdf_bytes(s, a)
        except reporting.PdfUnavailable as e:
            return JSONResponse({"detail": str(e), "fallback": "print"}, status_code=501)
        svc.audit(s, "report.export", assessment_id=a.id, target="dashboard", decision="pdf")
        s.commit()
        return Response(
            pdf,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{a.code}-report.pdf"'},
        )

    def ai_send(s: Session, req: ai.Request, body: SendIn) -> dict[str, Any]:
        if not hmac.compare_digest(body.sha256, req.sha256):
            raise HTTPException(409, "the data changed since the preview - preview it again")
        try:
            result = ai.ask(s, req, settings.ai_model)
        except ai.AIError as e:
            raise HTTPException(502, str(e)) from e
        return {"result": result.model_dump(), "problems": ai.problems(result, req.refs)}

    @api.get("/ai/explain/{ref}")
    def ai_explain_preview(s: S, ref: str) -> dict[str, Any]:
        return ai_preview(ai.explain_request(one(s, Finding, ref)), settings.ai_model)

    @api.post("/ai/explain/{ref}")
    def ai_explain(s: S, ref: str, body: SendIn) -> dict[str, Any]:
        return ai_send(s, ai.explain_request(one(s, Finding, ref)), body)

    @api.get("/ai/summary")
    def ai_summary_preview(s: S, assessment: str | None = None) -> dict[str, Any]:
        return ai_preview(ai.summary_request(s, pick(s, assessment)), settings.ai_model)

    @api.post("/ai/summary")
    def ai_summary(s: S, body: SendIn, assessment: str | None = None) -> dict[str, Any]:
        return ai_send(s, ai.summary_request(s, pick(s, assessment)), body)

    @api.get("/events")
    async def events(request: Request, assessment: str | None = None) -> StreamingResponse:
        with Session_() as s:
            aid = pick(s, assessment).id
        return StreamingResponse(
            stream(request, aid),
            media_type="text/event-stream",
            headers={"X-Accel-Buffering": "no"},
        )

    def snapshot(aid: int) -> dict[str, Any]:
        with Session_() as s:
            jobs.reconcile(s)
            js = list(s.scalars(select(Job).where(Job.assessment_id == aid)))
            fcount, last = s.execute(
                select(func.count(), func.max(Finding.last_seen)).where(
                    Finding.assessment_id == aid
                )
            ).one()
            return {
                "jobs": {j.code: job_out(j) for j in js},
                "workdirs": {j.code: j.workdir for j in js if j.status == "running"},
                "findings": (fcount, iso(last)),
                "severity": findings.counts(s, aid),
            }

    async def stream(request: Request, aid: int) -> AsyncIterator[str]:
        """ponytail: polls the database and stdout logs every second. Jobs may run in another
        process (CLI, TUI), so there is no in-process bus to subscribe to."""

        def sse(kind: str, data: Any) -> str:
            return f"event: {kind}\ndata: {json.dumps(data)}\n\n"

        prev = await asyncio.to_thread(snapshot, aid)
        offsets: dict[str, int] = {}
        yield sse("hello", {"jobs": len(prev["jobs"])})
        idle = 0
        while not await request.is_disconnected():
            await asyncio.sleep(1)
            cur = await asyncio.to_thread(snapshot, aid)
            for code, j in cur["jobs"].items():
                old = prev["jobs"].get(code)
                if old is None or old["status"] != j["status"]:
                    yield sse("job.started" if j["status"] == "running" else "job.changed", j)
            for code, wd in cur["workdirs"].items():
                lines, offsets[code] = await asyncio.to_thread(
                    read_new, Path(wd) / "stdout.log", offsets.get(code, -1)
                )
                if lines:
                    yield sse("job.output", {"job": code, "lines": lines})
            if cur["findings"] != prev["findings"]:
                yield sse(
                    "findings.changed", {"count": cur["findings"][0], "severity": cur["severity"]}
                )
            idle = 0 if cur != prev else idle + 1
            if idle >= 15:
                idle = 0
                yield ": keep-alive\n\n"
            prev = cur

    app.mount("/api", api)

    @app.get("/", include_in_schema=False)
    def index() -> Response:
        page = STATIC / "index.html"
        if not page.is_file():
            return HTMLResponse(
                "<h1>PENTRACE dashboard UI is not built</h1><p>Run <code>cd dashboard && npm ci "
                "&& npm run build</code>, then restart <code>pentrace dashboard</code>.</p>",
                status_code=503,
            )
        return FileResponse(page, headers={"Cache-Control": "no-store"})

    if (STATIC / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=STATIC / "assets"), name="assets")
    return app


def read_new(path: Path, offset: int) -> tuple[list[str], int]:
    """New complete lines since offset (-1 = start at the current end, as `tail -f` does)."""
    try:
        size = path.stat().st_size
    except OSError:
        return [], offset
    if offset < 0 or size < offset:
        return [], max(0, size - 4096) if offset < 0 else 0
    with path.open("rb") as fh:
        fh.seek(offset)
        chunk = fh.read(256 * 1024)
    cut = chunk.rfind(b"\n") + 1
    text = chunk[:cut].decode("utf-8", errors="replace")
    return redact(text).splitlines(), offset + cut
