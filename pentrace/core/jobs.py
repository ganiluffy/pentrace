"""Job runner: runs one tool process, streams its output live, and stores it as evidence.

- argv lists only (never a shell); stdin closed
- stdout/stderr are written to evidence files line by line *and* emitted as events
- timeout, in-process cancel, and `pentrace stop` from another terminal (process-tree kill)
- PID reuse protection: a PID is only killed if its creation time matches the job's process
"""

import asyncio
import contextlib
import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psutil
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from pentrace.db import Evidence, Job, utcnow

ACTIVE = ("queued", "running", "cancelling")
FINAL = ("completed", "failed", "cancelled", "timeout", "interrupted")


@dataclass
class Event:
    kind: str  # job.started | job.output | job.progress | job.discovered | job.finished
    job_id: int
    data: dict[str, Any] = field(default_factory=dict)


Listener = Callable[[Event], None]
LiveParser = Callable[[str], list[tuple[str, dict[str, Any]]]]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def add_evidence(s: Session, job: Job, kind: str, path: Path) -> Evidence:
    ev = Evidence(
        assessment_id=job.assessment_id,
        job_id=job.id,
        kind=kind,
        path=str(path),
        sha256=sha256_file(path),
        size=path.stat().st_size,
        tool=job.tool,
        tool_version=job.tool_version,
    )
    s.add(ev)
    s.flush()
    return ev


def intact(e: Evidence) -> bool:
    """True if the evidence file still exists and matches its recorded hash."""
    p = Path(e.path)
    return p.is_file() and sha256_file(p) == e.sha256


def _proc(job: Job) -> psutil.Process | None:
    """The job's live process, or None. Refuses a PID that now belongs to another process."""
    if job.pid is None:
        return None
    try:
        p = psutil.Process(job.pid)
        if job.proc_created is not None and abs(p.create_time() - job.proc_created) > 1:
            return None  # PID was reused by an unrelated process
        return p
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return None


def kill_tree(p: psutil.Process) -> None:
    try:
        procs = [*p.children(recursive=True), p]
    except psutil.NoSuchProcess:
        return
    for c in procs:
        with contextlib.suppress(psutil.NoSuchProcess):
            c.kill()
    psutil.wait_procs(procs, timeout=5)


def stop(s: Session, job: Job) -> bool:
    """Stop a job from any process (TUI, CLI, another terminal). Returns True if it was active."""
    if job.status not in ACTIVE:
        return False
    p = _proc(job)
    job.status = "cancelling" if p else "cancelled"
    if p is None:
        job.finished_at = utcnow()
    s.commit()
    if p:
        kill_tree(p)
    return True


def running(s: Session, assessment_id: int | None = None) -> list[Job]:
    q = select(Job).where(Job.status.in_(ACTIVE))
    if assessment_id is not None:
        q = q.where(Job.assessment_id == assessment_id)
    return list(s.scalars(q))


def reconcile(s: Session) -> int:
    """Mark jobs whose process died without a runner (crash, closed terminal) as interrupted."""
    n = 0
    for job in running(s):
        if job.status in ("running", "cancelling") and _proc(job) is None:
            job.status = "interrupted" if job.status == "running" else "cancelled"
            job.finished_at = job.finished_at or utcnow()
            n += 1
    s.commit()
    return n


async def _pump(
    stream: asyncio.StreamReader,
    out: Path,
    name: str,
    job_id: int,
    emit: Listener,
    live: LiveParser | None,
) -> None:
    with out.open("ab") as f:
        while raw := await stream.readline():
            f.write(raw)
            f.flush()  # evidence on disk as it arrives
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            emit(Event("job.output", job_id, {"stream": name, "line": line}))
            if live:
                for kind, data in live(line):
                    emit(Event(kind, job_id, data))


async def run(
    Session_: sessionmaker[Session],
    job_id: int,
    emit: Listener,
    live: LiveParser | None = None,
) -> Job:
    """Run a queued job to completion. Cancelling the calling task kills the process."""
    with Session_() as s:
        job = s.get(Job, job_id)
        assert job is not None and job.status == "queued", "job must be queued"  # noqa: S101
        workdir = Path(job.workdir)
        argv = json.loads(job.argv)
        timeout = job.timeout_s

    stdout_path, stderr_path = workdir / "stdout.log", workdir / "stderr.log"
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=workdir,
            start_new_session=True,  # Ctrl+C in the terminal goes to PENTRACE, not the tool
        )
    except OSError as e:
        with Session_() as s:
            job = s.get(Job, job_id)
            assert job is not None  # noqa: S101
            job.status, job.error, job.finished_at = "failed", f"could not start: {e}", utcnow()
            s.commit()
        emit(Event("job.finished", job_id, {"status": "failed", "error": str(e)}))
        return job

    with Session_() as s:
        job = s.get(Job, job_id)
        assert job is not None  # noqa: S101
        job.status, job.pid, job.started_at = "running", proc.pid, utcnow()
        with contextlib.suppress(psutil.Error):
            job.proc_created = psutil.Process(proc.pid).create_time()
        s.commit()
    emit(Event("job.started", job_id, {"pid": proc.pid, "argv": argv}))

    assert proc.stdout is not None and proc.stderr is not None  # noqa: S101
    pumps = asyncio.gather(
        _pump(proc.stdout, stdout_path, "stdout", job_id, emit, live),
        _pump(proc.stderr, stderr_path, "stderr", job_id, emit, live),
    )
    outcome, error = "", ""
    try:
        await asyncio.wait_for(asyncio.shield(pumps), timeout=timeout)
        await proc.wait()
    except TimeoutError:
        outcome, error = "timeout", f"timed out after {timeout}s"
    except asyncio.CancelledError:
        outcome, error = "cancelled", "cancelled by user"
        raise
    finally:
        if proc.returncode is None:
            with contextlib.suppress(psutil.Error):
                kill_tree(psutil.Process(proc.pid))
            with contextlib.suppress(Exception):
                await asyncio.wait_for(proc.wait(), 10)
        with contextlib.suppress(Exception):
            await asyncio.wait_for(pumps, 5)
        job = _finish(Session_, job_id, proc.returncode, outcome, error, [stdout_path, stderr_path])
        emit(Event("job.finished", job_id, {"status": job.status, "exit_code": job.exit_code}))
    return job


def _finish(
    Session_: sessionmaker[Session],
    job_id: int,
    code: int | None,
    outcome: str,
    error: str,
    logs: list[Path],
) -> Job:
    with Session_() as s:
        job = s.get(Job, job_id)
        assert job is not None  # noqa: S101
        if not outcome:
            outcome = (
                "cancelled"
                if job.status == "cancelling"
                else ("completed" if code == 0 else "failed")
            )
        job.status, job.exit_code, job.finished_at = outcome, code, utcnow()
        job.error = error or ("" if code == 0 else f"exit code {code}")
        for path in logs:
            path.touch(exist_ok=True)
            add_evidence(s, job, path.stem, path)  # stdout / stderr
        s.commit()
        s.refresh(job)
        s.expunge(job)
        return job


def make_workdir(home: Path, assessment_code: str, name: str) -> Path:
    d = home / "evidence" / assessment_code / name
    d.mkdir(parents=True, exist_ok=False)
    for p in (d, d.parent, d.parent.parent):
        p.chmod(0o700)  # evidence readable by the owner only
    return d
