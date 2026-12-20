"""Command intelligence service: explain and preview with scope + authorization checks.

Shared by the CLI and the TUI. Every scope check is written to the audit log.
"""

import asyncio
import importlib
import ipaddress
import json
import shutil
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from types import ModuleType
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from pentrace import tools as plugins
from pentrace.config import Settings
from pentrace.core import assessments as svc
from pentrace.core import commands, jobs, scope
from pentrace.core import platform as plat
from pentrace.core.scope import Decision
from pentrace.db import Evidence, Job, utcnow
from pentrace.tools import Plugin

Decisions = dict[str, Decision]


def _category(plugin: Plugin) -> svc.Category | None:
    return {"network": "network", "web": "web"}.get(plugin.category)  # type: ignore[return-value]


def check_targets(
    s: Session, settings: Settings, parsed: commands.Parsed
) -> tuple[Decisions | None, str | None]:
    """Scope decisions for every target in the command, plus an authorization error if any."""
    a = svc.get_active(s, settings)
    if a is None:
        return None, None
    auth_error = None
    try:
        svc.authorize(a, intrusive=parsed.intrusive, category=_category(parsed.plugin))
    except svc.NotAuthorized as e:
        auth_error = str(e)
    decisions = {t: svc.check_target(s, a, t) for t in parsed.targets}
    return decisions, auth_error


@dataclass
class Explained:
    parsed: commands.Parsed
    status: plat.ToolStatus
    decisions: Decisions | None


def explain(s: Session, settings: Settings, command: str | list[str]) -> Explained:
    parsed = commands.explain(command)
    decisions, _ = check_targets(s, settings, parsed)
    return Explained(parsed, plat.detect_tool(parsed.plugin), decisions)


@dataclass
class Preview:
    built: commands.Built
    status: plat.ToolStatus
    decisions: Decisions | None
    auth_error: str | None

    @property
    def runnable(self) -> bool:
        return (
            self.status.installed
            and self.auth_error is None
            and self.decisions is not None
            and (bool(self.decisions) or self.built.plugin.offline)
            and all(d.allowed for d in self.decisions.values())
        )


def planned_output(settings: Settings, plugin: Plugin, profile_id: str, ext: str) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    name = f"{plugin.name}-{profile_id}-{stamp}" + ("" if ext == "dir" else f".{ext}")
    return settings.home / "evidence" / name


def preview(
    s: Session,
    settings: Settings,
    plugin: Plugin,
    profile_id: str,
    params: dict[str, str],
    extra: list[str] | None = None,
) -> Preview:
    if extra and settings.mode != "expert":
        raise commands.CommandError(
            "custom arguments need expert mode - run 'pentrace mode expert' first"
        )
    profile = plugin.profile(profile_id)
    if profile is None:
        ids = ", ".join(p.id for p in plugin.profiles) or "none"
        raise commands.CommandError(
            f"{plugin.display} has no profile '{profile_id}'. Profiles: {ids}"
        )
    a = svc.get_active(s, settings)
    params = dict(params)
    for key in ("pcap", "wordlist"):  # the tool runs in its job folder: make paths absolute
        if params.get(key):
            params[key] = str(Path(params[key]).expanduser().resolve())
    if a is not None:
        params.setdefault("rate", str(a.rate_limit))
    status = plat.detect_tool(plugin)
    output = planned_output(settings, plugin, profile_id, profile.output_ext)
    if "plan" in commands.placeholders(profile):  # written per job by the tool's prepare hook
        params["plan"] = str(output.with_name(output.stem + "-plan.yaml"))
    built = commands.build(
        plugin,
        profile_id,
        params,
        exe=status.path if status.installed else None,
        extra=extra,
        output=output,
    )
    decisions, auth_error = check_targets(s, settings, built.parsed)
    svc.audit(
        s,
        "command.preview",
        assessment_id=a.id if a else None,
        target=", ".join(built.parsed.targets),
        decision="allowed"
        if decisions and not auth_error and all(d.allowed for d in decisions.values())
        else "blocked",
        argv=built.argv,
        impact=built.parsed.impact,
    )
    s.commit()
    return Preview(built, status, decisions, auth_error)


# --- execution (M3) -------------------------------------------------------------------------


class StartError(Exception):
    pass


def _port_gate(parsed: commands.Parsed, allowed: str) -> str | None:
    """An assessment that limits ports must get an explicit port list inside the limit."""
    if not allowed:
        return None
    limit = scope.parse_ports(allowed)
    specs = [i.value for i in parsed.items if i.arg and i.arg.value == "ports" and i.value]
    if not specs:
        return f"this assessment only allows ports {allowed}: give an explicit port list"
    for spec in specs:
        for lo, hi in scope.parse_ports(spec):
            if not any(a <= lo and hi <= b for a, b in limit):
                return f"ports {spec} are outside the allowed ports ({allowed})"
    return None


def _pinned(argv: list[str], decisions: Decisions) -> tuple[list[str], list[str]]:
    """Replace hostname targets with the addresses the scope check approved (no re-resolve)."""
    out: list[str] = []
    for tok in argv:
        d = decisions.get(tok)
        if d is not None and d.ips and not _is_literal(tok):
            out += d.ips
        else:
            out.append(tok)
    targets = [ip for d in decisions.values() for ip in d.ips] or list(decisions)
    return out, targets


def _is_literal(tok: str) -> bool:
    try:
        ipaddress.ip_network(tok, strict=False)
        return True
    except ValueError:
        return "://" in tok  # URLs are pinned by the web runner (M4), not by rewriting


def output_path(job: Job, plugin: Plugin) -> Path:
    profile = plugin.profile(job.profile)
    ext = profile.output_ext if profile else "out"
    return Path(job.workdir) / ("output" if ext == "dir" else f"output.{ext}")


def start_job(s: Session, settings: Settings, pv: Preview, timeout_s: int = 3600) -> Job:
    """Re-check everything at execution time, then create a queued job with its own workdir."""
    a = svc.get_active(s, settings)
    if a is None:
        raise StartError("no active assessment - run 'pentrace assessment use <id>'")
    built = pv.built
    if not pv.status.installed:
        raise StartError(f"{built.plugin.display} is not installed")
    if built.parsed.impact == "forbidden":
        raise StartError("this command contains a forbidden option")
    decisions, auth_error = check_targets(s, settings, built.parsed)  # time may have passed
    if auth_error:
        raise StartError(auth_error)
    decisions = decisions or {}  # never None here: the active assessment exists
    if not decisions and not built.plugin.offline:
        raise StartError("no target given")
    for item in built.parsed.items:
        if item.arg and item.arg.value == "path" and not item.arg.managed and item.value:
            if not Path(item.value).is_file():
                raise StartError(f"input file not found: {item.value}")
    blocked = [f"{t}: {d.reason}" for t, d in decisions.items() if not d.allowed]
    if blocked:
        raise StartError("out of scope - " + "; ".join(blocked))
    if err := _port_gate(built.parsed, a.allowed_ports):
        raise StartError(err)
    if built.plugin.requires_lab and not a.is_lab:
        raise StartError(
            f"{built.plugin.display} only runs against assessments marked as an isolated lab "
            "(pentrace assessment new --lab)"
        )
    active = jobs.running(s, a.id)
    if len(active) >= a.max_concurrency:
        raise StartError(
            f"{a.code} allows {a.max_concurrency} job(s) at once and "
            f"{', '.join(j.code for j in active)} running - wait or 'pentrace stop'"
        )

    argv, targets = _pinned(built.argv, decisions)
    job = Job(
        assessment_id=a.id,
        tool=built.plugin.name,
        tool_version=pv.status.version or "",
        profile=built.profile.id,
        argv="[]",
        targets=json.dumps(targets),
        impact=built.parsed.impact,
        workdir="",
        timeout_s=timeout_s,
    )
    s.add(job)
    s.flush()
    workdir = jobs.make_workdir(settings.home, a.code, f"{job.code}-{job.tool}-{job.profile}")
    job.workdir = str(workdir)
    # drivers and browser checks re-check every request against this file
    (workdir / "scope.json").write_text(
        json.dumps(
            {"rules": [[t.kind, t.value] for t in a.targets], "allowed_ports": a.allowed_ports}
        ),
        encoding="utf-8",
    )
    swaps: dict[str, str] = {}
    if built.output is not None:
        swaps[str(built.output)] = str(output_path(job, built.plugin))
    if prepare := _tool_module(job.tool, "prepare"):  # e.g. ZAP writes its automation plan
        swaps |= prepare.prepare(job, built, workdir, a)
    for old, new in swaps.items():
        argv = [t.replace(old, new) for t in argv]
    job.argv = json.dumps(argv)
    svc.audit(
        s,
        "job.start",
        assessment_id=a.id,
        target=job.code,
        decision="allowed",
        argv=argv,
        impact=job.impact,
        targets=targets,
    )
    s.commit()
    return job


@dataclass
class Outcome:
    job: Job
    ingest: Any = None  # tool-specific result (e.g. nmap IngestResult)
    ingest_error: str = ""


def _tool_module(tool: str, name: str) -> ModuleType | None:
    try:
        return importlib.import_module(f"pentrace.tools.{tool}.{name}")
    except ModuleNotFoundError:
        return None


async def execute(
    Session_: sessionmaker[Session],
    job_id: int,
    emit: jobs.Listener,
) -> Outcome:
    """Run a queued job, then store its output file as evidence and parse it."""
    with Session_() as s:
        job = s.get(Job, job_id)
        if job is None:
            raise StartError(f"no job {job_id}")
        tool = job.tool
    parser = _tool_module(tool, "parser")
    cancelled = False
    try:
        job = await jobs.run(Session_, job_id, emit, live=getattr(parser, "live", None))
    except asyncio.CancelledError:  # keep the partial output as evidence, then re-raise
        cancelled = True
        with Session_() as s:
            gone = s.get(Job, job_id)
            assert gone is not None  # noqa: S101
            s.expunge(gone)
            job = gone
    out = Outcome(job)
    plugin = plugins.get(tool)
    profile = plugin.profile(job.profile) if plugin else None
    writes_file = profile is not None and profile.output_ext != "txt"  # txt: stdout is it
    with Session_() as s:
        job = s.merge(job)
        evs: list[Evidence] = []
        path = output_path(job, plugin) if plugin else Path(job.workdir) / "stdout.log"
        if not writes_file:  # e.g. TShark field output: stdout is the result
            path = Path(job.workdir) / "stdout.log"
            evs = [e for e in job.evidence if e.kind == "stdout"]
        elif path.is_file():
            evs = [jobs.add_evidence(s, job, path.suffix.lstrip(".") or "output", path)]
        elif path.is_dir():  # e.g. SQLMap's output folder: every file is evidence
            evs = [
                jobs.add_evidence(s, job, f.relative_to(path).as_posix()[-20:], f)
                for f in sorted(path.rglob("*"))
                if f.is_file()
            ]
        elif job.status == "completed":
            out.ingest_error = "the tool produced no output file"
        ingester = _tool_module(tool, "ingest")
        if evs and ingester is not None:
            try:
                out.ingest = ingester.ingest(s, job, path, evs)
            except ValueError as e:  # e.g. cancelled scan -> incomplete XML
                out.ingest_error = str(e)
        svc.audit(
            s,
            "job.finish",
            assessment_id=job.assessment_id,
            target=job.code,
            decision=job.status,
            exit_code=job.exit_code,
            ingest_error=out.ingest_error,
        )
        s.commit()
        s.refresh(job)
        s.expunge(job)
        out.job = job
    if cancelled:
        raise asyncio.CancelledError
    return out


IMPORTERS = {
    "nmap": "Nmap XML (-oX)",
    "nuclei": "Nuclei JSONL (-jsonl)",
    "openvas": "OpenVAS/GVM XML report",
    "zap": "ZAP traditional-json report",
    "burp": "Burp XML issue export or PENTRACE extension JSON",
}


def import_file(s: Session, settings: Settings, tool: str, src: Path) -> tuple[Job, Any]:
    """Import another tool's report: copy it into a job folder, hash it, parse it.

    Results about targets outside the assessment's scope are skipped and counted.
    """
    if tool not in IMPORTERS:
        raise StartError(f"cannot import {tool!r}. Supported: {', '.join(IMPORTERS)}")
    a = svc.get_active(s, settings)
    if a is None:
        raise StartError("no active assessment - run 'pentrace assessment use <id>'")
    try:
        svc.authorize(a)
    except svc.NotAuthorized as e:
        raise StartError(str(e)) from e
    if not src.is_file():
        raise StartError(f"file not found: {src}")
    now = utcnow()
    job = Job(
        assessment_id=a.id,
        tool=tool,
        profile="import",
        argv="[]",
        targets="[]",
        impact="passive",
        status="completed",
        workdir="",
        exit_code=0,
        started_at=now,
        finished_at=now,
    )
    s.add(job)
    s.flush()
    workdir = jobs.make_workdir(settings.home, a.code, f"{job.code}-{tool}-import")
    copy = workdir / f"imported{src.suffix.lower()}"
    shutil.copyfile(src, copy)  # evidence must not change if the original is edited later
    job.workdir = str(workdir)
    job.argv = json.dumps(["import", tool, str(src.resolve())])
    ev = jobs.add_evidence(s, job, "import", copy)
    ingester = _tool_module(tool, "ingest")
    assert ingester is not None  # noqa: S101 - every IMPORTERS key has one
    try:
        result = ingester.ingest(s, job, copy, [ev])
    except ValueError as e:
        s.rollback()  # the job number will be reused, so its folder must go too
        shutil.rmtree(workdir, ignore_errors=True)
        raise StartError(f"not a valid {IMPORTERS[tool]}: {e}") from e
    svc.audit(
        s,
        "import",
        assessment_id=a.id,
        target=job.code,
        decision="imported",
        tool=tool,
        source=str(src),
        sha256=ev.sha256,
        new_findings=result.new_findings,
        out_of_scope=result.out_of_scope,
    )
    s.commit()
    return job, result
