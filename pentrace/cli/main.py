"""`pentrace` command-line entry point. Running it with no arguments opens the live TUI."""

import asyncio
import subprocess
import time
import webbrowser
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Any

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.live import Live
from rich.table import Table
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from pentrace import __version__
from pentrace import tools as plugins
from pentrace.cli import render
from pentrace.config import Settings, get_settings, save_mode
from pentrace.core import assessments as svc
from pentrace.core import commands, findings, intel, jobs
from pentrace.core import platform as plat
from pentrace.db import (
    SEVERITIES,
    STATUSES,
    Assessment,
    Asset,
    Evidence,
    Finding,
    Job,
    by_ref,
    make_session_factory,
)
from pentrace.tools import Plugin

app = typer.Typer(
    help="PENTRACE - live, scope-enforced penetration testing. Authorized targets only.",
    no_args_is_help=False,
    add_completion=False,
)
assessment_app = typer.Typer(help="Create and manage authorized assessments.")
app.add_typer(assessment_app, name="assessment")
console = Console()


@contextmanager
def db() -> Iterator[tuple[Settings, Session]]:
    settings = get_settings()
    with make_session_factory(settings.db_path)() as s:
        jobs.reconcile(s)  # jobs whose process died (closed terminal, crash) -> interrupted
        yield settings, s


def _require(s: Session, ref: str | None, settings: Settings) -> Assessment:
    a = svc.get(s, ref) if ref else svc.get_active(s, settings)
    if a is None:
        console.print(
            f"[#ff6b6b]No assessment {ref!r}.[/]"
            if ref
            else "[#ff6b6b]No active assessment.[/] Create one with "
            "[bold]pentrace assessment new[/] or pick one with "
            "[bold]pentrace assessment use <id>[/]."
        )
        raise typer.Exit(1)
    return a


@app.callback(invoke_without_command=True)
def main(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand is None:
        from pentrace.cli.tui import PentraceApp

        PentraceApp().run()


@app.command()
def version() -> None:
    """Show the PENTRACE version."""
    console.print(f"PENTRACE {__version__}")


@app.command()
def doctor() -> None:
    """Check OS, Python, data directory and installed security tools."""
    import sys

    settings = get_settings()
    os_info = plat.detect_os()
    py = sys.version.split()[0]
    console.print(f"[bold]PENTRACE {__version__}[/] · {os_info.pretty} · Python {py}")
    console.print(f"Data directory: {settings.home}")
    console.print(f"Mode: {settings.mode}")
    if os_info.family != "kali":
        console.print("[#facc15]PENTRACE is built for Kali; elsewhere tools may be missing.[/]")
    with console.status("Detecting tools..."):
        statuses = plat.detect_all()
    console.print(render.tools_table(statuses, os_info))
    missing = [st.spec.name for st in statuses if not st.installed]
    if missing:
        console.print(
            f"[dim]{len(missing)} tool(s) missing. PENTRACE still runs; features that "
            "need them are disabled until installed.[/]"
        )


@app.command()
def tools() -> None:
    """List installed and missing security tools."""
    with console.status("Detecting tools..."):
        statuses = plat.detect_all()
    console.print(render.tools_table(statuses, plat.detect_os()))


@app.command()
def check(
    target: str,
    port: Annotated[
        int | None, typer.Option(help="TCP port to check against allowed ports")
    ] = None,
    assessment: Annotated[str | None, typer.Option("--assessment", "-a")] = None,
) -> None:
    """Check whether a target (IP, CIDR, hostname or URL) is in scope. Logged to the audit trail."""
    with db() as (settings, s):
        a = _require(s, assessment, settings)
        d = svc.check_target(s, a, target, port=port)
    if d.allowed:
        console.print(f"[#4ade80]IN SCOPE[/]  {d.reason}  [dim]({a.code} {a.name})[/]")
    else:
        console.print(f"[#ff6b6b]BLOCKED[/]  {d.reason}  [dim]({a.code} {a.name})[/]")
        raise typer.Exit(1)


@app.command()
def audit(limit: Annotated[int, typer.Option(min=1, max=1000)] = 30) -> None:
    """Show the most recent audit log entries."""
    with db() as (_, s):
        console.print(render.audit_table(svc.recent_audit(s, limit)))


# Let tool options such as -sV reach our arguments instead of being parsed as pentrace options.
PASSTHROUGH = {"ignore_unknown_options": True, "allow_extra_args": True}


def _plugin(name: str) -> Plugin:
    p = plugins.get(name)
    if p is None or not p.manual:
        known = ", ".join(x.name for x in plugins.with_manuals())
        console.print(f"[#ff6b6b]Unknown tool {name!r}.[/] Available: {known}")
        raise typer.Exit(1)
    return p


@app.command(context_settings=PASSTHROUGH)
def manual(
    tool: Annotated[str | None, typer.Argument(help="Tool name, e.g. nmap")] = None,
    options: Annotated[
        list[str] | None, typer.Argument(help="Options to explain, e.g. -sV")
    ] = None,
    live: Annotated[
        bool, typer.Option("--live", help="Show the installed tool's own help")
    ] = False,
) -> None:
    """Tool manuals: pentrace manual | manual nmap | manual nmap -sV -p | manual nmap --live"""
    os_info = plat.detect_os()
    if tool is None:
        with console.status("Detecting tools..."):
            statuses = plat.detect_all(tuple(plugins.with_manuals()))
        t = Table("Tool", "Category", "Description", "Installed")
        for st in statuses:
            t.add_row(
                st.spec.name,
                st.spec.category,
                st.spec.description,
                "[#4ade80]yes[/]" if st.installed else "[dim]no[/]",
            )
        console.print(t)
        console.print(
            "[dim]pentrace manual <tool> for the full manual, "
            "pentrace manual <tool> <option> for one option.[/]"
        )
        return
    p = _plugin(tool)
    if live:
        st = plat.detect_tool(p)
        if not st.installed or not st.path or not p.help_args:
            console.print(f"[#ff6b6b]{p.display} is not installed[/] - {plat.install_hint(p)}")
            raise typer.Exit(1)
        out = subprocess.run(
            [st.path, *p.help_args], capture_output=True, text=True, timeout=30, errors="replace"
        )
        console.print(
            f"[dim]Source: output of '{commands.display([st.path, *p.help_args])}' "
            f"(installed {p.display} {st.version or ''}), shown verbatim[/]"
        )
        console.print(out.stdout or out.stderr, markup=False, highlight=False)
        return
    if options:
        parsed = commands.parse_args(p, options, managed="warn")
        for item in parsed.items:
            if item.arg:
                console.print(render.arg_view(p, item.arg))
            else:
                console.print(f"[#ff6b6b]{item.text}[/]: {'; '.join(item.errors)}")
        return
    console.print(render.manual_view(plat.detect_tool(p), os_info))


@app.command(context_settings=PASSTHROUGH)
def explain(
    command: Annotated[list[str], typer.Argument(help='e.g. "nmap -sV -p 22,80 10.0.0.5"')],
) -> None:
    """Explain a tool command argument by argument and check its targets against scope."""
    tokens: str | list[str] = command[0] if len(command) == 1 else command
    with db() as (settings, s):
        try:
            ex = intel.explain(s, settings, tokens)
        except commands.CommandError as e:
            console.print(f"[#ff6b6b]{e}[/]")
            raise typer.Exit(1) from e
    console.print(render.explanation_view(ex.parsed, ex.status, plat.detect_os(), ex.decisions))
    blocked = any(not d.allowed for d in (ex.decisions or {}).values())
    if ex.parsed.errors or blocked:
        raise typer.Exit(1)


TargetOpt = Annotated[str, typer.Option("--target", "-t", help="Host, IP or CIDR")]
UrlOpt = Annotated[str, typer.Option("--url", "-u", help="URL (web tools)")]
PortsOpt = Annotated[str, typer.Option("--ports", "-p", help="e.g. 22,80,443")]
WordlistOpt = Annotated[str, typer.Option(help="Wordlist file (ffuf)")]
PcapOpt = Annotated[str, typer.Option(help="Capture file (tshark)")]
SetOpt = Annotated[list[str] | None, typer.Option("--set", help="key=value parameter")]
ArgsOpt = Annotated[str, typer.Option("--args", help="Expert mode: extra tool options")]


def _profile_or_list(p: Plugin, profile: str | None) -> str:
    if profile is not None and p.profile(profile) is not None:
        return profile
    if profile is not None:
        console.print(f"[#ff6b6b]{p.display} has no profile {profile!r}.[/]")
    t = Table("Profile", "Title", "Description")
    for pr in p.profiles:
        t.add_row(pr.id, pr.title, pr.description)
    console.print(t if p.profiles else f"{p.display} has no PENTRACE profiles yet.")
    raise typer.Exit(0 if profile is None else 1)


def _preview(
    s: Session,
    settings: Settings,
    p: Plugin,
    profile: str,
    params: dict[str, str],
    set_: list[str] | None,
    args: str,
) -> intel.Preview:
    for kv in set_ or []:
        key, sep, value = kv.partition("=")
        if not sep:
            console.print(f"[#ff6b6b]--set expects key=value, got {kv!r}[/]")
            raise typer.Exit(1)
        params[key.strip()] = value.strip()
    try:
        pv = intel.preview(s, settings, p, profile, params, commands.split(args) if args else None)
    except commands.CommandError as e:
        console.print(f"[#ff6b6b]{e}[/]")
        raise typer.Exit(1) from e
    console.print(
        render.preview_view(
            pv.built, pv.status, plat.detect_os(), pv.decisions, pv.auth_error, settings.mode
        )
    )
    return pv


@app.command()
def preview(
    tool: Annotated[str, typer.Argument(help="Tool name, e.g. nmap")],
    profile: Annotated[str | None, typer.Argument(help="Profile id (omit to list)")] = None,
    target: TargetOpt = "",
    url: UrlOpt = "",
    ports: PortsOpt = "",
    wordlist: WordlistOpt = "",
    pcap: PcapOpt = "",
    set_: SetOpt = None,
    args: ArgsOpt = "",
) -> None:
    """Build a command from a safe profile and show the full preview (nothing is run)."""
    p = _plugin(tool)
    profile = _profile_or_list(p, profile)
    params = {"target": target, "url": url, "ports": ports, "wordlist": wordlist, "pcap": pcap}
    with db() as (settings, s):
        pv = _preview(s, settings, p, profile, params, set_, args)
    if pv.auth_error or any(not d.allowed for d in (pv.decisions or {}).values()):
        raise typer.Exit(1)


@app.command()
def scan(
    tool: Annotated[str, typer.Argument(help="Tool name, e.g. nmap")],
    profile: Annotated[str | None, typer.Argument(help="Profile id (omit to list)")] = None,
    target: TargetOpt = "",
    url: UrlOpt = "",
    ports: PortsOpt = "",
    wordlist: WordlistOpt = "",
    pcap: PcapOpt = "",
    set_: SetOpt = None,
    args: ArgsOpt = "",
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip the confirmation")] = False,
    timeout: Annotated[int, typer.Option(min=10, max=86400, help="Seconds")] = 3600,
) -> None:
    """Preview, confirm and run a tool profile live. Output is kept as hashed evidence."""
    p = _plugin(tool)
    profile = _profile_or_list(p, profile)
    params = {"target": target, "url": url, "ports": ports, "wordlist": wordlist, "pcap": pcap}
    with db() as (settings, s):
        pv = _preview(s, settings, p, profile, params, set_, args)
        if not pv.runnable:
            console.print("[#ff6b6b]Not run:[/] fix the problems shown above first.")
            raise typer.Exit(1)
        a = _require(s, None, settings)
        if pv.built.parsed.intrusive:  # never skippable with --yes
            console.print(f"[bold #ff6b6b]This command is INTRUSIVE.[/] Type {a.code} to run it.")
            if typer.prompt("Assessment ID", default="").strip().upper() != a.code:
                console.print("Cancelled.")
                raise typer.Exit(1)
        elif not yes and not typer.confirm("Run this command now?", default=False):
            console.print("Cancelled.")
            raise typer.Exit(1)
        try:
            job = intel.start_job(s, settings, pv, timeout_s=timeout)
        except intel.StartError as e:
            console.print(f"[#ff6b6b]Not run: {e}[/]")
            raise typer.Exit(1) from e
        job_id, title, hint = job.id, f"{job.code} {p.name} {profile}", pv.built.profile.next
        learning = settings.mode == "learning"
        Session_ = make_session_factory(settings.db_path)
    outcome = _run_live(Session_, job_id, title)
    with Session_() as s:
        done = by_ref(s, Job, job_id)
        assert done is not None  # noqa: S101
        console.print(render.job_panel(done))
        if outcome and outcome.ingest is not None:
            r = outcome.ingest
            console.print(f"[#4ade80]{render.ingest_summary(r)}.[/]")
        if outcome and outcome.ingest_error:
            console.print(
                f"[#facc15]Output not parsed: {outcome.ingest_error}[/] "
                "(raw output is still kept as evidence)"
            )
        if learning:
            console.print(
                "[dim]Next: [bold]pentrace findings[/] to review (all start as 'new'), "
                "[bold]pentrace assets[/], [bold]pentrace report --open[/]."
                + (f" Suggested: {hint}" if hint else "")
                + "[/]"
            )
        if done.status != "completed":
            raise typer.Exit(1)


def _run_live(Session_: sessionmaker[Session], job_id: int, title: str) -> intel.Outcome | None:
    lines: list[str] = []
    found: list[str] = []
    prog: dict[str, Any] = {"percent": None, "remaining": None}
    t0 = time.monotonic()

    def emit(e: jobs.Event) -> None:
        if e.kind == "job.output":
            lines.append(("! " if e.data["stream"] == "stderr" else "") + e.data["line"])
            del lines[:-200]
        elif e.kind == "job.progress":
            prog.update(e.data)
        elif hit := render.found_item(e.kind, e.data):
            item = f"{hit[0]} @ {hit[1]}"
            if item not in found:
                found.append(item)

    def view() -> Any:
        return render.live_scan(
            title, prog["percent"], prog["remaining"], lines, found, time.monotonic() - t0
        )

    with Live(get_renderable=view, console=console, refresh_per_second=4):
        try:
            return asyncio.run(intel.execute(Session_, job_id, emit))
        except KeyboardInterrupt:
            console.print("[#fb923c]Stopped by user - process tree killed.[/]")
            return None
        finally:
            console.print()


# --- jobs ------------------------------------------------------------------------------------

jobs_app = typer.Typer(help="Tool executions: list, show, tail.")
app.add_typer(jobs_app, name="jobs")


def _job(s: Session, ref: str) -> Job:
    job = by_ref(s, Job, ref)
    if job is None:
        console.print(f"[#ff6b6b]No job {ref!r}.[/]")
        raise typer.Exit(1)
    return job


@jobs_app.callback(invoke_without_command=True)
def jobs_list(ctx: typer.Context) -> None:
    """List jobs of the active assessment."""
    if ctx.invoked_subcommand:
        return
    with db() as (settings, s):
        a = _require(s, None, settings)
        rows = s.scalars(select(Job).where(Job.assessment_id == a.id).order_by(Job.id.desc()))
        console.print(render.jobs_table(list(rows)))


@jobs_app.command("show")
def jobs_show(ref: str) -> None:
    """Show a job: exact command, tool version, status, evidence."""
    with db() as (_, s):
        console.print(render.job_panel(_job(s, ref)))


@jobs_app.command("tail")
def jobs_tail(
    ref: str,
    follow: Annotated[
        bool, typer.Option("--follow", "-f", help="Keep printing new output")
    ] = False,
    stderr: Annotated[bool, typer.Option(help="Show stderr instead of stdout")] = False,
) -> None:
    """Print a job's output (works while it runs in another terminal)."""
    with db() as (_, s):
        job = _job(s, ref)
        path = Path(job.workdir) / ("stderr.log" if stderr else "stdout.log")
        pos = 0
        while True:
            if path.is_file():
                with path.open("rb") as f:
                    f.seek(pos)
                    chunk = f.read()
                    pos += len(chunk)
                console.out(chunk.decode("utf-8", errors="replace"), end="", highlight=False)
            s.expire_all()
            if not follow or job.status in jobs.FINAL:
                break
            time.sleep(0.5)


@app.command()
def stop(
    ref: Annotated[str | None, typer.Argument(help="Job ID (omit = stop ALL running jobs)")] = None,
) -> None:
    """Stop a running job, or every running job (kill switch). Kills the whole process tree."""
    with db() as (_, s):
        targets = [_job(s, ref)] if ref else jobs.running(s)
        stopped = [j.code for j in targets if jobs.stop(s, j)]
        svc.audit(
            s,
            "job.stop",
            target=", ".join(stopped) or "-",
            decision="stopped" if stopped else "none",
        )
        s.commit()
    console.print(f"Stopped: {', '.join(stopped)}" if stopped else "No running jobs.")


# --- results ---------------------------------------------------------------------------------


@app.command()
def assets() -> None:
    """Hosts and open services discovered in the active assessment."""
    with db() as (settings, s):
        a = _require(s, None, settings)
        rows = s.scalars(select(Asset).where(Asset.assessment_id == a.id).order_by(Asset.address))
        console.print(render.assets_table(list(rows)))


findings_app = typer.Typer(help="Review findings. Scanner results always start as 'new'.")
app.add_typer(findings_app, name="findings")


def _finding(s: Session, ref: str) -> Finding:
    f = by_ref(s, Finding, ref)
    if f is None:
        console.print(f"[#ff6b6b]No finding {ref!r}.[/]")
        raise typer.Exit(1)
    return f


@findings_app.callback(invoke_without_command=True)
def findings_list(
    ctx: typer.Context,
    severity: Annotated[str | None, typer.Option(help=" / ".join(SEVERITIES))] = None,
    status: Annotated[str | None, typer.Option(help=" / ".join(STATUSES))] = None,
    tool: str | None = None,
) -> None:
    """List findings of the active assessment."""
    if ctx.invoked_subcommand:
        return
    with db() as (settings, s):
        a = _require(s, None, settings)
        console.print(
            render.findings_table(
                findings.query(s, a.id, severity=severity, status=status, tool=tool)
            )
        )


@findings_app.command("show")
def findings_show(ref: str) -> None:
    """Show one finding with its evidence."""
    with db() as (_, s):
        console.print(render.finding_panel(_finding(s, ref)))


@findings_app.command("status")
def findings_status(
    ref: str,
    new_status: Annotated[str, typer.Argument(help=" / ".join(STATUSES))],
    note: Annotated[str, typer.Option(help="Why (kept in the audit log)")] = "",
) -> None:
    """Change a finding's review status (audited)."""
    with db() as (_, s):
        f = _finding(s, ref)
        try:
            findings.set_status(s, f, new_status, note)
        except ValueError as e:
            console.print(f"[#ff6b6b]{e}[/]")
            raise typer.Exit(1) from e
        console.print(f"{f.code} -> {f.status}")


evidence_app = typer.Typer(help="Raw tool output, SHA-256 hashed.")
app.add_typer(evidence_app, name="evidence")


def _assessment_evidence(s: Session, settings: Settings) -> list[Evidence]:
    a = _require(s, None, settings)
    return list(s.scalars(select(Evidence).where(Evidence.assessment_id == a.id)))


@evidence_app.callback(invoke_without_command=True)
def evidence_list(ctx: typer.Context) -> None:
    """List evidence of the active assessment."""
    if ctx.invoked_subcommand:
        return
    with db() as (settings, s):
        console.print(render.evidence_table(_assessment_evidence(s, settings)))


@evidence_app.command("show")
def evidence_show(
    ref: str,
    content: Annotated[bool, typer.Option(help="Print the file contents")] = False,
) -> None:
    """Show an evidence item and check its hash (audited)."""
    with db() as (_, s):
        e = by_ref(s, Evidence, ref)
        if e is None:
            console.print(f"[#ff6b6b]No evidence {ref!r}.[/]")
            raise typer.Exit(1)
        ok = jobs.intact(e)
        svc.audit(
            s,
            "evidence.view",
            assessment_id=e.assessment_id,
            target=e.code,
            decision="ok" if ok else "modified",
        )
        s.commit()
        console.print(render.evidence_table([e], set() if ok else {e.id}))
        if content and ok:
            from pentrace.core.redact import redact

            text = Path(e.path).read_text(encoding="utf-8", errors="replace")
            console.out(redact(text), highlight=False)
            console.print(
                "[dim]Secrets are masked in this view; the evidence file is unchanged.[/]"
            )
    if not ok:
        raise typer.Exit(1)


@evidence_app.command("verify")
def evidence_verify() -> None:
    """Re-hash every evidence file and report anything modified or missing."""
    with db() as (settings, s):
        items = _assessment_evidence(s, settings)
        bad = {e.id for e in items if not jobs.intact(e)}
        svc.audit(
            s,
            "evidence.verify",
            assessment_id=items[0].assessment_id if items else None,
            decision="ok" if not bad else "modified",
            checked=len(items),
            bad=len(bad),
        )
        s.commit()
        console.print(render.evidence_table(items, bad))
    console.print(
        "[#4ade80]All evidence intact.[/]"
        if not bad
        else f"[bold #ff6b6b]{len(bad)} item(s) modified or missing.[/]"
    )
    if bad:
        raise typer.Exit(1)


@app.command("import")
def import_(
    tool: Annotated[str, typer.Argument(help=" / ".join(intel.IMPORTERS))],
    file: Annotated[Path, typer.Argument(help="Report file to import")],
) -> None:
    """Import another tool's report (copied and hashed as evidence). Out-of-scope results
    are skipped."""
    with db() as (settings, s):
        try:
            job, r = intel.import_file(s, settings, tool.lower(), file)
        except intel.StartError as e:
            console.print(f"[#ff6b6b]Not imported: {e}[/]")
            raise typer.Exit(1) from e
        console.print(f"[#4ade80]{job.code}: {render.ingest_summary(r)}.[/]")
        if settings.mode == "learning":
            console.print(
                "[dim]Imported results start as 'new' - review them with "
                "[bold]pentrace findings[/]. The original file is kept as evidence.[/]"
            )


@app.command()
def api(
    port: Annotated[int, typer.Option(min=1024, max=65535, help="Port on 127.0.0.1")] = 8799,
    rotate_token: Annotated[bool, typer.Option(help="Make a new token (old one stops working)")] = (
        False
    ),
) -> None:
    """Run the local API the PENTRACE Burp extension posts issues to (127.0.0.1 only)."""
    from pentrace import api as local_api

    settings = get_settings()
    tok = local_api.token(settings, rotate=rotate_token)
    try:
        server = local_api.make_server(settings, port)
    except OSError as e:
        console.print(f"[#ff6b6b]Cannot listen on 127.0.0.1:{port}: {e}[/]")
        raise typer.Exit(1) from e
    console.print(f"PENTRACE API on [bold]http://127.0.0.1:{port}[/] (this machine only)")
    console.print(f"Token: [bold]{tok}[/]  (stored in {settings.home / 'api.token'})")
    console.print(
        "[dim]In Burp: right-click issues -> Extensions -> PENTRACE -> Send to PENTRACE. "
        "Issues go to the active assessment. Ctrl+C stops.[/]"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        console.print("Stopped.")
    finally:
        server.server_close()


@app.command()
def dashboard(
    port: Annotated[int, typer.Option(min=1024, max=65535, help="Port on 127.0.0.1")] = 8800,
    open_: Annotated[bool, typer.Option("--open/--no-open", help="Open the browser")] = True,
) -> None:
    """Live web dashboard (127.0.0.1 only, new random token every launch)."""
    import secrets
    import socket

    import uvicorn

    from pentrace.dashboard import create_app

    settings = get_settings()
    token = secrets.token_urlsafe(32)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", port))
    except OSError as e:
        console.print(f"[#ff6b6b]Cannot listen on 127.0.0.1:{port}: {e}. Try --port.[/]")
        raise typer.Exit(1) from e
    url = f"http://127.0.0.1:{port}/#token={token}"
    console.print(f"PENTRACE dashboard: [bold]{url}[/]")
    console.print(
        "[dim]This machine only. The token is new for every launch and lives only in the link "
        "(the part after # is never sent over the network). Ctrl+C stops.[/]"
    )
    with db() as (_, s):
        svc.audit(s, "dashboard.start", target=f"127.0.0.1:{port}", decision="started")
        s.commit()
    if open_:
        webbrowser.open(url)
    config = uvicorn.Config(
        create_app(settings, token), log_level="warning", access_log=False, server_header=False
    )
    uvicorn.Server(config).run(sockets=[sock])


@app.command()
def report(
    out: Annotated[Path | None, typer.Option(help="Output file (default: in the data dir)")] = None,
    open_: Annotated[bool, typer.Option("--open", help="Open it in the browser")] = False,
    pdf: Annotated[bool, typer.Option("--pdf", help="PDF instead of HTML (needs WeasyPrint)")] = (
        False
    ),
) -> None:
    """Export an HTML (or PDF) report of the active assessment."""
    from pentrace import reporting

    with db() as (settings, s):
        a = _require(s, None, settings)
        ext = "pdf" if pdf else "html"
        path = out or settings.home / "reports" / f"{a.code}-report.{ext}"
        if pdf:
            try:
                data = reporting.pdf_bytes(s, a)
            except reporting.PdfUnavailable as e:
                console.print(f"[#ff6b6b]{e}[/]")
                raise typer.Exit(1) from e
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        else:
            reporting.html_report(s, a, path)
        svc.audit(s, "report.export", assessment_id=a.id, target=str(path), decision=ext)
        s.commit()
    console.print(f"Report: {path}")
    if open_:
        webbrowser.open(path.resolve().as_uri())


ai_app = typer.Typer(
    help="AI review help (opt-in): sends redacted evidence to Anthropic. Never changes status."
)
app.add_typer(ai_app, name="ai")


def _ai_send(s: Session, settings: Settings, req: Any, preview: bool, yes: bool) -> None:
    from pentrace import ai

    for n in req.notes:
        console.print(f"[#fb923c]{n}[/]")
    if preview:
        console.out(req.prompt, highlight=False)
        console.print(f"[dim]{len(req.prompt)} characters - nothing was sent.[/]")
        return
    if req.refs and not yes:
        console.print(
            f"This sends {len(req.prompt)} characters of [bold]redacted[/] finding data and "
            f"evidence ({', '.join(sorted(req.refs))}) to Anthropic, model {settings.ai_model}. "
            "See exactly what with --preview."
        )
        if not typer.confirm("Send it?", default=False):
            raise typer.Exit(1)
    try:
        with console.status("Asking the AI..."):
            result = ai.ask(s, req, settings.ai_model)
    except ai.AIError as e:
        console.print(f"[#ff6b6b]{e}[/]")
        raise typer.Exit(1) from e
    console.print(render.ai_view(result, ai.problems(result, req.refs), f"AI - {req.target}"))


@ai_app.command("explain")
def ai_explain(
    ref: str,
    preview: Annotated[bool, typer.Option(help="Print what would be sent; send nothing")] = False,
    yes: Annotated[bool, typer.Option("--yes", help="Do not ask before sending")] = False,
) -> None:
    """Explain a finding from its evidence, with false-positive hints and manual checks."""
    from pentrace import ai

    with db() as (settings, s):
        _ai_send(s, settings, ai.explain_request(_finding(s, ref)), preview, yes)


@ai_app.command("summary")
def ai_summary(
    preview: Annotated[bool, typer.Option(help="Print what would be sent; send nothing")] = False,
    yes: Annotated[bool, typer.Option("--yes", help="Do not ask before sending")] = False,
) -> None:
    """Executive summary of the active assessment, citing finding and evidence IDs."""
    from pentrace import ai

    with db() as (settings, s):
        _ai_send(s, settings, ai.summary_request(s, _require(s, None, settings)), preview, yes)


@app.command()
def mode(
    new: Annotated[str | None, typer.Argument(help="learning or expert")] = None,
) -> None:
    """Show or set the mode: learning (explains every step) or expert (custom arguments)."""
    settings = get_settings()
    if new is None:
        console.print(f"Mode: [bold]{settings.mode}[/]")
        return
    if new not in ("learning", "expert"):
        console.print("[#ff6b6b]Mode must be 'learning' or 'expert'.[/]")
        raise typer.Exit(1)
    save_mode(settings, new)  # type: ignore[arg-type]
    console.print(f"Mode set to [bold]{new}[/]. Safety checks are identical in both modes.")


@assessment_app.command("new")
def assessment_new(
    name: Annotated[str, typer.Option(prompt="Assessment name")],
    organization: Annotated[str, typer.Option(prompt="Authorized organization or lab")],
    authorized_by: Annotated[str, typer.Option(prompt="Authorized by (name)")],
    target: Annotated[
        list[str] | None,
        typer.Option("--target", "-t", help="IP, CIDR, domain, *.domain or URL (repeatable)"),
    ] = None,
    description: str = "",
    ports: Annotated[str, typer.Option(help="Allowed ports, e.g. 22,80,8000-8100")] = "",
    days: Annotated[int, typer.Option(help="Validity in days")] = 30,
    intrusive: Annotated[bool, typer.Option(help="Permit intrusive tests")] = False,
    lab: Annotated[bool, typer.Option(help="Every target is an isolated lab you own")] = False,
) -> None:
    """Create an authorized assessment and make it active."""
    if not target:
        raw = typer.prompt("Targets (comma separated)")
        target = [t.strip() for t in raw.split(",") if t.strip()]
    if intrusive and not typer.confirm(
        "Intrusive tests can disrupt services. Do you have written permission for them?"
    ):
        intrusive = False
    if lab and not typer.confirm(
        "Mark as an isolated LAB? Only for systems you own that hold no real data "
        "(this allows SQLMap)."
    ):
        lab = False
    try:
        data = svc.AssessmentIn(
            name=name,
            description=description,
            organization=organization,
            authorized_by=authorized_by,
            targets=target,
            allowed_ports=ports,
            valid_days=days,
            intrusive_allowed=intrusive,
            is_lab=lab,
        )
    except ValidationError as e:
        console.print(f"[#ff6b6b]Invalid assessment:[/]\n{render.validation_errors(e)}")
        raise typer.Exit(1) from e
    with db() as (settings, s):
        try:
            a = svc.create(s, data)
        except ValueError as e:
            console.print(f"[#ff6b6b]{e}[/]")
            raise typer.Exit(1) from e
        svc.set_active(settings, a)
        console.print(render.assessment_panel(a))
        console.print(f"[#4ade80]Saved and set as active assessment ({a.code}).[/]")
        if settings.mode == "learning":
            console.print(
                "[dim]Next: verify a target with [bold]pentrace check <target>[/]. "
                "Every check is recorded in [bold]pentrace audit[/].[/]"
            )


@assessment_app.command("list")
def assessment_list() -> None:
    """List assessments (* = active)."""
    with db() as (settings, s):
        active = svc.get_active(s, settings)
        console.print(render.assessments_table(svc.list_all(s), active.id if active else None))


@assessment_app.command("show")
def assessment_show(ref: Annotated[str | None, typer.Argument(help="ID or name")] = None) -> None:
    """Show an assessment (default: the active one)."""
    with db() as (settings, s):
        console.print(render.assessment_panel(_require(s, ref, settings)))


@assessment_app.command("use")
def assessment_use(ref: str) -> None:
    """Set the active assessment."""
    with db() as (settings, s):
        a = _require(s, ref, settings)
        svc.set_active(settings, a)
        console.print(f"Active assessment: [bold]{a.code}[/] {a.name}")


@assessment_app.command("close")
def assessment_close(ref: str) -> None:
    """Close an assessment. Nothing can run against a closed assessment."""
    with db() as (settings, s):
        a = _require(s, ref, settings)
        if typer.confirm(f"Close {a.code} {a.name}?"):
            svc.close(s, a)
            console.print(f"{a.code} closed.")
