"""Rich renderables shared by the CLI and the TUI."""

import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from rich.console import Group, RenderableType
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from pentrace.core import commands
from pentrace.core.commands import Built, Parsed
from pentrace.core.findings import IngestResult
from pentrace.core.platform import OSInfo, ToolStatus, install_hint
from pentrace.core.scope import Decision
from pentrace.db import Assessment, Asset, AuditLog, Evidence, Finding, Job, Service, utcnow
from pentrace.tools import Arg, Plugin


def assessment_panel(a: Assessment) -> RenderableType:
    info = Table.grid(padding=(0, 2))
    info.add_column(style="bold cyan")
    info.add_column()
    info.add_row("ID", a.code)
    info.add_row("Name", a.name)
    if a.description:
        info.add_row("Description", a.description)
    info.add_row("Organization", a.organization)
    info.add_row("Authorized by", a.authorized_by)
    info.add_row("Valid", f"{a.valid_from:%Y-%m-%d} -> {a.valid_until:%Y-%m-%d}")
    info.add_row("Status", a.status)
    info.add_row("Categories", a.categories)
    info.add_row("Allowed ports", a.allowed_ports or "any")
    info.add_row(
        "Intrusive",
        "[#ff6b6b]allowed[/]" if a.intrusive_allowed else "[#4ade80]no (passive only)[/]",
    )
    info.add_row(
        "Isolated lab",
        "[#facc15]yes (SQLMap allowed)[/]" if a.is_lab else "no",
    )
    info.add_row("Limits", f"{a.rate_limit} req/s, {a.max_concurrency} concurrent jobs")

    scope = Table("Kind", "Scope entry", title="Scope", title_justify="left", expand=True)
    for t in a.targets:
        scope.add_row(t.kind, t.value)
    return Panel(Group(info, "", scope), title=f"Assessment {a.code}", border_style="cyan")


def assessments_table(items: list[Assessment], active_id: int | None) -> Table:
    t = Table("", "ID", "Name", "Organization", "Targets", "Valid until", "Status")
    for a in items:
        t.add_row(
            "*" if a.id == active_id else "",
            a.code,
            a.name,
            a.organization,
            str(len(a.targets)),
            f"{a.valid_until:%Y-%m-%d}",
            a.status,
        )
    return t


def tools_table(statuses: list[ToolStatus], os_info: OSInfo) -> Table:
    t = Table("Tool", "Category", "Status", "Version / install hint")
    for st in statuses:
        if st.installed:
            t.add_row(st.spec.name, st.spec.category, "[#4ade80]installed[/]", st.version or "?")
        elif st.broken:
            t.add_row(
                st.spec.name, st.spec.category, "[#facc15]not working[/]", st.version or st.path
            )
        else:
            t.add_row(
                st.spec.name,
                st.spec.category,
                "[#ff6b6b]missing[/]",
                f"[dim]{install_hint(st.spec)}[/]",
            )
    return t


def audit_table(rows: list[AuditLog]) -> Table:
    t = Table("#", "Time (UTC)", "Actor", "Action", "Assessment", "Target", "Decision")
    for r in rows:
        colour = {"allowed": "#4ade80", "blocked": "#ff6b6b"}.get(r.decision, "")
        t.add_row(
            str(r.id),
            f"{r.ts:%Y-%m-%d %H:%M:%S}",
            r.actor,
            r.action,
            f"A-{r.assessment_id:04d}" if r.assessment_id else "",
            r.target,
            f"[{colour}]{r.decision}[/]" if colour else r.decision,
        )
    return t


# Explicit colours: basic ANSI red/yellow render too dark in Textual's themes.
RED, GREEN, YELLOW = "#ff6b6b", "#4ade80", "#facc15"

IMPACT_STYLE = {
    "passive": "#4ade80",
    "low": "#4ade80",
    "moderate": "#facc15",
    "intrusive": "#ff6b6b",
    "forbidden": "bold #ff6b6b",
}


def impact(level: str) -> Text:
    return Text(level, style=IMPACT_STYLE.get(level, ""))


def _arg_notes(a: Arg) -> str:
    notes = []
    if a.privileged:
        notes.append("needs root (Kali's Nmap: no)")
    if a.managed:
        notes.append("set by PENTRACE")
    if a.impact == "forbidden":
        notes.append("blocked")
    return ", ".join(notes)


def tool_line(st: ToolStatus, os_info: OSInfo) -> Text:
    p = st.spec
    if st.installed:
        t = Text.assemble(("installed ", "#4ade80"), st.version or "", (f"  {st.path}", "dim"))
        major = (st.version or "").split(".")[0]
        if p.doc_version and st.version and major != p.doc_version.split(".")[0]:
            t.append(
                f"\nDocumented for {p.doc_version}; options may differ - see "
                f"'pentrace manual {p.name} --live'",
                "#facc15",
            )
        return t
    if st.broken:
        return Text.assemble(("not working ", "#facc15"), st.version or "")
    return Text.assemble(("not installed ", "#ff6b6b"), install_hint(p))


def manual_view(st: ToolStatus, os_info: OSInfo) -> RenderableType:
    p = st.spec
    m = p.manual
    if m is None:
        return Text(f"{p.display} has no manual.")
    head = Table.grid(padding=(0, 2))
    head.add_column(style="bold cyan")
    head.add_column()
    head.add_row("Tool", f"{p.display} - {p.description}")
    head.add_row("Status", tool_line(st, os_info))
    head.add_row("Documented for", p.doc_version or "-")
    head.add_row("Syntax", Text(m.syntax, style="bold"))

    parts: list[RenderableType] = [head]

    def section(title: str, body: RenderableType | str) -> None:
        parts.extend(["", Text(title.upper(), style="bold magenta"), body])

    section("Overview", m.overview)
    section("Purpose in an assessment", m.purpose)
    if m.install:
        section("Install (Kali)", m.install)
    if p.profiles:
        prof = Table("Profile", "What it does", "Impact", box=None, padding=(0, 2))
        for pr in p.profiles:
            prof.add_row(pr.id, f"{pr.title} - {pr.description}", _profile_impact(p, pr.id))
        section("PENTRACE profiles (pentrace preview " + p.name + " <profile>)", prof)
    if p.args or p.positional:
        args = Table("Argument", "Meaning", "Impact", "Notes", box=None, padding=(0, 2))
        for a in ([p.positional] if p.positional else []) + p.args:
            label = a.label + (f" {a.metavar}" if a.metavar and a.value != "target" else "")
            args.add_row(label, a.summary, impact(a.impact), _arg_notes(a))
        section("Arguments", args)
    if m.examples:
        ex = Table.grid(padding=(0, 2))
        for e in m.examples:
            ex.add_row(Text(e.cmd, style="bold"), e.note)
        section("Examples", ex)
    if m.output:
        section("Expected output", m.output)
    if m.interpretation:
        section("Interpreting results", m.interpretation)
    if m.troubleshooting:
        section("Troubleshooting", "\n".join(f"- {t}" for t in m.troubleshooting))
    if m.security:
        section("Security impact", m.security)
    if m.related:
        section("Related tools", ", ".join(m.related))
    section(
        "Sources",
        Text(
            "\n".join(m.references)
            + "\nThis manual is PENTRACE metadata written from the official documentation above"
            " - not generated by AI. Unknown options are reported as unknown.",
        ),
    )
    return Panel(Group(*parts), title=f"MANUAL: {p.display}", border_style="cyan")


def _profile_impact(p: Plugin, pid: str) -> Text:
    pr = p.profile(pid)
    if pr is None:
        return Text("")
    sample = {
        "target": "127.0.0.1",
        "url": "http://127.0.0.1/FUZZ",
        "rate": "10",
        "wordlist": "w.txt",
        "pcap": "c.pcap",
        "ports": "80",
    }
    try:
        built = commands.build(p, pid, sample, output=Path("out"))
    except commands.CommandError:
        return Text("?")
    return impact(built.parsed.impact)


def arg_view(p: Plugin, a: Arg) -> RenderableType:
    g = Table.grid(padding=(0, 2))
    g.add_column(style="bold cyan")
    g.add_column()
    g.add_row("Option", a.label + (f" {a.metavar}" if a.metavar else ""))
    g.add_row("Meaning", a.summary)
    if a.detail:
        g.add_row("Details", a.detail)
    if a.value != "none":
        extra = f" ({', '.join(a.choices)})" if a.choices else ""
        rng = f" range {a.min:g}-{a.max:g}" if a.min is not None and a.max is not None else ""
        g.add_row("Takes", f"{a.value}{extra}{rng}")
    g.add_row("Impact", impact(a.impact))
    if notes := _arg_notes(a):
        g.add_row("Notes", notes)
    if a.blocked_values:
        g.add_row("Blocked values", ", ".join(a.blocked_values))
    if a.intrusive_values:
        g.add_row("Intrusive values", ", ".join(a.intrusive_values))
    g.add_row("Source", a.source)
    return Panel(g, title=f"{p.display} {a.flags[0]}", border_style="cyan")


def _items_table(parsed: Parsed, detailed: bool) -> Table:
    t = Table("Argument", "Meaning", "Impact", "Check", box=None, padding=(0, 2), expand=True)
    for it in parsed.items:
        if it.arg:
            meaning = Text(it.arg.summary)
            if detailed and it.arg.detail:
                meaning.append("\n" + it.arg.detail, style="dim")
        else:
            meaning = Text("-")
        if it.errors:
            check = Text("\n".join(it.errors), style="#ff6b6b")
        elif it.warnings:
            check = Text("\n".join(it.warnings), style="#facc15")
        else:
            check = Text("ok", style="#4ade80")
        label = it.text
        if it.arg and it.arg.managed and it.value and len(it.tokens) == 2:
            label = f"{it.tokens[0]} <evidence>/{Path(it.value).name}"
        t.add_row(Text(label, style="bold"), meaning, impact(it.impact), check)
    return t


def _scope_rows(g: Table, decisions: dict[str, Decision] | None) -> None:
    if decisions is None:
        g.add_row("Scope", Text("no active assessment - targets not checked", style="#facc15"))
        return
    for target, d in decisions.items():
        g.add_row(
            "Scope",
            Text.assemble(
                (
                    "IN SCOPE " if d.allowed else "BLOCKED ",
                    "#4ade80" if d.allowed else "bold #ff6b6b",
                ),
                f"{target} - {d.reason}",
            ),
        )


def _summary(g: Table, parsed: Parsed, st: ToolStatus, os_info: OSInfo) -> None:
    g.add_row("Tool", Text.assemble(f"{parsed.plugin.display}  ", tool_line(st, os_info)))
    g.add_row("Impact", impact(parsed.impact))
    if parsed.privileged:
        g.add_row(
            "Privileges",
            Text(
                "raw packets: needs root, except Kali's Nmap (works as a normal user)",
                style="#facc15",
            ),
        )


def explanation_view(
    parsed: Parsed, st: ToolStatus, os_info: OSInfo, decisions: dict[str, Decision] | None
) -> RenderableType:
    g = Table.grid(padding=(0, 2))
    g.add_column(style="bold cyan")
    g.add_column()
    _summary(g, parsed, st, os_info)
    _scope_rows(g, decisions)
    for n in parsed.notes:
        g.add_row("Note", n)
    verdict = (
        Text(
            f"{len(parsed.errors)} problem(s) - PENTRACE would not run this command", "bold #ff6b6b"
        )
        if parsed.errors
        else Text("All arguments are documented and valid", "#4ade80")
    )
    g.add_row("Result", verdict)
    return Panel(
        Group(g, "", _items_table(parsed, detailed=True)),
        title="COMMAND EXPLANATION",
        border_style="cyan",
    )


def preview_view(
    built: Built,
    st: ToolStatus,
    os_info: OSInfo,
    decisions: dict[str, Decision] | None,
    auth_error: str | None,
    mode: str,
) -> RenderableType:
    parsed = built.parsed
    g = Table.grid(padding=(0, 2))
    g.add_column(style="bold cyan")
    g.add_column()
    _summary(g, parsed, st, os_info)
    g.add_row("Profile", f"{built.profile.id} - {built.profile.description}")
    g.add_row("Command", Text(commands.display(built.argv), style="bold"))
    _scope_rows(g, decisions)
    if auth_error:
        g.add_row("Authorization", Text(auth_error, style="bold #ff6b6b"))
    ok = not auth_error and decisions is not None and all(d.allowed for d in decisions.values())
    checks = [
        ("Argument validation", True),
        ("Scope validation", ok),
        ("Tool detection", st.installed),
    ]
    g.add_row(
        "Checks",
        Text.assemble(
            *[
                (
                    f"{name}: {'passed' if passed else 'FAILED'}   ",
                    "#4ade80" if passed else "#ff6b6b",
                )
                for name, passed in checks
            ]
        ),
    )
    parts: list[RenderableType] = [g, "", _items_table(parsed, detailed=mode == "learning")]
    if mode == "learning" and built.profile.next:
        parts += ["", Text(f"Next step: {built.profile.next}", style="cyan")]
    parts += [
        "",
        Text(
            "Preview only - nothing was run. To run it: pentrace scan <tool> <profile> ...",
            style="dim",
        ),
    ]
    return Panel(Group(*parts), title=f"COMMAND PREVIEW  \\[{mode} mode]", border_style="cyan")


def validation_errors(e: ValidationError) -> str:
    lines = []
    for err in e.errors():
        field = ".".join(str(p) for p in err["loc"]) or "input"
        lines.append(f"{field}: {err['msg'].removeprefix('Value error, ')}")
    return "\n".join(lines)


# --- M3: jobs, assets, findings, evidence -----------------------------------------------------

SEVERITY_STYLE = {
    "critical": "bold white on #b91c1c",
    "high": "bold #ff6b6b",
    "medium": "bold #fb923c",
    "low": "bold #facc15",
    "info": "#60a5fa",
}
JOB_STYLE = {
    "queued": "dim",
    "running": "bold #60a5fa",
    "cancelling": "#fb923c",
    "completed": "#4ade80",
    "failed": "#ff6b6b",
    "cancelled": "#fb923c",
    "timeout": "#ff6b6b",
    "interrupted": "#fb923c",
}


def severity(level: str) -> Text:
    return Text(level.upper(), style=SEVERITY_STYLE.get(level, ""))


def job_status(status: str) -> Text:
    return Text(status, style=JOB_STYLE.get(status, ""))


def _duration(job: Job) -> str:
    if job.started_at is None:
        return "-"
    end = (job.finished_at or utcnow()).replace(tzinfo=None)  # SQLite returns naive UTC
    secs = int((end - job.started_at.replace(tzinfo=None)).total_seconds())
    return f"{secs // 60}m{secs % 60:02d}s" if secs >= 60 else f"{secs}s"


def jobs_table(items: list[Job]) -> Table:
    t = Table("Job", "Tool", "Profile", "Status", "Started", "Took", "Exit", title="Jobs")
    for j in items:
        t.add_row(
            j.code,
            j.tool,
            j.profile,
            job_status(j.status),
            f"{j.started_at:%Y-%m-%d %H:%M}" if j.started_at else "-",
            _duration(j),
            "" if j.exit_code is None else str(j.exit_code),
        )
    return t


def job_panel(job: Job) -> RenderableType:
    g = Table.grid(padding=(0, 2))
    g.add_column(style="bold cyan")
    g.add_column(overflow="fold")  # show full paths/commands, never "…"
    g.add_row("Job", job.code)
    g.add_row("Tool", f"{job.tool} {job.tool_version}".strip())
    g.add_row("Profile", job.profile)
    g.add_row("Status", job_status(job.status))
    g.add_row("Impact", impact(job.impact))
    g.add_row("Command", Text(commands.display(json.loads(job.argv))))
    g.add_row("Targets", ", ".join(json.loads(job.targets or "[]")))
    g.add_row("Duration", _duration(job))
    if job.exit_code is not None:
        g.add_row("Exit code", str(job.exit_code))
    if job.error:
        g.add_row("Error", Text(job.error, style="#ff6b6b"))
    g.add_row("Workdir", job.workdir)
    ev = Table("Evidence", "Kind", "Size", "SHA-256", box=None)
    for e in job.evidence:
        ev.add_row(e.code, e.kind, f"{e.size:,} B", e.sha256[:16] + "…")
    return Group(Panel(g, title=f"{job.code} {job.tool}", expand=False), ev)


def assets_table(items: list[Asset]) -> Table:
    t = Table("Asset", "Hostname", "Port", "Service", "Software", title="Assets and services")
    for a in items:
        svcs: list[Service | None] = [*sorted(a.services, key=lambda x: (x.protocol, x.port))]
        svcs = svcs or [None]
        for i, sv in enumerate(svcs):
            t.add_row(
                a.address if i == 0 else "",
                a.hostname if i == 0 else "",
                f"{sv.port}/{sv.protocol}" if sv else "-",
                sv.name if sv else "",
                sv.label if sv else "",
            )
    return t


def findings_table(items: list[Finding]) -> Table:
    t = Table("ID", "Severity", "Title", "Where", "Status", "Seen", title="Findings")
    for f in items:
        where = f"{f.ip}:{f.port}/{f.protocol}" if f.port else (f.url or f.ip)
        t.add_row(f.code, severity(f.severity), f.title, where, f.status, str(f.seen_count))
    return t


def finding_panel(f: Finding) -> RenderableType:
    g = Table.grid(padding=(0, 2))
    g.add_column(style="bold cyan")
    g.add_column()
    g.add_row("Severity", severity(f.severity))
    g.add_row("Status", f.status)
    g.add_row("Confidence", f.confidence)
    g.add_row("Category", f.category)
    if f.port:
        g.add_row("Where", f"{f.ip}:{f.port}/{f.protocol}")
    for label, value in (
        ("URL", f.url),
        ("CWE", f.cwe),
        ("CVE", f.cve),
        ("Tool", f.tool),
        ("Description", f.description),
        ("Reproduce", f.reproduction),
        ("Remediation", f.remediation),
        ("References", f.references),
    ):
        if value:
            g.add_row(label, value)
    g.add_row(
        "Seen",
        f"{f.seen_count}x · first {f.detected_at:%Y-%m-%d %H:%M} · "
        f"last {f.last_seen:%Y-%m-%d %H:%M}",
    )
    for e in f.evidence:
        g.add_row("Evidence", f"{e.code} {e.kind} sha256:{e.sha256[:16]}…")
    return Panel(g, title=f"{f.code} {f.title}", expand=False)


def evidence_table(items: list[Evidence], bad: set[int] | None = None) -> Table:
    t = Table("ID", "Job", "Kind", "Size", "SHA-256", "Path", title="Evidence")
    if bad is not None:
        t.add_column("Integrity")
    for e in items:
        row: list[RenderableType] = [
            e.code,
            f"J-{e.job_id:04d}" if e.job_id else "-",
            e.kind,
            f"{e.size:,} B",
            e.sha256[:16] + "…",
            e.path,
        ]
        if bad is not None:
            row.append(
                Text("MODIFIED/MISSING", "bold #ff6b6b") if e.id in bad else Text("ok", "#4ade80")
            )
        t.add_row(*row)
    return t


def live_scan(
    title: str,
    percent: float | None,
    remaining: str | None,
    lines: list[str],
    discovered: list[str],
    elapsed: float,
) -> RenderableType:
    width = 40
    if percent is None:
        bar = Text("working… (progress appears when the tool reports it)", style="dim")
    else:
        filled = int(width * percent / 100)
        bar = Text("█" * filled, "#4ade80") + Text("░" * (width - filled), "dim")
        bar += Text(f" {percent:5.1f}%" + (f" · {remaining} left" if remaining else ""))
    head = Text(f"{title} · {int(elapsed)}s · Ctrl+C to stop", style="bold")
    found = Text("Found: " + (", ".join(discovered) if discovered else "nothing yet"), "#4ade80")
    out = Text("\n".join(lines[-12:]) or "…", style="dim")
    return Panel(Group(head, bar, found, Text(""), out), title="LIVE", border_style="#60a5fa")


def found_item(kind: str, data: dict[str, Any]) -> tuple[str, str] | None:
    """(what, where) for a live job.discovered / job.finding event."""
    if kind == "job.discovered":
        return f"open {data['port']}/{data['protocol']}", str(data["address"])
    if kind == "job.found":
        return str(data["what"]), str(data["where"])
    if kind == "job.finding":
        return f"{data['severity'].upper()} {data['name']}", str(data["where"])
    return None


def ingest_summary(r: IngestResult) -> str:
    parts = [f"{r.hosts} host(s)"]
    if r.services:
        parts.append(f"{r.services} open service(s)")
    parts += [f"{r.new_findings} new finding(s)", f"{r.seen_again} seen again"]
    if r.out_of_scope:
        parts.append(f"{r.out_of_scope} result(s) outside scope skipped")
    return ", ".join(parts)


def ai_view(r: Any, issues: list[str], title: str) -> RenderableType:
    """An AI answer (ai.Explanation / ai.Summary): each statement with the IDs it cites."""
    out: list[RenderableType] = [Text(f"Verdict: {r.verdict}", style="bold")]
    sections = (
        ("Explanation", getattr(r, "explanation", None)),
        ("Possible false positive", getattr(r, "false_positive_hints", None)),
        ("Summary", getattr(r, "overview", None)),
        ("Top risks", getattr(r, "top_risks", None)),
    )
    for name, claims in sections:
        if claims:
            out.append(Text(f"\n{name}", style="bold cyan"))
            for c in claims:
                out.append(Text.assemble("• ", c.text, (f"  [{', '.join(c.refs)}]", "dim")))
    for name, lines in (
        ("Manual checks", getattr(r, "manual_checks", None)),
        ("Caveats", getattr(r, "caveats", None)),
    ):
        if lines:
            out.append(Text(f"\n{name}", style="bold cyan"))
            out += [Text(f"• {ln}") for ln in lines]
    if issues:
        out.append(Text("\nCitation problems - treat these statements with care:", "bold #fb923c"))
        out += [Text(f"• {i}", "#fb923c") for i in issues]
    out.append(Text("\nAI output is advice. It never changes a finding's status.", "dim"))
    return Panel(Group(*out), title=title, expand=False)
