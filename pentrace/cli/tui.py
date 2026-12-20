"""Full-screen terminal UI (Textual). Opened by running `pentrace` with no arguments.

Menu entries for features that are not built yet are shown disabled with the milestone that
delivers them - nothing pretends to work.
"""

import webbrowser
from dataclasses import dataclass
from typing import cast

from pydantic import ValidationError
from rich.console import RenderableType
from rich.text import Text
from sqlalchemy import select
from textual import events, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen, Screen
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    OptionList,
    ProgressBar,
    RichLog,
    Static,
    Switch,
)
from textual.widgets.option_list import Option

from pentrace import tools as plugins
from pentrace.cli import render
from pentrace.config import Settings, get_settings, save_mode
from pentrace.core import assessments as svc
from pentrace.core import commands, findings, intel, jobs
from pentrace.core import platform as plat
from pentrace.db import Evidence, Finding, Job, make_session_factory


@dataclass(frozen=True)
class Item:
    key: str
    label: str
    help: str
    milestone: str = ""  # non-empty = not built yet, shown disabled


class MenuScreen(Screen[None]):
    """Numbered menu: arrows + Enter, or press the number. Shows help for the highlighted item."""

    TITLE_TEXT = ""
    ITEMS: tuple[Item, ...] = ()
    BINDINGS = [("escape", "back", "Back")]

    def compose(self) -> ComposeResult:
        yield Header()
        with Vertical(id="menu"):
            yield Label(self.TITLE_TEXT, id="menu-title")
            options = []
            for it in self.ITEMS:
                label = f"[{it.key}] {it.label}"
                if it.milestone:
                    label += f"  ({it.milestone})"
                options.append(Option(label, id=it.key, disabled=bool(it.milestone)))
            yield OptionList(*options)
            yield Static(id="menu-help")
        yield Footer()

    def on_option_list_option_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        it = next(i for i in self.ITEMS if i.key == event.option.id)
        note = f"\n\nComing in {it.milestone}." if it.milestone else ""
        if self.app_.settings.mode == "learning" or note:
            self.query_one("#menu-help", Static).update(it.help + note)

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        self.choose(str(event.option.id))

    def on_key(self, event: events.Key) -> None:
        it = next((i for i in self.ITEMS if i.key == event.character), None)
        if it and not it.milestone:
            event.stop()
            self.choose(it.key)

    def choose(self, key: str) -> None:
        raise NotImplementedError

    def action_back(self) -> None:
        self.app.pop_screen()

    @property
    def app_(self) -> "PentraceApp":
        return cast("PentraceApp", self.app)


class HomeScreen(MenuScreen):
    TITLE_TEXT = "MAIN MENU"
    BINDINGS = [("escape", "app.quit", "Exit")]
    ITEMS = (
        Item(
            "1",
            "Network Penetration Testing",
            "Host discovery, port and service scanning, traffic analysis and network "
            "vulnerability assessment (Nmap, TShark, OpenVAS, Nuclei).",
        ),
        Item(
            "2",
            "Web Application Penetration Testing",
            "Fingerprinting, endpoint discovery, ZAP scanning and Burp integration "
            "against in-scope web applications.",
        ),
        Item(
            "3",
            "Tool Manuals & Command Intelligence",
            "Built-in manuals for every supported tool, and argument-by-argument explanations "
            "of any command - sourced from official documentation, never invented.",
        ),
        Item(
            "4",
            "Assessment Management",
            "Create assessments, define authorized scope, pick the active assessment and "
            "check targets against scope.",
        ),
        Item(
            "5",
            "Findings",
            "De-duplicated findings from every tool. Scanner results start as 'new' until "
            "you review them (c confirm, f false positive, r under review). "
            "AI explanation (opt-in, redacted): pentrace ai explain F-0001.",
        ),
        Item(
            "6",
            "Evidence",
            "Raw tool output with SHA-256 hashes, linked to findings. Press v to verify "
            "nothing was modified.",
        ),
        Item(
            "7",
            "Burp Suite Integration",
            "Import a Burp XML issue export: pentrace import burp issues.xml. Or run "
            "pentrace api and send selected issues from Burp with the PENTRACE extension "
            "(extensions/burp). Issues outside scope are skipped.",
        ),
        Item(
            "8",
            "Reports",
            "Export the active assessment as an HTML report and open it in your browser. "
            "PDF: pentrace report --pdf. Live web dashboard: pentrace dashboard. "
            "AI executive summary (opt-in, redacted): pentrace ai summary.",
        ),
        Item(
            "9",
            "Settings & Tools",
            "Data location, mode, operating system and which security tools are installed.",
        ),
        Item("0", "Exit", "Leave PENTRACE."),
    )

    def choose(self, key: str) -> None:
        screens: dict[str, type[Screen[None]]] = {
            "1": NetworkScreen,
            "2": WebScreen,
            "3": ManualsScreen,
            "4": AssessmentsScreen,
            "5": FindingsScreen,
            "6": EvidenceScreen,
            "9": SettingsScreen,
        }
        if key == "0":
            self.app.exit()
        elif key == "7":
            self.notify(BURP_HELP, timeout=12)
        elif key == "8":
            self.app_.export_report()
        elif key in screens:
            self.app.push_screen(screens[key]())


class NetworkScreen(MenuScreen):
    TITLE_TEXT = "NETWORK PENETRATION TESTING"
    ITEMS = (
        Item(
            "1",
            "Assessment Scope",
            "Create an authorized assessment: which IPs, ranges and ports you may test, "
            "for how long, and whether intrusive tests are allowed. Required before any scan.",
        ),
        Item("2", "Host Discovery", "Find live hosts in scope (Nmap ping scan, no ports)."),
        Item(
            "3",
            "Port Scanning",
            "The 100 most common TCP ports with a connect scan (no admin rights needed).",
        ),
        Item("4", "Service Detection", "Identify software and versions on chosen ports (-sV)."),
        Item(
            "5",
            "OS Detection",
            "Fingerprint the operating system (Kali's Nmap runs it as a normal user).",
        ),
        Item(
            "6",
            "Network Traffic Analysis",
            "Analyse a capture file (PCAP) with TShark for cleartext logins: FTP, HTTP Basic, "
            "POP3, IMAP, SMTP. Offline - no traffic is sent. Live capture is not supported.",
        ),
        Item(
            "7",
            "Vulnerability Assessment",
            "Nuclei safe checks (intrusive/dos/fuzz excluded, rate-limited, no out-of-band "
            "servers). Import OpenVAS reports with: pentrace import openvas report.xml",
        ),
        Item("8", "Network Findings", "Findings from network tools."),
        Item("9", "Reports", "Export the HTML report and open it."),
        Item("0", "Back", "Return to the main menu."),
    )
    PROFILES = {
        "2": ("nmap", "discovery"),
        "3": ("nmap", "quick"),
        "4": ("nmap", "services"),
        "5": ("nmap", "os"),
        "6": ("tshark", "cleartext"),
        "7": ("nuclei", "safe"),
    }

    def choose(self, key: str) -> None:
        if key == "1":
            self.app.push_screen(CreateAssessmentScreen())
        elif key in self.PROFILES:
            self.app.push_screen(ScanScreen(*self.PROFILES[key]))
        elif key == "8":
            self.app.push_screen(FindingsScreen(tool="nmap"))
        elif key == "9":
            self.app_.export_report()
        elif key == "0":
            self.action_back()


class WebScreen(MenuScreen):
    TITLE_TEXT = "WEB APPLICATION PENETRATION TESTING"
    ITEMS = (
        Item(
            "1",
            "Create Assessment",
            "Create an authorized assessment with the domains/URLs you may test.",
        ),
        Item(
            "2",
            "Technology Fingerprinting",
            "WhatWeb, one request per URL (aggression 1): server, frameworks, versions.",
        ),
        Item(
            "3",
            "Endpoint Discovery",
            "FFUF directory/file discovery from a wordlist, rate-limited to the assessment's "
            "limit. The URL must contain FUZZ, e.g. http://host/FUZZ",
        ),
        Item(
            "4",
            "HTTP Security Analysis",
            "Built-in check: security headers, cookie flags, HTTPS/HSTS, TLS version. "
            "Redirects are followed only inside scope; cookie values are never stored.",
        ),
        Item(
            "5",
            "OWASP ZAP Integration",
            "Spider + passive scan of one site, limited to its origin. Active scan (intrusive): "
            "pentrace scan zap full -u ...  Import reports: pentrace import zap r.json",
        ),
        Item(
            "6",
            "Burp Suite Integration",
            "Import a Burp XML issue export: pentrace import burp issues.xml. Or run "
            "pentrace api and send selected issues from Burp with the PENTRACE extension "
            "(extensions/burp). Issues outside scope are skipped.",
        ),
        Item(
            "7",
            "Vulnerability Assessment",
            "Nuclei safe checks (intrusive/dos/fuzz excluded, rate-limited, no out-of-band "
            "servers).",
        ),
        Item("8", "Findings", "All findings of the active assessment."),
        Item("9", "Reports", "Export the HTML report and open it."),
        Item("0", "Back", "Return to the main menu."),
    )

    PROFILES = {
        "2": ("whatweb", "passive"),
        "3": ("ffuf", "dirs"),
        "4": ("httpsec", "check"),
        "5": ("zap", "baseline"),
        "7": ("nuclei", "safe"),
    }

    def choose(self, key: str) -> None:
        if key == "1":
            self.app.push_screen(CreateAssessmentScreen())
        elif key in self.PROFILES:
            self.app.push_screen(ScanScreen(*self.PROFILES[key]))
        elif key == "6":
            self.notify(BURP_HELP, timeout=12)
        elif key == "8":
            self.app.push_screen(FindingsScreen())
        elif key == "9":
            self.app_.export_report()
        elif key == "0":
            self.action_back()


BURP_HELP = (
    "Burp: export issues as XML and run 'pentrace import burp file.xml', or run "
    "'pentrace api' in a terminal and use Send to PENTRACE in Burp (extensions/burp)."
)

FORM_HELP = (
    "Only add targets you have written permission to test. Targets: comma-separated IPs, "
    "CIDR ranges (max /16), domains, *.domains or http(s) URLs. Hostnames are resolved and "
    "every resolved IP must be in scope before anything runs."
)


class CreateAssessmentScreen(Screen[None]):
    BINDINGS = [("escape", "app.pop_screen", "Back"), ("ctrl+s", "save", "Save")]

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="form"):
            yield Label("CREATE ASSESSMENT", id="menu-title")
            yield Static(FORM_HELP, classes="help")
            for fid, label, placeholder in (
                ("name", "Assessment name *", "Local Security Lab"),
                ("description", "Description", "What is being tested and why"),
                ("organization", "Authorized organization or lab *", "Home lab"),
                ("authorized_by", "Authorized by *", "Name of the person who approved testing"),
                ("targets", "Targets *", "127.0.0.1, 172.20.0.0/24, juice.lab"),
                ("ports", "Allowed ports (blank = any)", "22,80,443,8000-8100"),
                ("days", "Valid for (days)", "30"),
            ):
                yield Label(label)
                yield Input(placeholder=placeholder, id=fid)
            with Horizontal(classes="switch-row"):
                yield Switch(id="intrusive")
                yield Label("I have written permission for intrusive tests")
            with Horizontal(classes="switch-row"):
                yield Switch(id="lab")
                yield Label("Isolated lab I own, no real data (allows SQLMap)")
            yield Button("Save assessment", id="save", variant="primary")
            yield Static(id="result")
        yield Footer()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "save":
            self.action_save()

    def on_input_submitted(self, _: Input.Submitted) -> None:
        self.focus_next()

    def action_save(self) -> None:
        def val(fid: str) -> str:
            return self.query_one(f"#{fid}", Input).value.strip()

        result = self.query_one("#result", Static)
        days = val("days") or "30"
        try:
            data = svc.AssessmentIn(
                name=val("name"),
                description=val("description"),
                organization=val("organization"),
                authorized_by=val("authorized_by"),
                targets=[t.strip() for t in val("targets").split(",") if t.strip()],
                allowed_ports=val("ports"),
                valid_days=int(days) if days.isdigit() else 0,
                intrusive_allowed=self.query_one("#intrusive", Switch).value,
                is_lab=self.query_one("#lab", Switch).value,
            )
        except ValidationError as e:
            result.update(Text(render.validation_errors(e), style="#ff6b6b"))
            return
        app = cast("PentraceApp", self.app)
        with app.Session() as s:
            try:
                a = svc.create(s, data)
            except ValueError as e:
                result.update(Text(str(e), style="#ff6b6b"))
                return
            svc.set_active(app.settings, a)
            result.update(render.assessment_panel(a))
        app.refresh_status()
        self.notify(f"Saved {a.code} and set it as the active assessment.")
        self.query_one("#save", Button).disabled = True


class AssessmentsScreen(Screen[None]):
    BINDINGS = [
        ("escape", "app.pop_screen", "Back"),
        ("n", "new", "New"),
        ("u", "use", "Set active"),
    ]

    def compose(self) -> ComposeResult:
        yield Header()
        yield Label("ASSESSMENT MANAGEMENT", id="menu-title")
        with Horizontal(id="split"):
            yield DataTable(id="list", cursor_type="row")
            yield VerticalScroll(Static(id="detail"), id="detail-pane")
        yield Input(
            placeholder="Check a target against the active assessment's scope, then Enter",
            id="check",
        )
        yield Static(id="check-result")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one(DataTable).add_columns("", "ID", "Name", "Targets", "Valid until", "Status")
        self.reload()

    def on_screen_resume(self) -> None:
        self.reload()

    def reload(self) -> None:
        app = cast("PentraceApp", self.app)
        table = self.query_one(DataTable)
        table.clear()
        with app.Session() as s:
            active = svc.get_active(s, app.settings)
            for a in svc.list_all(s):
                table.add_row(
                    "*" if active and a.id == active.id else "",
                    a.code,
                    a.name,
                    str(len(a.targets)),
                    f"{a.valid_until:%Y-%m-%d}",
                    a.status,
                    key=str(a.id),
                )
        if table.row_count == 0:
            self.query_one("#detail", Static).update("No assessments yet. Press [b]n[/b].")

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        app = cast("PentraceApp", self.app)
        with app.Session() as s:
            a = svc.get(s, str(event.row_key.value))
            if a:
                self.query_one("#detail", Static).update(render.assessment_panel(a))

    def action_new(self) -> None:
        self.app.push_screen(CreateAssessmentScreen())

    def action_use(self) -> None:
        app = cast("PentraceApp", self.app)
        table = self.query_one(DataTable)
        if table.row_count == 0:
            return
        key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
        with app.Session() as s:
            a = svc.get(s, str(key))
            if a:
                svc.set_active(app.settings, a)
                self.notify(f"Active assessment: {a.code} {a.name}")
        app.refresh_status()
        self.reload()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.run_check(event.value.strip())

    @work(thread=True, exclusive=True)
    def run_check(self, target: str) -> None:
        """DNS lookups can be slow, so checks run in a worker thread."""
        app = cast("PentraceApp", self.app)
        out = self.query_one("#check-result", Static)
        if not target:
            return
        with app.Session() as s:
            a = svc.get_active(s, app.settings)
            if a is None:
                self.app.call_from_thread(out.update, Text("No active assessment.", "#ff6b6b"))
                return
            d = svc.check_target(s, a, target)
        msg = Text.assemble(
            (
                "IN SCOPE  " if d.allowed else "BLOCKED  ",
                "bold #4ade80" if d.allowed else "bold #ff6b6b",
            ),
            d.reason,
            (f"   (logged to audit trail, {a.code})", "dim"),
        )
        self.app.call_from_thread(out.update, msg)


class ConfirmScreen(ModalScreen[bool]):
    """Yes/No, or - for intrusive commands - type the assessment ID to confirm."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(self, message: RenderableType, require: str = "") -> None:
        super().__init__()
        self.message, self.require = message, require

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Static(self.message)
            if self.require:
                yield Input(placeholder=f"Type {self.require} to run", id="confirm-code")
            with Horizontal(classes="buttons"):
                yield Button("Run", variant="error" if self.require else "primary", id="yes")
                yield Button("Cancel", id="no")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "yes":
            self._submit()
        else:
            self.dismiss(False)

    def on_input_submitted(self, _: Input.Submitted) -> None:
        self._submit()

    def _submit(self) -> None:
        if self.require and self.query_one(Input).value.strip().upper() != self.require:
            self.notify(f"Type {self.require} exactly", severity="error")
            return
        self.dismiss(True)

    def action_cancel(self) -> None:
        self.dismiss(False)


FIELDS = {  # profile placeholder -> input box hint
    "target": "Target: IP, CIDR or hostname in scope",
    "url": "URL in scope, e.g. http://10.0.0.5:3000/",
    "ports": "Ports (default {default})",
    "wordlist": "Wordlist file, one word per line",
    "pcap": "Capture file (.pcap / .pcapng) to analyse",
}


class ScanScreen(Screen[None]):
    """Target (and ports) -> live preview with scope check -> confirm -> JobScreen."""

    BINDINGS = [("escape", "app.pop_screen", "Back"), ("ctrl+r", "run", "Run")]

    def __init__(self, tool: str, profile: str) -> None:
        super().__init__()
        plugin = plugins.get(tool)
        assert plugin is not None  # noqa: S101 - menu entries name bundled plugins
        self.plugin, self.profile_id = plugin, profile
        self.profile = plugin.profile(profile)
        self.pv: intel.Preview | None = None

    def compose(self) -> ComposeResult:
        assert self.profile is not None  # noqa: S101
        yield Header()
        yield Label(
            f"{self.plugin.display.upper()} · {self.profile.title.upper()}", id="menu-title"
        )
        yield Static(self.profile.description, classes="help")
        with Horizontal(classes="scan-form"):
            wanted = commands.placeholders(self.profile) + self.profile.scope_params
            for name, hint in FIELDS.items():
                if name in wanted:
                    hint = hint.format(default=self.profile.defaults.get(name, ""))
                    yield Input(placeholder=hint, id=name)
            yield Button("Preview", id="preview")
            yield Button("Run", variant="primary", id="run")
        yield VerticalScroll(Static(id="preview-view"), id="manual-pane")
        yield Footer()

    def _params(self) -> dict[str, str]:
        return {
            name: box.value.strip()
            for name in FIELDS
            for box in self.query(f"#{name}").results(Input)
        }

    def _preview(self) -> intel.Preview | None:
        app = cast("PentraceApp", self.app)
        view = self.query_one("#preview-view", Static)
        try:
            with app.Session() as s:
                pv = intel.preview(s, app.settings, self.plugin, self.profile_id, self._params())
        except commands.CommandError as e:
            view.update(Text(str(e), style=render.RED))
            return None
        view.update(
            render.preview_view(
                pv.built,
                pv.status,
                plat.detect_os(),
                pv.decisions,
                pv.auth_error,
                app.settings.mode,
            )
        )
        return pv

    def on_input_submitted(self, _: Input.Submitted) -> None:
        self._preview()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "preview":
            self._preview()
        else:
            self.action_run()

    def action_run(self) -> None:
        app = cast("PentraceApp", self.app)
        pv = self._preview()
        if pv is None or not pv.runnable:
            self.notify("Not runnable - see the preview for why.", severity="error")
            return
        with app.Session() as s:
            a = svc.get_active(s, app.settings)
        code = a.code if a else ""
        cmd = commands.display(pv.built.argv)
        if pv.built.parsed.intrusive:
            msg = Text.assemble(("INTRUSIVE command\n\n", "bold #ff6b6b"), cmd)
            screen = ConfirmScreen(msg, require=code)
        else:
            screen = ConfirmScreen(Text.assemble(("Run this command?\n\n", "bold"), cmd))

        def go(ok: bool | None) -> None:
            if ok:
                self._start(pv)

        self.app.push_screen(screen, go)

    def _start(self, pv: intel.Preview) -> None:
        app = cast("PentraceApp", self.app)
        try:
            with app.Session() as s:
                job = intel.start_job(s, app.settings, pv)
                job_id, title = job.id, f"{job.code} {job.tool} {job.profile}"
        except intel.StartError as e:
            self.notify(str(e), severity="error", timeout=8)
            return
        self.app.switch_screen(JobScreen(job_id, title))


class JobScreen(Screen[None]):
    """Live view of one job. The job keeps running if you leave; Ctrl+K stops it."""

    BINDINGS = [
        ("escape", "app.pop_screen", "Back (job keeps running)"),
        ("ctrl+k", "stop", "Stop job"),
    ]

    def __init__(self, job_id: int, title: str) -> None:
        super().__init__()
        self.job_id, self.title_text = job_id, title
        self.found: set[tuple[str, str]] = set()

    def compose(self) -> ComposeResult:
        yield Header()
        yield Label(f"LIVE · {self.title_text}", id="menu-title")
        yield ProgressBar(total=None, show_eta=False, id="bar")
        yield Static("Starting...", id="job-status")
        with Horizontal(id="split"):
            yield RichLog(id="log", max_lines=2000, wrap=True)
            yield DataTable(id="found", cursor_type="none")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#found", DataTable).add_columns("Found", "Where")
        app = cast("PentraceApp", self.app)
        # an app-level worker: leaving this screen does not cancel the scan
        app.run_worker(self._run(), group=f"job-{self.job_id}")

    async def _run(self) -> None:
        app = cast("PentraceApp", self.app)
        out = await intel.execute(app.Session, self.job_id, self._event)
        job = out.job
        msg = f"{job.code} {job.status}"
        if out.ingest is not None:
            msg += " · " + render.ingest_summary(out.ingest)
        if out.ingest_error:
            msg += f" · output not parsed: {out.ingest_error}"
        app.notify(
            msg, severity="information" if job.status == "completed" else "warning", timeout=10
        )
        if self.is_attached:
            self.query_one("#job-status", Static).update(
                Text.assemble(render.job_status(job.status), " ", msg)
            )
            if job.status == "completed":
                self.query_one("#bar", ProgressBar).update(total=100, progress=100)

    def _event(self, e: jobs.Event) -> None:
        if not self.is_attached:
            return
        if e.kind == "job.output":
            style = render.RED if e.data["stream"] == "stderr" else ""
            self.query_one("#log", RichLog).write(Text(e.data["line"], style=style))
        elif e.kind == "job.started":
            self.query_one("#job-status", Static).update(
                Text.assemble(
                    render.job_status("running"),
                    f"  pid {e.data['pid']} · ",
                    (commands.display(e.data["argv"]), "dim"),
                )
            )
        elif e.kind == "job.progress":
            self.query_one("#bar", ProgressBar).update(total=100, progress=e.data["percent"])
        elif hit := render.found_item(e.kind, e.data):
            if hit not in self.found:
                self.found.add(hit)
                self.query_one("#found", DataTable).add_row(*hit)

    def action_stop(self) -> None:
        app = cast("PentraceApp", self.app)
        with app.Session() as s:
            job = s.get(Job, self.job_id)
            if job is not None and jobs.stop(s, job):
                svc.audit(
                    s,
                    "job.stop",
                    assessment_id=job.assessment_id,
                    target=job.code,
                    decision="stopped",
                )
                s.commit()
                self.notify(f"Stopping {job.code} - killing the process tree")


class FindingsScreen(Screen[None]):
    BINDINGS = [
        ("escape", "app.pop_screen", "Back"),
        ("c", "status('confirmed')", "Confirm"),
        ("f", "status('false_positive')", "False positive"),
        ("r", "status('under_review')", "Under review"),
        ("n", "status('new')", "New"),
    ]

    def __init__(self, tool: str | None = None) -> None:
        super().__init__()
        self.tool = tool

    def compose(self) -> ComposeResult:
        yield Header()
        yield Label("FINDINGS", id="menu-title")
        with Horizontal(id="split"):
            yield DataTable(id="list", cursor_type="row")
            yield VerticalScroll(Static(id="detail"), id="detail-pane")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one(DataTable).add_columns("ID", "Severity", "Title", "Status")
        self.reload()

    def reload(self) -> None:
        app = cast("PentraceApp", self.app)
        table = self.query_one(DataTable)
        row = table.cursor_row
        table.clear()
        with app.Session() as s:
            a = svc.get_active(s, app.settings)
            rows = findings.query(s, a.id, tool=self.tool) if a else []
            for f in rows:
                table.add_row(f.code, render.severity(f.severity), f.title, f.status, key=str(f.id))
        if not rows:
            self.query_one("#detail", Static).update(
                "No findings yet. Run a scan from Network Penetration Testing."
            )
        table.move_cursor(row=min(row, max(table.row_count - 1, 0)))

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        app = cast("PentraceApp", self.app)
        with app.Session() as s:
            f = s.get(Finding, int(str(event.row_key.value)))
            if f:
                self.query_one("#detail", Static).update(render.finding_panel(f))

    def action_status(self, status: str) -> None:
        app = cast("PentraceApp", self.app)
        table = self.query_one(DataTable)
        if table.row_count == 0:
            return
        key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
        with app.Session() as s:
            f = s.get(Finding, int(str(key)))
            if f:
                findings.set_status(s, f, status, "set in TUI")
                self.notify(f"{f.code} -> {status}")
        self.reload()


class EvidenceScreen(Screen[None]):
    BINDINGS = [("escape", "app.pop_screen", "Back"), ("v", "verify", "Verify hashes")]

    def compose(self) -> ComposeResult:
        yield Header()
        yield Label("EVIDENCE", id="menu-title")
        yield VerticalScroll(Static(id="evidence"))
        yield Footer()

    def on_mount(self) -> None:
        self.show(verify=False)

    def action_verify(self) -> None:
        self.show(verify=True)

    def show(self, verify: bool) -> None:
        app = cast("PentraceApp", self.app)
        with app.Session() as s:
            a = svc.get_active(s, app.settings)
            items = (
                list(s.scalars(select(Evidence).where(Evidence.assessment_id == a.id))) if a else []
            )
            bad = {e.id for e in items if not jobs.intact(e)} if verify else None
            if verify and a:
                svc.audit(
                    s,
                    "evidence.verify",
                    assessment_id=a.id,
                    decision="ok" if not bad else "modified",
                    checked=len(items),
                )
                s.commit()
            self.query_one("#evidence", Static).update(render.evidence_table(items, bad))
        if verify:
            self.notify(
                "All evidence intact." if not bad else f"{len(bad)} item(s) modified!",
                severity="information" if not bad else "error",
            )


class ManualsScreen(Screen[None]):
    """Tool list on the left, manual or explanation on the right, explain box at the bottom."""

    BINDINGS = [("escape", "app.pop_screen", "Back")]

    def compose(self) -> ComposeResult:
        yield Header()
        yield Label("TOOL MANUALS & COMMAND INTELLIGENCE", id="menu-title")
        with Horizontal(id="split"):
            yield OptionList(
                *[Option(p.display, id=p.name) for p in plugins.with_manuals()], id="tool-list"
            )
            yield VerticalScroll(Static(id="manual"), id="manual-pane")
        yield Input(
            placeholder="Explain a command, e.g. nmap -sV -p 22,80 127.0.0.1  (Enter)",
            id="explain",
        )
        yield Footer()

    # Thread workers cannot be interrupted, so an older, slower request may finish last.
    # Each request gets a number and only the newest one may update the pane.
    _request = 0

    def _next_request(self) -> int:
        self._request += 1
        return self._request

    def on_mount(self) -> None:
        self.query_one("#tool-list", OptionList).highlighted = 0

    def on_option_list_option_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        self.show_manual(str(event.option.id), self._next_request())

    @work(thread=True, group="pane")
    def show_manual(self, name: str, request: int) -> None:
        p = plugins.get(name)
        if p is None:
            return
        view = render.manual_view(plat.detect_tool(p), plat.detect_os())  # runs --version
        self.app.call_from_thread(self._show, view, request)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.value.strip():
            self.run_explain(event.value.strip(), self._next_request())

    @work(thread=True, group="pane")
    def run_explain(self, command: str, request: int) -> None:
        app = cast("PentraceApp", self.app)
        try:
            with app.Session() as s:
                ex = intel.explain(s, app.settings, command)
            view = render.explanation_view(ex.parsed, ex.status, plat.detect_os(), ex.decisions)
        except commands.CommandError as e:
            view = Text(str(e), style=render.RED)
        self.app.call_from_thread(self._show, view, request)

    def _show(self, view: RenderableType, request: int) -> None:
        if request != self._request:
            return  # a newer request is on its way
        self.query_one("#manual", Static).update(view)
        self.query_one("#manual-pane", VerticalScroll).scroll_home(animate=False)


class SettingsScreen(Screen[None]):
    BINDINGS = [("escape", "app.pop_screen", "Back"), ("m", "toggle_mode", "Learning/Expert")]

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll():
            yield Label("SETTINGS & TOOLS", id="menu-title")
            yield Static(id="info")
            yield Static("Detecting installed tools...", id="tools")
        yield Footer()

    def on_mount(self) -> None:
        self.show_info()
        self.detect(plat.detect_os())

    def show_info(self) -> None:
        app = cast("PentraceApp", self.app)
        os_info = plat.detect_os()
        self.query_one("#info", Static).update(
            f"Operating system: {os_info.pretty}\n"
            f"Data directory:   {app.settings.home}\n"
            f"Mode:             {app.settings.mode}  (press m to switch; same safety checks)\n"
        )

    def action_toggle_mode(self) -> None:
        app = cast("PentraceApp", self.app)
        save_mode(app.settings, "expert" if app.settings.mode == "learning" else "learning")
        self.show_info()
        app.refresh_status()
        self.notify(f"{app.settings.mode.capitalize()} mode")

    @work(thread=True)
    def detect(self, os_info: plat.OSInfo) -> None:
        table = render.tools_table(plat.detect_all(), os_info)
        self.app.call_from_thread(self.query_one("#tools", Static).update, table)


class PentraceApp(App[None]):
    TITLE = "PENTRACE"
    BINDINGS = [Binding("ctrl+k", "kill_all", "Stop all jobs", priority=True)]
    CSS = """
    #menu { width: 80; height: auto; margin: 1 2; }
    #menu-title { text-style: bold; color: $accent; margin: 1 0; }
    #menu OptionList { height: auto; max-height: 14; }
    #menu-help { margin-top: 1; color: $text-muted; height: auto; }
    #form { padding: 0 2; }
    #form Input { margin-bottom: 1; }
    .help { color: $text-muted; margin-bottom: 1; }
    .switch-row { height: auto; margin-bottom: 1; }
    .switch-row Label { padding: 1; }
    #list { width: 1fr; }
    #detail-pane { width: 1fr; }
    #split { height: 1fr; }
    #check-result { height: auto; margin: 0 1; }
    #tool-list { width: 28; }
    #manual-pane { width: 1fr; }
    .scan-form { height: auto; margin: 0 1; }
    .scan-form Input { width: 1fr; }
    #bar { margin: 0 1; width: 100%; }
    #bar Bar { width: 1fr; }
    FindingsScreen #list { width: 3fr; }
    FindingsScreen #detail-pane { width: 2fr; }
    #job-status { height: auto; margin: 0 1 1 1; }
    #log { width: 2fr; border: round $primary; }
    #found { width: 1fr; }
    ConfirmScreen { align: center middle; }
    #dialog { width: 90; height: auto; padding: 1 2; border: thick $accent; background: $panel; }
    #dialog .buttons { height: auto; margin-top: 1; }
    """

    def __init__(self, settings: Settings | None = None) -> None:
        super().__init__()
        self.settings = settings or get_settings()
        self.Session = make_session_factory(self.settings.db_path)

    def on_mount(self) -> None:
        self.refresh_status()
        self.push_screen(HomeScreen())

    def refresh_status(self) -> None:
        with self.Session() as s:
            a = svc.get_active(s, self.settings)
        active = f"{a.code} {a.name}" if a else "none"
        self.sub_title = f"Assessment: {active} · {self.settings.mode} mode"

    def action_kill_all(self) -> None:
        """Kill switch: stop every running job of every assessment."""
        with self.Session() as s:
            stopped = [j.code for j in jobs.running(s) if jobs.stop(s, j)]
            svc.audit(
                s,
                "job.stop",
                target=", ".join(stopped) or "-",
                decision="stopped" if stopped else "none",
            )
            s.commit()
        self.notify(f"Stopped: {', '.join(stopped)}" if stopped else "No running jobs.")

    def export_report(self) -> None:
        from pentrace.reporting import html_report

        with self.Session() as s:
            a = svc.get_active(s, self.settings)
            if a is None:
                self.notify("No active assessment.", severity="error")
                return
            path = html_report(s, a, self.settings.home / "reports" / f"{a.code}-report.html")
            svc.audit(s, "report.export", assessment_id=a.id, target=str(path), decision="html")
            s.commit()
        self.notify(f"Report: {path}", timeout=10)
        webbrowser.open(path.resolve().as_uri())
