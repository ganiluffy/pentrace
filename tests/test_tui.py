import io

from rich.console import Console
from textual.widgets import Input, Static, Switch

from pentrace.cli.tui import (
    AssessmentsScreen,
    CreateAssessmentScreen,
    HomeScreen,
    ManualsScreen,
    NetworkScreen,
    PentraceApp,
    SettingsScreen,
)
from pentrace.core import assessments as svc


def text_of(static: Static) -> str:
    console = Console(width=150, record=True, file=io.StringIO())
    console.print(static.content)
    return console.export_text()


async def test_manuals_screen_shows_manual_and_explains(settings):
    app = PentraceApp(settings)
    async with app.run_test(size=(150, 50)) as pilot:
        await pilot.press("3")
        assert isinstance(app.screen, ManualsScreen)
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert "MANUAL: Burp Suite" in text_of(app.screen.query_one("#manual", Static))

        box = app.screen.query_one("#explain", Input)
        box.value = "nmap -sV --bogus 127.0.0.1"
        box.focus()
        await pilot.press("enter")
        await app.workers.wait_for_complete()
        await pilot.pause()
        shown = text_of(app.screen.query_one("#manual", Static))
        assert "COMMAND EXPLANATION" in shown and "unknown option" in shown


async def test_settings_toggles_mode(settings, monkeypatch):
    monkeypatch.delenv("PENTRACE_MODE")
    app = PentraceApp(settings)
    async with app.run_test(size=(120, 50)) as pilot:
        app.push_screen(SettingsScreen())
        await pilot.pause()
        await pilot.press("m")
        assert app.settings.mode == "expert" and "expert mode" in app.sub_title
        assert (settings.home / "mode").read_text() == "expert"


async def test_network_create_assessment_flow(settings):
    app = PentraceApp(settings)
    async with app.run_test(size=(120, 50)) as pilot:
        assert isinstance(app.screen, HomeScreen)
        await pilot.press("7")  # Burp: shows how to import / send, stays on Home
        assert isinstance(app.screen, HomeScreen)

        await pilot.press("1")
        assert isinstance(app.screen, NetworkScreen)
        await pilot.press("1")
        assert isinstance(app.screen, CreateAssessmentScreen)

        screen = app.screen
        screen.query_one("#name", Input).value = "Local Security Lab"
        screen.query_one("#organization", Input).value = "Home lab"
        screen.query_one("#authorized_by", Input).value = "Tester"
        screen.query_one("#targets", Input).value = "127.0.0.1"
        await pilot.press("ctrl+s")
        await pilot.pause()

        with app.Session() as s:
            a = svc.get_active(s, settings)
        assert a is not None and a.name == "Local Security Lab"
        assert "A-0001" in app.sub_title


async def test_form_shows_validation_errors(settings):
    app = PentraceApp(settings)
    async with app.run_test(size=(120, 50)) as pilot:
        app.push_screen(CreateAssessmentScreen())
        await pilot.pause()
        app.screen.query_one("#targets", Input).value = "0.0.0.0/0"
        app.screen.query_one("#intrusive", Switch).value = True
        await pilot.press("ctrl+s")
        await pilot.pause()
        result = str(app.screen.query_one("#result", Static).render())
        assert "too broad" in result
        with app.Session() as s:
            assert svc.list_all(s) == []


async def test_assessments_screen_checks_target(settings, session):
    a = svc.create(
        session,
        svc.AssessmentIn(name="Lab", organization="o", authorized_by="t", targets=["127.0.0.1"]),
    )
    svc.set_active(settings, a)
    app = PentraceApp(settings)
    async with app.run_test(size=(120, 50)) as pilot:
        app.push_screen(AssessmentsScreen())
        await pilot.pause()
        app.screen.query_one("#check", Input).value = "8.8.8.8"
        app.screen.query_one("#check", Input).focus()
        await pilot.press("enter")
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert "BLOCKED" in str(app.screen.query_one("#check-result", Static).render())


# --- M3: live scan in the TUI (SIMULATED fake nmap) -------------------------------------------


async def _scan(app, pilot, settings):
    from textual.widgets import DataTable, RichLog

    from pentrace.cli.tui import ConfirmScreen, JobScreen, ScanScreen

    await pilot.press("1", "4")  # Network -> Service Detection
    assert isinstance(app.screen, ScanScreen)
    app.screen.query_one("#target", Input).value = "127.0.0.1"
    await pilot.press("ctrl+r")
    await pilot.pause()
    assert isinstance(app.screen, ConfirmScreen)
    await pilot.click("#yes")
    await pilot.pause()
    assert isinstance(app.screen, JobScreen)
    return app.screen, DataTable, RichLog


async def test_tui_scan_live_then_review(settings, session, fake_nmap):
    from pentrace.cli.tui import EvidenceScreen, FindingsScreen

    a = svc.create(
        session,
        svc.AssessmentIn(name="Lab", organization="o", authorized_by="t", targets=["127.0.0.1"]),
    )
    svc.set_active(settings, a)
    app = PentraceApp(settings)
    async with app.run_test(size=(150, 50)) as pilot:
        job, DataTable, RichLog = await _scan(app, pilot, settings)
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert job.query_one("#found", DataTable).row_count == 3
        assert any("Discovered open port" in str(ln) for ln in job.query_one("#log", RichLog).lines)
        assert "completed" in text_of(job.query_one("#job-status", Static))

        app.push_screen(FindingsScreen())
        await pilot.pause()
        assert app.screen.query_one(DataTable).row_count == 4
        await pilot.press("c")  # first row = the Low cleartext finding
        await pilot.pause()
        with app.Session() as s:
            from pentrace.db import Finding

            assert s.query(Finding).filter_by(status="confirmed").one().severity == "low"

        app.push_screen(EvidenceScreen())
        await pilot.pause()
        await pilot.press("v")
        await pilot.pause()
        assert "ok" in text_of(app.screen.query_one("#evidence", Static))


async def test_tui_kill_switch(settings, session, fake_nmap, monkeypatch):
    import asyncio

    from pentrace.db import Job

    monkeypatch.setenv("FAKE_NMAP_MODE", "slow")
    a = svc.create(
        session,
        svc.AssessmentIn(name="Lab", organization="o", authorized_by="t", targets=["127.0.0.1"]),
    )
    svc.set_active(settings, a)
    app = PentraceApp(settings)
    async with app.run_test(size=(150, 50)) as pilot:
        job, DataTable, _ = await _scan(app, pilot, settings)
        for _ in range(100):  # wait for the scan to be running
            await asyncio.sleep(0.1)
            if job.query_one("#found", DataTable).row_count:
                break
        await pilot.press("ctrl+k")
        await app.workers.wait_for_complete()
        with app.Session() as s:
            assert s.query(Job).one().status == "cancelled"


async def test_tui_traffic_analysis_asks_for_capture_file(settings):
    from pentrace.cli.tui import ScanScreen

    app = PentraceApp(settings)
    async with app.run_test(size=(150, 50)) as pilot:
        await pilot.press("1", "6")
        assert isinstance(app.screen, ScanScreen) and app.screen.plugin.name == "tshark"
        assert app.screen.query("#pcap") and not app.screen.query("#target")
        await pilot.press("escape", "7")
        assert app.screen.plugin.name == "nuclei" and app.screen.query("#target")


async def test_tui_web_menu_opens_scans_with_the_right_inputs(settings):
    from pentrace.cli.tui import ScanScreen

    app = PentraceApp(settings)
    async with app.run_test(size=(150, 50)) as pilot:
        for key, tool, field in [
            ("2", "whatweb", "#target"),
            ("3", "ffuf", "#wordlist"),
            ("4", "httpsec", "#url"),
            ("5", "zap", "#url"),
        ]:
            await pilot.press("2", key)
            assert isinstance(app.screen, ScanScreen) and app.screen.plugin.name == tool
            assert app.screen.query(field)
            await pilot.press("escape", "escape")
        await pilot.press("2", "5")
        assert not app.screen.query("#plan")  # written by PENTRACE, never typed
