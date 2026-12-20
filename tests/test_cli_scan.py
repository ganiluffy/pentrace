"""CLI: scan -> jobs -> findings -> evidence -> report, with the SIMULATED fake nmap."""

from pathlib import Path

import pytest

from pentrace.cli.main import app
from pentrace.config import get_settings
from pentrace.db import Evidence, Finding, make_session_factory
from tests.test_cli_intel import lab, run, runner  # noqa: F401  (fixture re-export)


@pytest.fixture
def scanned(lab, fake_nmap):  # noqa: F811
    r = run("scan", "nmap", "services", "-t", "127.0.0.1", "--yes")
    assert r.exit_code == 0, r.output
    return r


def db():
    return make_session_factory(get_settings().db_path)()


def test_scan_live_summary(scanned):
    out = scanned.output
    assert "Discovered open port" in out  # live output streamed
    assert "1 host(s), 3 open service(s), 4 new finding(s)" in out
    assert "completed" in out


def test_scan_needs_confirmation(lab, fake_nmap):  # noqa: F811
    r = runner.invoke(
        app, ["scan", "nmap", "services", "-t", "127.0.0.1"], input="n\n", env={"COLUMNS": "160"}
    )
    assert r.exit_code == 1 and "Cancelled" in r.output
    assert "No running jobs" in run("stop").output
    with db() as s:
        assert s.query(Finding).count() == 0


def test_scan_out_of_scope_not_run(lab, fake_nmap):  # noqa: F811
    r = run("scan", "nmap", "services", "-t", "10.1.2.3", "--yes")
    assert r.exit_code == 1 and "Not run" in r.output


def test_results_commands(scanned):
    r = run("jobs")
    assert "J-0001" in r.output and "completed" in r.output
    assert "-oX" in run("jobs", "show", "J-0001").output
    assert "Discovered open port 22/tcp" in run("jobs", "tail", "1").output
    r = run("assets")
    assert "127.0.0.1" in r.output and "OpenSSH" in r.output
    r = run("findings", "--severity", "low")
    assert "Cleartext protocol telnet" in r.output and "new" in r.output
    with db() as s:
        low = s.query(Finding).filter_by(severity="low").one().code
    assert "CWE-319" in run("findings", "show", low).output
    r = run("findings", "status", low, "confirmed", "--note", "telnet banner seen")
    assert r.exit_code == 0 and "confirmed" in r.output
    assert run("findings", "status", low, "bogus").exit_code == 1


def test_evidence_verify_detects_tampering(scanned):
    r = run("evidence", "verify")
    assert r.exit_code == 0 and "All evidence intact" in r.output
    with db() as s:
        xml = s.query(Evidence).filter_by(kind="xml").one()
        Path(xml.path).write_text("tampered")
        code = xml.code
    r = run("evidence", "verify")
    assert r.exit_code == 1 and "1 item(s) modified" in r.output
    assert run("evidence", "show", code).exit_code == 1


def test_report_escapes_tool_output(scanned, tmp_path):
    with db() as s:
        f = s.query(Finding).first()
        f.description = "<script>alert(1)</script>"
        s.commit()
    out = tmp_path / "r.html"
    r = run("report", "--out", str(out))
    assert r.exit_code == 0, r.output
    html = out.read_text(encoding="utf-8")
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html and "<script>" not in html
    assert "Cleartext protocol telnet" in html and "sha256:" in html
    assert "-oX" in html  # exact command recorded
    assert "report.export" in run("audit").output
