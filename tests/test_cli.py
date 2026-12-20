import sys

from typer.testing import CliRunner

from pentrace import tools as plugins
from pentrace.cli.main import app
from pentrace.core import platform as plat
from pentrace.tools import Plugin

runner = CliRunner()
NEW = [
    "assessment",
    "new",
    "--name",
    "Local Security Lab",
    "--organization",
    "Home lab",
    "--authorized-by",
    "Tester",
    "-t",
    "127.0.0.1",
]


def test_version():
    r = runner.invoke(app, ["version"])
    assert r.exit_code == 0 and "PENTRACE" in r.output


def test_assessment_flow(settings):
    r = runner.invoke(app, NEW)
    assert r.exit_code == 0, r.output
    assert "A-0001" in r.output and "127.0.0.1" in r.output

    assert runner.invoke(app, ["check", "127.0.0.1"]).exit_code == 0
    blocked = runner.invoke(app, ["check", "8.8.8.8"])
    assert blocked.exit_code == 1 and "BLOCKED" in blocked.output

    assert "A-0001" in runner.invoke(app, ["assessment", "list"]).output
    assert "blocked" in runner.invoke(app, ["audit"]).output


def test_targets_prompted_when_missing(settings):
    r = runner.invoke(app, NEW[:-2], input="127.0.0.1, 10.1.0.0/24\n")
    assert r.exit_code == 0, r.output
    assert "10.1.0.0/24" in r.output


def test_invalid_target_rejected(settings):
    r = runner.invoke(app, [*NEW[:-1], "0.0.0.0/0"])
    assert r.exit_code == 1 and "too broad" in r.output


def test_check_without_active_assessment(settings):
    r = runner.invoke(app, ["check", "127.0.0.1"])
    assert r.exit_code == 1 and "No active assessment" in r.output


def test_tools_command_runs_without_tools(settings, monkeypatch):
    monkeypatch.setattr(plat, "find_executable", lambda spec: None)
    r = runner.invoke(app, ["tools"])
    assert r.exit_code == 0 and "missing" in r.output


def fake_tool(**kw):
    """A plugin whose 'tool' is the Python interpreter - real process, no security tool."""
    data = {
        "name": "py",
        "display": "Py",
        "category": "test",
        "description": "",
        "exes": [sys.executable],
        "version_args": ["--version"],
    } | kw
    return Plugin.model_validate(data)


def test_detect_tool_with_real_executable():
    st = plat.detect_tool(fake_tool(version_regex=r"Python (\S+)"))
    assert st.installed and st.version and st.version.startswith("3.")


def test_tool_that_fails_is_not_installed():
    # Mimics Docker Desktop's WSL placeholder: on PATH, prints an error, exits non-zero.
    args = ["-c", "import sys; print('docker could not be found'); sys.exit(1)"]
    st = plat.detect_tool(fake_tool(version_args=args))
    assert st.broken and not st.installed and "could not be found" in (st.version or "")


def test_gui_tool_is_never_executed():
    st = plat.detect_tool(fake_tool(version_args=[]))  # like Burp: presence only
    assert st.installed and st.version is None


def test_install_hints():
    nmap = plugins.get("nmap")
    nuclei = plugins.get("nuclei")
    assert plat.install_hint(nmap) == "sudo apt install nmap"
    assert plat.install_hint(nuclei) == "sudo apt install nuclei"
    assert plat.install_hint(plugins.get("httpsec")).startswith("see ")
