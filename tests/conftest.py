import sys
from pathlib import Path

import pytest

from pentrace.config import Settings
from pentrace.db import make_session_factory


@pytest.fixture
def settings(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTRACE_HOME", str(tmp_path))
    monkeypatch.setenv("PENTRACE_MODE", "learning")
    return Settings(home=tmp_path)


@pytest.fixture
def session(settings):
    with make_session_factory(settings.db_path)() as s:
        yield s


def fake_dns(table):
    """Resolver stub: hostname -> list of IPs; unknown names do not resolve."""
    return lambda name: table.get(name, [])


FIXTURES = Path(__file__).parent / "fixtures"


def _fake(monkeypatch, tmp_path, name: str) -> None:
    """Use the SIMULATED stand-in tests/fixtures/fake_<name>.py instead of a real tool."""
    from pentrace.core import platform as plat

    script = tmp_path / f"fake_{name}"  # an executable, like the real tool
    script.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{FIXTURES / f"fake_{name}.py"}" "$@"\n')
    script.chmod(0o755)
    real = plat.find_executable
    monkeypatch.setattr(
        plat, "find_executable", lambda spec: str(script) if spec.name == name else real(spec)
    )


@pytest.fixture
def fake_nmap(monkeypatch, tmp_path):
    _fake(monkeypatch, tmp_path, "nmap")


@pytest.fixture
def fake_nuclei(monkeypatch, tmp_path):
    _fake(monkeypatch, tmp_path, "nuclei")


@pytest.fixture
def fake_web(monkeypatch, tmp_path):
    for name in ("whatweb", "ffuf", "zap", "sqlmap"):
        _fake(monkeypatch, tmp_path, name)
