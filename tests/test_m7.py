"""M7: dashboard API (auth, Host check, data, audited actions, redaction), SSE, PDF fallback."""

import http.client
import importlib.util
import json
import os
import socket
import threading
import time
from pathlib import Path

import psutil
import pytest
import uvicorn
from fastapi.testclient import TestClient

from pentrace.core import assessments as svc
from pentrace.core import intel
from pentrace.dashboard import create_app, read_new
from pentrace.db import AuditLog, Evidence, Finding, Job, make_session_factory
from tests.conftest import FIXTURES

TOKEN = "t0ken-for-tests"  # noqa: S105
AUTH = {"Authorization": f"Bearer {TOKEN}"}


@pytest.fixture
def Session_(settings):
    return make_session_factory(settings.db_path)


@pytest.fixture
def web(Session_, settings):
    with Session_() as s:
        a = svc.create(
            s,
            svc.AssessmentIn(
                name="Web", organization="o", authorized_by="t", targets=["127.0.0.1"]
            ),
        )
        svc.set_active(settings, a)
        intel.import_file(s, settings, "burp", FIXTURES / "burp_issues.xml")
        return a.id


@pytest.fixture
def client(settings):
    return TestClient(create_app(settings, TOKEN), base_url="http://127.0.0.1")


def test_token_and_host_are_required(client, web):
    assert client.get("/api/overview").status_code == 401
    assert client.get("/api/overview", headers={"Authorization": "Bearer x"}).status_code == 401
    evil = TestClient(client.app, base_url="http://attacker.example")
    assert evil.get("/api/overview", headers=AUTH).status_code == 400  # DNS rebinding
    r = client.get("/api/overview", headers=AUTH)
    assert r.status_code == 200
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY" and r.headers["cache-control"] == "no-store"
    assert client.get("/api/openapi.json", headers=AUTH).status_code == 404  # no schema exposed


def test_overview_and_lists(client, web):
    o = client.get("/api/overview", headers=AUTH).json()
    assert o["assessment"]["code"] == "A-0001" and o["assessment"]["active"]
    assert o["severity"]["high"] == 1 and o["severity"]["info"] == 1
    assert o["status"]["new"] == 2 and o["tools"] == {"burp": 2} and o["assets"] == 1
    assert o["recent_jobs"][0]["profile"] == "import"
    assert [a["code"] for a in client.get("/api/assessments", headers=AUTH).json()] == ["A-0001"]
    assert client.get("/api/assets", headers=AUTH).json()[0]["address"] == "127.0.0.1"
    high = client.get("/api/findings?severity=high", headers=AUTH).json()
    assert [f["title"] for f in high] == ["Cross-site scripting (reflected)"]
    assert client.get("/api/findings?assessment=A-0099", headers=AUTH).status_code == 404


def test_no_active_assessment(client, settings):
    assert client.get("/api/overview", headers=AUTH).json() == {"assessment": None}
    assert client.get("/api/findings", headers=AUTH).status_code == 404


def test_status_change_is_audited(client, web, Session_):
    f = client.get("/api/findings/F-0001", headers=AUTH).json()
    assert f["evidence"][0]["intact"] and "Encode output" in f["remediation"]
    r = client.post(
        "/api/findings/F-0001/status", headers=AUTH, json={"status": "confirmed", "note": "seen"}
    )
    assert r.status_code == 200 and r.json()["status"] == "confirmed"
    assert (
        client.post(
            "/api/findings/F-0001/status", headers=AUTH, json={"status": "bogus"}
        ).status_code
        == 422
    )
    with Session_() as s:
        log = s.query(AuditLog).filter_by(action="finding.status").one()
        assert "dashboard" in log.detail and s.get(Finding, 1).status == "confirmed"


def test_evidence_view_is_redacted_audited_and_tamper_checked(client, web, Session_):
    e = client.get("/api/evidence/E-0001", headers=AUTH).json()
    assert e["intact"] and "Cross-site scripting" in e["content"]
    assert "R0VUIC9zZWFyY2g" not in e["content"]  # base64 request with a session cookie
    raw = client.get("/api/evidence/E-0001/raw", headers=AUTH)
    assert raw.status_code == 200 and b"R0VUIC9zZWFyY2g" in raw.content  # the original, intact
    with Session_() as s:
        assert s.query(AuditLog).filter_by(action="evidence.view").count() == 1
        Path(s.get(Evidence, 1).path).write_text("tampered")
    e = client.get("/api/evidence/E-0001", headers=AUTH).json()
    assert not e["intact"] and e["content"] is None
    assert client.get("/api/evidence/E-0001/raw", headers=AUTH).status_code == 409


def test_jobs_and_reports(client, web, Session_):
    jobs = client.get("/api/jobs", headers=AUTH).json()
    assert jobs[0]["code"] == "J-0001" and jobs[0]["argv"][:2] == ["import", "burp"]
    assert client.get("/api/jobs/J-0001", headers=AUTH).json()["evidence"][0]["code"] == "E-0001"
    with Session_() as s:
        s.get(Finding, 1).description = "<script>alert(1)</script>"
        s.commit()
    html = client.get("/api/report.html", headers=AUTH).text
    assert "&lt;script&gt;alert(1)" in html and "<script>alert" not in html
    pdf = client.get("/api/report.pdf", headers=AUTH)
    if importlib.util.find_spec("weasyprint") is None:
        assert pdf.status_code == 501 and pdf.json()["fallback"] == "print"
    else:
        assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    with Session_() as s:
        assert s.query(AuditLog).filter_by(action="report.export").count() >= 1


def test_read_new_follows_complete_lines(tmp_path):
    log = tmp_path / "stdout.log"
    log.write_text("old line\n")
    lines, off = read_new(log, -1)
    assert lines == [] and off == 0  # first call: start near the end, like tail -f
    lines, off = read_new(log, off)
    assert lines == ["old line"]
    with log.open("a") as fh:
        fh.write("Cookie: sid=abc\npartial")
    lines, off = read_new(log, off)
    assert lines == ["Cookie: sid=<redacted>"]  # partial line waits for its newline
    with log.open("a") as fh:
        fh.write(" done\n")
    assert read_new(log, off)[0] == ["partial done"]


def test_sse_streams_job_output_and_status(settings, web, Session_, tmp_path):
    with Session_() as s:  # a job "running" in this test process (alive PID, real create time)
        me = psutil.Process()
        job = Job(
            assessment_id=web,
            tool="nmap",
            profile="quick",
            argv="[]",
            workdir=str(tmp_path),
            status="running",
            pid=os.getpid(),
            proc_created=me.create_time(),
        )
        s.add(job)
        s.commit()
        code = job.code
    (tmp_path / "stdout.log").write_text("")

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(create_app(settings, TOKEN), log_level="warning"))
    threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        c.request("GET", "/api/events", headers=AUTH)
        r = c.getresponse()
        assert r.status == 200 and r.getheader("content-type").startswith("text/event-stream")

        events: list[tuple[str, dict]] = []

        def next_event() -> tuple[str, dict]:
            kind = ""
            while True:
                line = r.fp.readline().decode().rstrip("\n")
                if line.startswith("event: "):
                    kind = line[7:]
                elif line.startswith("data: "):
                    return kind, json.loads(line[6:])

        events.append(next_event())
        assert events[0][0] == "hello"
        with (tmp_path / "stdout.log").open("a") as fh:
            fh.write("Discovered open port 22/tcp on 127.0.0.1\n")
        kind, data = next_event()
        assert kind == "job.output" and data == {
            "job": code,
            "lines": ["Discovered open port 22/tcp on 127.0.0.1"],
        }
        with Session_() as s:
            s.get(Job, job.id).status = "completed"
            s.commit()
        kind, data = next_event()
        assert kind == "job.changed" and data["status"] == "completed"
        c.close()
    finally:
        server.should_exit = True
