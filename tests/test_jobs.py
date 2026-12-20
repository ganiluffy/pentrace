"""M3 pipeline: job runner, nmap parsing, ingest, findings, evidence (fake nmap, SIMULATED)."""

import asyncio
import json
from pathlib import Path

import pytest

from pentrace import tools as plugins
from pentrace.core import assessments as svc
from pentrace.core import findings, intel, jobs
from pentrace.core import platform as plat
from pentrace.db import Asset, Evidence, Finding, Job, make_session_factory
from pentrace.tools.nmap import parser


@pytest.fixture
def Session_(settings):
    return make_session_factory(settings.db_path)


@pytest.fixture
def lab(Session_, settings):
    with Session_() as s:
        a = svc.create(
            s,
            svc.AssessmentIn(
                name="Lab", organization="o", authorized_by="t", targets=["127.0.0.1"]
            ),
        )
        svc.set_active(settings, a)
        return a.id


def start(Session_, settings, profile="services", target="127.0.0.1", **params):
    with Session_() as s:
        pv = intel.preview(s, settings, plugins.get("nmap"), profile, {"target": target, **params})
        return intel.start_job(s, settings, pv, timeout_s=30).id


def collect():
    events = []
    return events, events.append


# --- parser ---------------------------------------------------------------------------------


def test_live_parser():
    assert parser.live(
        "Connect Scan Timing: About 12.50% done; ETC: 10:00 (0:00:21 remaining)"
    ) == [("job.progress", {"percent": 12.5, "remaining": "0:00:21"})]
    assert parser.live("Discovered open port 22/tcp on 10.0.0.5") == [
        ("job.discovered", {"address": "10.0.0.5", "port": 22, "protocol": "tcp"})
    ]
    assert parser.live("Nmap done") == []


def test_parse_xml_rejects_entities(tmp_path):
    bad = tmp_path / "x.xml"
    bad.write_text('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><nmaprun>&a;</nmaprun>')
    with pytest.raises(ValueError):
        parser.parse_xml(bad)


# --- full pipeline ---------------------------------------------------------------------------


async def test_scan_end_to_end(Session_, settings, lab, fake_nmap):
    job_id = start(Session_, settings)
    events, emit = collect()
    out = await intel.execute(Session_, job_id, emit)
    assert out.job.status == "completed", out.job.error
    assert out.ingest_error == ""
    kinds = [e.kind for e in events]
    assert kinds[0] == "job.started" and kinds[-1] == "job.finished"
    assert {"job.progress", "job.discovered", "job.output"} <= set(kinds)
    assert any(e.data.get("port") == 23 for e in events if e.kind == "job.discovered")

    with Session_() as s:
        job = s.get(Job, job_id)
        argv = json.loads(job.argv)
        assert str(Path(job.workdir) / "output.xml") in argv  # output lives in the job workdir
        assert job.tool_version == "7.95"
        evs = s.query(Evidence).filter_by(job_id=job_id).all()
        assert {e.kind for e in evs} == {"stdout", "stderr", "xml"}
        for e in evs:
            assert jobs.sha256_file(Path(e.path)) == e.sha256
        asset = s.query(Asset).one()
        assert asset.address == "127.0.0.1"
        assert sorted(sv.port for sv in asset.services) == [22, 23, 80]  # closed 443 skipped
        fs = findings.query(s, lab)
        assert [f.severity for f in fs] == ["low", "info", "info", "info"]
        assert all(f.status == "new" for f in fs)  # never auto-confirmed
        assert fs[0].cwe == "CWE-319" and fs[0].port == 23
        assert all(fs[0].evidence)  # linked to XML evidence
        actions = [r.action for r in svc.recent_audit(s)]
        assert "job.start" in actions and "job.finish" in actions


async def test_rescan_dedupes_and_keeps_status(Session_, settings, lab, fake_nmap):
    await intel.execute(Session_, start(Session_, settings), lambda e: None)
    with Session_() as s:
        f = findings.query(s, lab, severity="low")[0]
        findings.set_status(s, f, "confirmed", "verified manually")
    await intel.execute(Session_, start(Session_, settings), lambda e: None)
    with Session_() as s:
        assert s.query(Finding).count() == 4
        f = findings.query(s, lab, severity="low")[0]
        assert f.status == "confirmed" and f.seen_count == 2
        assert len(f.evidence) == 2


async def test_failed_tool(Session_, settings, lab, fake_nmap, monkeypatch):
    monkeypatch.setenv("FAKE_NMAP_MODE", "fail")
    out = await intel.execute(Session_, start(Session_, settings), lambda e: None)
    assert out.job.status == "failed" and out.job.exit_code == 1
    with Session_() as s:
        assert s.query(Finding).count() == 0
        stderr = s.query(Evidence).filter_by(kind="stderr").one()
        assert "Failed to resolve" in Path(stderr.path).read_text()


async def test_timeout_kills_process(Session_, settings, lab, fake_nmap, monkeypatch):
    monkeypatch.setenv("FAKE_NMAP_MODE", "slow")
    job_id = start(Session_, settings)
    with Session_() as s:
        s.get(Job, job_id).timeout_s = 2
        s.commit()
    out = await intel.execute(Session_, job_id, lambda e: None)
    assert out.job.status == "timeout"
    assert "cannot parse" in out.ingest_error  # partial XML kept as evidence, not ingested
    with Session_() as s:
        assert s.query(Evidence).filter_by(kind="xml").count() == 1
        assert s.query(Finding).count() == 0


async def test_cancel_task_kills_process(Session_, settings, lab, fake_nmap, monkeypatch):
    monkeypatch.setenv("FAKE_NMAP_MODE", "slow")
    job_id = start(Session_, settings)
    started = asyncio.Event()
    task = asyncio.create_task(
        jobs.run(
            Session_,
            job_id,
            lambda e: started.set() if e.kind == "job.discovered" else None,
            live=parser.live,
        )
    )
    await asyncio.wait_for(started.wait(), 20)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    with Session_() as s:
        job = s.get(Job, job_id)
        assert job.status == "cancelled"
        assert jobs._proc(job) is None  # process tree is gone


async def test_stop_from_another_session(Session_, settings, lab, fake_nmap, monkeypatch):
    monkeypatch.setenv("FAKE_NMAP_MODE", "slow")
    job_id = start(Session_, settings)
    started = asyncio.Event()
    task = asyncio.create_task(
        jobs.run(
            Session_,
            job_id,
            lambda e: started.set() if e.kind == "job.discovered" else None,
            live=parser.live,
        )
    )
    await asyncio.wait_for(started.wait(), 20)
    with Session_() as s:  # what `pentrace stop` does from another terminal
        assert jobs.stop(s, s.get(Job, job_id))
    job = await asyncio.wait_for(task, 20)
    assert job.status == "cancelled"


def test_pid_reuse_guard_and_reconcile(Session_, settings, lab):
    import os

    import psutil

    with Session_() as s:
        job = Job(
            assessment_id=lab,
            tool="nmap",
            profile="quick",
            argv="[]",
            workdir=".",
            status="running",
            pid=os.getpid(),
            proc_created=psutil.Process().create_time() - 1000,
        )
        s.add(job)
        s.commit()
        assert jobs._proc(job) is None  # same PID, different process: never killed
        assert jobs.reconcile(s) == 1
        assert job.status == "interrupted"


# --- execution-time safety -------------------------------------------------------------------


def test_start_blocks_out_of_scope(Session_, settings, lab, fake_nmap):
    with pytest.raises(intel.StartError, match="out of scope"):
        start(Session_, settings, target="10.9.9.9")


def test_start_rechecks_closed_assessment(Session_, settings, lab, fake_nmap):
    with Session_() as s:
        pv = intel.preview(s, settings, plugins.get("nmap"), "services", {"target": "127.0.0.1"})
        svc.close(s, svc.get(s, lab))
        with pytest.raises(intel.StartError, match="closed"):
            intel.start_job(s, settings, pv)


def test_start_not_installed(Session_, settings, lab, monkeypatch):
    monkeypatch.setattr(plat, "find_executable", lambda spec: None)
    with pytest.raises(intel.StartError, match="not installed"):
        start(Session_, settings)


def test_concurrency_limit(Session_, settings, lab, fake_nmap):
    start(Session_, settings)
    start(Session_, settings)  # max_concurrency defaults to 2; both stay queued
    with pytest.raises(intel.StartError, match="at once"):
        start(Session_, settings)


def test_port_gate(Session_, settings, fake_nmap):
    with make_session_factory(settings.db_path)() as s:
        a = svc.create(
            s,
            svc.AssessmentIn(
                name="P",
                organization="o",
                authorized_by="t",
                targets=["127.0.0.1"],
                allowed_ports="22,80",
            ),
        )
        svc.set_active(settings, a)
    S = make_session_factory(settings.db_path)
    with pytest.raises(intel.StartError, match="outside the allowed"):
        start(S, settings, ports="22,443")
    with pytest.raises(intel.StartError, match="explicit port list"):
        start(S, settings, profile="quick")
    start(S, settings, ports="22,80")


def test_hostname_pinned_to_scope_ips(Session_, settings, fake_nmap, monkeypatch):
    import socket

    real = socket.getaddrinfo
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda n, *a, **k: (
            [(2, 1, 6, "", ("127.0.0.1", 0))] if n == "lab.test" else real(n, *a, **k)
        ),
    )
    with Session_() as s:
        a = svc.create(
            s,
            svc.AssessmentIn(
                name="H", organization="o", authorized_by="t", targets=["lab.test", "127.0.0.1"]
            ),
        )
        svc.set_active(settings, a)
    job_id = start(Session_, settings, target="lab.test")
    with Session_() as s:
        argv = json.loads(s.get(Job, job_id).argv)
        assert argv[-1] == "127.0.0.1" and "lab.test" not in argv
