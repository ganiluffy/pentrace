"""M5: web testing - httpsec (real, local server), WhatWeb/FFUF/ZAP/SQLMap (SIMULATED stand-ins),
the isolated-lab gate, a missing executable, and the is_lab migration."""

import importlib.util
import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from pentrace import tools as plugins
from pentrace.core import assessments as svc
from pentrace.core import intel, jobs
from pentrace.db import Assessment, Evidence, Finding, Job, make_engine, make_session_factory
from pentrace.tools.sqlmap.ingest import points
from tests.fixtures.fake_sqlmap import BLOCK

SECRET = "s3ss10n-T0KEN"  # noqa: S105 - test cookie value that must never be stored


@pytest.fixture
def Session_(settings):
    return make_session_factory(settings.db_path)


def _assessment(Session_, settings, **kw):
    with Session_() as s:
        a = svc.create(
            s,
            svc.AssessmentIn(
                name="Web", organization="o", authorized_by="t", targets=["127.0.0.1"], **kw
            ),
        )
        svc.set_active(settings, a)
        return a.id


@pytest.fixture
def web(Session_, settings):
    return _assessment(Session_, settings)


async def _run(Session_, settings, tool, profile, params, events=None):
    with Session_() as s:
        pv = intel.preview(s, settings, plugins.get(tool), profile, params)
        job = intel.start_job(s, settings, pv, timeout_s=60)
        job_id, argv = job.id, json.loads(job.argv)
    out = await intel.execute(Session_, job_id, (events if events is not None else []).append)
    assert out.job.status == "completed", (out.job.error, out.ingest_error)
    return out, argv


class Site(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/":
            self.send_response(302)
            self.send_header("Location", "/home")
        elif self.path == "/away":
            self.send_response(302)
            self.send_header("Location", "http://203.0.113.9/")
        else:
            self.send_response(200)
            self.send_header("Server", "Fake/1.2.3")
            self.send_header("Set-Cookie", f"sid={SECRET}; Path=/")
            self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<html><body>hi</body></html>")

    def log_message(self, *a) -> None:
        pass


@pytest.fixture
def site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


# --- httpsec (real, against a local server) --------------------------------------------------


async def test_httpsec_follows_in_scope_redirect_and_redacts_cookies(Session_, settings, web, site):
    events: list = []
    out, _ = await _run(Session_, settings, "httpsec", "check", {"url": site + "/"}, events)
    with Session_() as s:
        ids = {f.source_id for f in s.query(Finding)}
        assert {
            "httpsec:no-https",
            "httpsec:missing-csp",
            "httpsec:clickjacking",
            "httpsec:cookie-httponly-sid",
            "httpsec:version-server",
        } <= ids
        assert all(f.url == site + "/home" and f.status == "new" for f in s.query(Finding))
        result = Path(s.query(Evidence).filter_by(kind="json").one().path).read_text()
        assert SECRET not in result and "sid=<redacted>" in result
        assert SECRET not in "".join(f.description for f in s.query(Finding))
        stdout = s.query(Evidence).filter_by(kind="stdout").one()
        assert SECRET not in Path(stdout.path).read_text()
    assert any(e.kind == "job.finding" for e in events)


async def test_httpsec_does_not_follow_out_of_scope_redirect(Session_, settings, web, site):
    out, _ = await _run(Session_, settings, "httpsec", "check", {"url": site + "/away"})
    with Session_() as s:
        data = json.loads(Path(s.query(Evidence).filter_by(kind="json").one().path).read_text())
    assert data["blocked"][0]["url"] == "http://203.0.113.9/"
    assert data["final_url"] == site + "/away"  # stopped before the out-of-scope hop


# --- WhatWeb / FFUF (SIMULATED) --------------------------------------------------------------


async def test_whatweb_fingerprint(Session_, settings, web, fake_web):
    out, argv = await _run(Session_, settings, "whatweb", "passive", {"target": "127.0.0.1"})
    assert "-a" in argv and "1" in argv
    assert out.ingest.new_findings == 1
    with Session_() as s:
        f = s.query(Finding).one()
        assert f.severity == "info" and f.confidence == "tentative"
        assert "nginx/1.18.0" in f.description and "IP" not in f.description.split("\n- ")


async def test_ffuf_discovery(Session_, settings, web, fake_web, tmp_path):
    wl = tmp_path / "words.txt"
    wl.write_text("admin\nbackup\nnothing\n")
    events: list = []
    out, argv = await _run(
        Session_,
        settings,
        "ffuf",
        "dirs",
        {"url": "http://127.0.0.1/FUZZ", "wordlist": str(wl)},
        events,
    )
    assert argv[argv.index("-rate") + 1] == "10"  # the assessment's rate limit
    assert sum(e.kind == "job.found" for e in events) == 2
    assert any(e.kind == "job.progress" and e.data["percent"] == 100 for e in events)
    assert (out.ingest.new_findings, out.ingest.out_of_scope) == (1, 1)
    with Session_() as s:
        f = s.query(Finding).one()
        assert "403 http://127.0.0.1/admin" in f.description
        assert "203.0.113.9" not in f.description


# --- ZAP (SIMULATED) -------------------------------------------------------------------------


async def test_zap_baseline_plan_and_alerts(Session_, settings, web, fake_web):
    url = "http://127.0.0.1:8080/"
    with Session_() as s:
        pv = intel.preview(s, settings, plugins.get("zap"), "baseline", {"url": url})
        assert pv.built.parsed.impact != "intrusive" and pv.runnable
    out, argv = await _run(Session_, settings, "zap", "baseline", {"url": url})
    plan = yaml.safe_load(Path(argv[argv.index("-autorun") + 1]).read_text())
    assert Path(argv[argv.index("-autorun") + 1]).name == "plan.yaml"
    ctx = plan["env"]["contexts"][0]
    assert ctx["urls"] == [url] and ctx["includePaths"] == [r"http://127\.0\.0\.1:8080(/.*)?"]
    assert "activeScan" not in [j["type"] for j in plan["jobs"]]
    assert (out.ingest.new_findings, out.ingest.out_of_scope) == (2, 1)  # FP alert skipped
    with Session_() as s:
        csp = s.query(Finding).filter_by(source_id="zap:10038-1").one()
        assert (csp.severity, csp.confidence, csp.cwe) == ("medium", "firm", "CWE-693")
        assert "& more" in csp.description and "<p>" not in csp.description
        assert "cdn.example.org" not in csp.description
        ts = s.query(Finding).filter_by(source_id="zap:10096").one()
        assert (ts.severity, ts.confidence) == ("info", "tentative")
        assert all(f.status == "new" for f in s.query(Finding))


async def test_zap_full_is_intrusive_and_rate_limited(Session_, settings, fake_web):
    _assessment(Session_, settings, intrusive_allowed=True, rate_limit=4)
    with Session_() as s:
        pv = intel.preview(s, settings, plugins.get("zap"), "full", {"url": "http://127.0.0.1/"})
        assert pv.built.parsed.impact == "intrusive"
    out, argv = await _run(Session_, settings, "zap", "full", {"url": "http://127.0.0.1/"})
    plan = yaml.safe_load(Path(argv[argv.index("-autorun") + 1]).read_text())
    active = next(j for j in plan["jobs"] if j["type"] == "activeScan")
    assert active["parameters"]["delayInMs"] == 250
    with Session_() as s:
        assert s.query(Finding).filter_by(cwe="CWE-79").one().severity == "high"


def test_zap_url_is_scope_checked(Session_, settings, web, fake_web):
    with Session_() as s:
        pv = intel.preview(s, settings, plugins.get("zap"), "baseline", {"url": "http://10.9.9.9/"})
        assert not pv.runnable
        with pytest.raises(intel.StartError, match="out of scope"):
            intel.start_job(s, settings, pv)


def test_zap_report_import(Session_, settings, web, tmp_path):
    rep = tmp_path / "zap.json"
    rep.write_text(
        json.dumps(
            {
                "site": [
                    {
                        "alerts": [
                            {
                                "alertRef": "10020-1",
                                "alert": "Missing Anti-clickjacking Header",
                                "riskcode": "2",
                                "confidence": "2",
                                "cweid": "1021",
                                "instances": [{"uri": "http://127.0.0.1/"}],
                            }
                        ]
                    }
                ]
            }
        )
    )
    with Session_() as s:
        _, r = intel.import_file(s, settings, "zap", rep)
        assert r.new_findings == 1
        bad = tmp_path / "bad.json"
        bad.write_text("[]")
        with pytest.raises(intel.StartError, match="not a valid ZAP"):
            intel.import_file(s, settings, "zap", bad)


# --- SQLMap (SIMULATED, lab only) ------------------------------------------------------------


def test_sqlmap_block_parser():
    got = points(BLOCK)
    assert list(got) == [("id", "GET")]
    assert [t["Type"] for t in got[("id", "GET")]] == ["boolean-based blind", "time-based blind"]


def test_sqlmap_refused_outside_lab(Session_, settings, fake_web):
    _assessment(Session_, settings, intrusive_allowed=True)
    with Session_() as s:
        pv = intel.preview(
            s, settings, plugins.get("sqlmap"), "detect", {"url": "http://127.0.0.1/?id=1"}
        )
        with pytest.raises(intel.StartError, match="isolated lab"):
            intel.start_job(s, settings, pv)


async def test_sqlmap_in_lab(Session_, settings, fake_web):
    _assessment(Session_, settings, intrusive_allowed=True, is_lab=True)
    out, argv = await _run(
        Session_, settings, "sqlmap", "detect", {"url": "http://127.0.0.1/?id=1"}
    )
    assert "--banner" not in argv and argv[argv.index("--answers") + 1] == "follow=N"
    assert out.ingest.new_findings == 1
    with Session_() as s:
        f = s.query(Finding).one()
        assert (f.severity, f.cwe, f.confidence, f.status) == ("high", "CWE-89", "firm", "new")
        assert "time-based blind" in f.description
        assert s.query(Evidence).filter(Evidence.kind.like("%log")).count() == 1


# --- safety plumbing -------------------------------------------------------------------------


async def test_missing_executable_fails_the_job_cleanly(Session_, settings, web, tmp_path):
    with Session_() as s:
        job = Job(
            assessment_id=web,
            tool="zap",
            profile="baseline",
            argv=json.dumps([str(tmp_path / "no-such-zap.sh"), "-cmd"]),
            workdir=str(tmp_path),
        )
        s.add(job)
        s.commit()
        job_id = job.id
    job = await jobs.run(Session_, job_id, lambda e: None)
    assert job.status == "failed" and job.error


def test_is_lab_migration(settings):
    db = settings.db_path
    make_engine(db).dispose()
    with sqlite3.connect(db) as c:
        c.execute("ALTER TABLE assessments DROP COLUMN is_lab")
    with make_session_factory(db)() as s:  # old database: column added back
        assert s.query(Assessment).count() == 0
    with sqlite3.connect(db) as c:
        assert "is_lab" in [r[1] for r in c.execute("PRAGMA table_info(assessments)")]


# --- Playwright screenshot (needs: pip install -e ".[screenshot]" + browser) ----------------


@pytest.mark.skipif(
    importlib.util.find_spec("playwright") is None, reason="Playwright is not installed"
)
async def test_screenshot_blocks_out_of_scope(Session_, settings, web, site):
    out, _ = await _run(Session_, settings, "screenshot", "page", {"url": site + "/away"})
    with Session_() as s:
        assert s.query(Evidence).filter_by(kind="png").count() == 1
        stdout = Path(s.query(Evidence).filter_by(kind="stdout").one().path).read_text()
    assert "BLOCKED http://203.0.113.9/" in stdout
