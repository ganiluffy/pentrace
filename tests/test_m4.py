"""M4: TShark PCAP analysis, Nuclei JSONL, report import (OpenVAS / Nmap / Nuclei)."""

import json
from pathlib import Path

import pytest

from pentrace import tools as plugins
from pentrace.core import assessments as svc
from pentrace.core import commands, findings, intel, jobs
from pentrace.core import platform as plat
from pentrace.db import Asset, Evidence, Finding, Job, make_session_factory
from pentrace.tools.nuclei import parser as nuclei_parser
from pentrace.tools.tshark import ingest as tshark_ingest
from tests.conftest import FIXTURES
from tests.fixtures.make_pcap import PASSWORD, write_pcap

HAVE_TSHARK = plat.detect_tool(plugins.get("tshark")).installed  # type: ignore[arg-type]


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


def all_text(s) -> str:
    return "\n".join(
        f"{f.title} {f.description} {f.reproduction} {f.remediation}" for f in s.query(Finding)
    )


# --- TShark ---------------------------------------------------------------------------------


def test_live_capture_is_forbidden():
    parsed = commands.explain("tshark -i eth0")
    assert parsed.impact == "forbidden"


def test_tshark_is_offline_and_needs_existing_pcap(Session_, settings, lab, tmp_path, monkeypatch):
    monkeypatch.setattr(plat, "find_executable", lambda spec: "tshark")
    monkeypatch.setattr(plat, "tool_version", lambda path, args: (True, "TShark (Wireshark) 4.6.8"))
    with Session_() as s:
        pv = intel.preview(
            s,
            settings,
            plugins.get("tshark"),
            "cleartext",
            {"pcap": str(tmp_path / "missing.pcap")},
        )
        assert pv.runnable  # no network target needed
        with pytest.raises(intel.StartError, match="input file not found"):
            intel.start_job(s, settings, pv)


def test_tshark_ingest_from_recorded_output(Session_, settings, lab, tmp_path):
    """Real TShark 4.6.8 output for make_pcap (tabs, CRLF), recorded on Windows."""
    pcap = write_pcap(tmp_path / "c.pcap")
    out = tmp_path / "stdout.log"
    out.write_bytes(
        b"2\t10.0.0.9\t\t127.0.0.1\t\t21\tFTP\r\n"
        b"3\t10.0.0.9\t\t127.0.0.1\t\t80\tHTTP\r\n"
        b"5\t10.0.0.9\t\t203.0.113.5\t\t21\tFTP\r\n"
    )
    with Session_() as s:
        job = Job(
            assessment_id=lab,
            tool="tshark",
            profile="cleartext",
            workdir=str(tmp_path),
            argv=json.dumps(["tshark", "-r", str(pcap), "-n"]),
        )
        s.add(job)
        s.flush()
        r = tshark_ingest.ingest(s, job, out, [])
        assert (r.new_findings, r.out_of_scope, r.hosts) == (2, 1, 1)
        fs = findings.query(s, lab)
        assert {(f.port, f.severity, f.cwe) for f in fs} == {
            (21, "medium", "CWE-523"),
            (80, "medium", "CWE-523"),
        }
        assert "frames 2" in fs[0].description or "frames 3" in fs[0].description
        assert s.query(Evidence).filter_by(kind="pcap").one().sha256 == jobs.sha256_file(pcap)
        assert PASSWORD not in all_text(s)


@pytest.mark.skipif(not HAVE_TSHARK, reason="TShark is not installed")
async def test_real_tshark_cleartext(Session_, settings, lab, tmp_path):
    pcap = write_pcap(tmp_path / "creds.pcap")
    with Session_() as s:
        pv = intel.preview(s, settings, plugins.get("tshark"), "cleartext", {"pcap": str(pcap)})
        job_id = intel.start_job(s, settings, pv, timeout_s=120).id
    out = await intel.execute(Session_, job_id, lambda e: None)
    assert out.job.status == "completed", out.job.error
    assert (out.ingest.new_findings, out.ingest.out_of_scope) == (2, 1), out.ingest
    with Session_() as s:
        assert {f.title for f in s.query(Finding)} == {
            "Cleartext FTP credentials observed to 127.0.0.1:21/tcp",
            "Cleartext HTTP credentials observed to 127.0.0.1:80/tcp",
        }
        assert all(f.status == "new" for f in s.query(Finding))
        stdout = s.query(Evidence).filter_by(job_id=job_id, kind="stdout").one()
        assert PASSWORD not in Path(stdout.path).read_text()  # secrets never printed
        assert PASSWORD not in all_text(s)
        assert s.query(Evidence).filter_by(job_id=job_id, kind="pcap").count() == 1


# --- Nuclei ---------------------------------------------------------------------------------


def test_nuclei_live_parser():
    assert nuclei_parser.live('{"percent":"40","requests":"8","total":"20"}') == [
        ("job.progress", {"percent": 40.0, "remaining": None})
    ]
    ev = nuclei_parser.live(
        '{"template-id":"x","info":{"name":"X","severity":"high"},"matched-at":"http://h/"}'
    )
    assert ev == [("job.finding", {"severity": "high", "name": "X", "where": "http://h/"})]
    assert nuclei_parser.live("[INF] Templates loaded") == []
    assert nuclei_parser.live("{not json") == []


def test_nuclei_profiles_never_use_interactsh():
    p = plugins.get("nuclei")
    assert p is not None and all("-ni" in pr.args for pr in p.profiles)


async def test_nuclei_scan_streams_findings(Session_, settings, lab, fake_nuclei):
    with Session_() as s:
        pv = intel.preview(s, settings, plugins.get("nuclei"), "safe", {"target": "127.0.0.1"})
        job_id = intel.start_job(s, settings, pv, timeout_s=60).id
    events = []
    out = await intel.execute(Session_, job_id, events.append)
    assert out.job.status == "completed", out.job.error
    kinds = [e.kind for e in events]
    assert kinds.count("job.finding") == 3  # live, before ingest's scope filter
    assert any(e.kind == "job.progress" and e.data["percent"] == 100 for e in events)
    assert (out.ingest.new_findings, out.ingest.out_of_scope) == (2, 1)
    with Session_() as s:
        high = s.query(Finding).filter_by(severity="high").one()
        assert high.cve == "CVE-2021-41773" and high.cwe == "CWE-22" and high.cvss == 7.5
        assert high.confidence == "tentative" and high.status == "new"
        assert high.reproduction.startswith("curl ")
        assert s.query(Evidence).filter_by(job_id=job_id, kind="jsonl").count() == 1


# --- import ---------------------------------------------------------------------------------


def test_import_openvas(Session_, settings, lab):
    src = FIXTURES / "openvas_report.xml"
    with Session_() as s:
        job, r = intel.import_file(s, settings, "openvas", src)
        assert (r.new_findings, r.out_of_scope, r.hosts) == (4, 1, 1)  # FP skipped silently
        sev = {f.title: (f.severity, f.confidence) for f in s.query(Finding)}
        assert sev["Apache HTTP Server 2.4.49 Path Traversal"] == ("critical", "firm")
        assert sev["SSL/TLS: Report Weak Cipher Suites"] == ("medium", "firm")
        assert sev["TCP Timestamps Information Disclosure"] == ("low", "tentative")
        assert sev["OS Detection Consolidation and Reporting"] == ("info", "firm")
        crit = s.query(Finding).filter_by(severity="critical").one()
        assert crit.cve == "CVE-2021-41773" and crit.port == 80
        assert crit.remediation == "Update to version 2.4.51 or later."
        assert "httpd.apache.org" in crit.references
        assert s.query(Asset).one().hostname == "lab.test"
        ev = s.query(Evidence).filter_by(job_id=job.id).one()
        assert ev.kind == "import" and ev.sha256 == jobs.sha256_file(src)
        assert Path(ev.path).parent == Path(job.workdir)  # a copy, not the original
        assert job.profile == "import" and job.status == "completed"
        assert "import" in [x.action for x in svc.recent_audit(s)]

        _, again = intel.import_file(s, settings, "openvas", src)
        assert (again.new_findings, again.seen_again) == (0, 4)


def test_import_rejects_bad_files(Session_, settings, lab, tmp_path):
    xxe = tmp_path / "x.xml"
    xxe.write_text(
        '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
        "<report>&e;</report>"
    )
    with Session_() as s:
        with pytest.raises(intel.StartError, match="not a valid"):
            intel.import_file(s, settings, "openvas", xxe)
        with pytest.raises(intel.StartError, match="Supported"):
            intel.import_file(s, settings, "whatweb", xxe)
        with pytest.raises(intel.StartError, match="not found"):
            intel.import_file(s, settings, "openvas", tmp_path / "nope.xml")
        assert s.query(Job).count() == 0 and s.query(Finding).count() == 0


def test_import_nmap_skips_out_of_scope_hosts(Session_, settings, lab, tmp_path):
    xml = tmp_path / "scan.xml"
    xml.write_text(
        '<nmaprun version="7.95"><host><status state="up"/><address addr="127.0.0.1" '
        'addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/>'
        '<service name="ssh" method="probed"/></port></ports></host>'
        '<host><status state="up"/><address addr="8.8.8.8" addrtype="ipv4"/></host>'
        "<runstats><finished/></runstats></nmaprun>"
    )
    with Session_() as s:
        _, r = intel.import_file(s, settings, "nmap", xml)
        assert (r.hosts, r.out_of_scope, r.new_findings) == (1, 1, 1)
        assert [a.address for a in s.query(Asset)] == ["127.0.0.1"]


def test_import_cli(settings, lab):
    from tests.test_cli_intel import run

    r = run("import", "openvas", str(FIXTURES / "openvas_report.xml"))
    assert r.exit_code == 0, r.output
    assert "4 new finding(s)" in r.output and "1 result(s) outside scope skipped" in r.output
    assert "CRITICAL" in run("findings").output
