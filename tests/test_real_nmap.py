"""Real Nmap, no simulation: scans a listener this test opens on 127.0.0.1.

Skipped when Nmap is not installed. CI (Ubuntu) installs Nmap so this always runs there.
"""

import socket

import pytest

from pentrace import tools as plugins
from pentrace.core import assessments as svc
from pentrace.core import intel
from pentrace.core import platform as plat
from pentrace.db import Asset, Service, make_session_factory

pytestmark = pytest.mark.skipif(
    not plat.detect_tool(plugins.get("nmap")).installed,  # type: ignore[arg-type]
    reason="Nmap is not installed",
)


async def test_real_nmap_finds_local_listener(settings):
    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        port = srv.getsockname()[1]
        Session_ = make_session_factory(settings.db_path)
        with Session_() as s:
            a = svc.create(
                s,
                svc.AssessmentIn(
                    name="Real", organization="o", authorized_by="t", targets=["127.0.0.1"]
                ),
            )
            svc.set_active(settings, a)
            pv = intel.preview(
                s,
                settings,
                plugins.get("nmap"),
                "services",
                {"target": "127.0.0.1", "ports": str(port)},
            )
            job_id = intel.start_job(s, settings, pv, timeout_s=300).id
        out = await intel.execute(Session_, job_id, lambda e: None)
    assert out.job.status == "completed", out.job.error
    assert out.ingest_error == "" and out.job.tool_version
    with Session_() as s:
        assert s.query(Asset).one().address == "127.0.0.1"
        assert s.query(Service).filter_by(port=port, protocol="tcp").count() == 1
