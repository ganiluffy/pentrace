"""M6: Burp issue import (XML export + extension JSON), the local API, display redaction."""

import http.client
import json
import threading
from pathlib import Path

import pytest

from pentrace import api as local_api
from pentrace.core import assessments as svc
from pentrace.core import intel
from pentrace.core.redact import MASK, redact
from pentrace.db import AuditLog, Finding, make_session_factory
from tests.conftest import FIXTURES

BURP_XML = FIXTURES / "burp_issues.xml"
B64_REQUEST = "R0VUIC9zZWFyY2g"  # start of the base64 request carrying the session cookie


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
        return a.id


def test_burp_xml_import(Session_, settings, web):
    with Session_() as s:
        job, r = intel.import_file(s, settings, "burp", BURP_XML)
        assert (r.new_findings, r.out_of_scope, r.hosts) == (2, 1, 1)  # false positive skipped
        xss = s.query(Finding).filter_by(severity="high").one()
        assert xss.title == "Cross-site scripting (reflected)" and xss.cwe == "CWE-79"
        assert (xss.confidence, xss.status, xss.tool) == ("firm", "new", "burp")
        assert xss.url == "http://127.0.0.1:3000/search" and xss.port == 3000
        assert "q URL parameter" in xss.description and "<b>" not in xss.description
        assert "& unsafely" in xss.description
        assert "Encode output" in xss.remediation
        assert "https://cwe.mitre.org/data/definitions/79.html" in xss.references.split("\n")
        info = s.query(Finding).filter_by(severity="info").one()
        assert info.confidence == "firm"
        text = " ".join(
            f"{f.description} {f.reproduction} {f.references}" for f in s.query(Finding)
        )
        assert B64_REQUEST not in text and "burpSECRET42" not in text

        _, again = intel.import_file(s, settings, "burp", BURP_XML)
        assert (again.new_findings, again.seen_again) == (0, 2)


def test_burp_import_rejects_bad_files(Session_, settings, web, tmp_path):
    xxe = tmp_path / "x.xml"
    xxe.write_text(
        '<?xml version="1.0"?><!DOCTYPE issues [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
        "<issues><issue><name>&e;</name></issue></issues>"
    )
    other = tmp_path / "o.xml"
    other.write_text("<report/>")
    with Session_() as s:
        for bad in (xxe, other):
            with pytest.raises(intel.StartError, match="not a valid Burp"):
                intel.import_file(s, settings, "burp", bad)


def test_redact_masks_secrets_for_display():
    raw = (
        "GET /?token=abc123&q=1 HTTP/1.1\r\n"
        "Authorization: Bearer eyJhbGciOi.secret\r\n"
        "Cookie: sid=s3cret; theme=dark\r\n"
        '\r\n{"password": "hunter2", "user": "bob"}\n' + BURP_XML.read_text()
    )
    out = redact(raw)
    for secret in ("abc123", "eyJhbGciOi.secret", "s3cret", "hunter2", B64_REQUEST):
        assert secret not in out
    assert "q=1" in out and '"user": "bob"' in out and "Bearer " + MASK in out


# --- local API -------------------------------------------------------------------------------


@pytest.fixture
def server(settings):
    srv = local_api.make_server(settings, 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1], local_api.token(settings)
    srv.shutdown()
    srv.server_close()


def call(port, method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    data = json.loads(r.read() or b"{}")
    c.close()
    return r.status, data


ISSUES = json.dumps(
    {
        "source": "pentrace-burp-extension",
        "issues": [
            {
                "name": "SQL injection",
                "baseUrl": "http://127.0.0.1:3000/rest/products/search",
                "severity": "HIGH",
                "confidence": "TENTATIVE",
                "detail": "The <b>q</b> parameter appears vulnerable.",
                "typeIndex": "1049088",
                "background": "SQL injection lets attackers ...",
                "remediationBackground": "Use parameterized queries.",
            },
            {"name": "Elsewhere", "baseUrl": "http://203.0.113.5/", "severity": "LOW"},
            {"name": "Nope", "baseUrl": "http://127.0.0.1/", "severity": "FALSE_POSITIVE"},
        ],
    }
)


def test_api_imports_extension_issues_with_dedupe(Session_, settings, web, server):
    port, tok = server
    auth = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}
    assert call(port, "GET", "/api/v1/health", headers=auth) == (
        200,
        {"ok": True, "assessment": "A-0001"},
    )
    status, data = call(port, "POST", "/api/v1/burp/issues", ISSUES, auth)
    assert status == 200 and (data["new"], data["out_of_scope"]) == (1, 1)
    status, data = call(port, "POST", "/api/v1/burp/issues", ISSUES, auth)
    assert (data["new"], data["seen_again"]) == (0, 1)
    with Session_() as s:
        f = s.query(Finding).one()
        assert (f.severity, f.confidence, f.status, f.seen_count) == ("high", "tentative", "new", 2)
        assert "parameterized" in f.remediation
    assert not list((settings.home / "incoming").iterdir())  # temp copies removed


def test_api_rejects_bad_requests(Session_, settings, web, server):
    port, tok = server
    auth = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}
    assert call(port, "GET", "/api/v1/health")[0] == 401
    assert call(port, "GET", "/api/v1/health", headers={"Authorization": "Bearer nope"})[0] == 401
    rebinding = {**auth, "Host": f"attacker.example:{port}"}
    assert call(port, "GET", "/api/v1/health", headers=rebinding)[0] == 403
    form = {**auth, "Content-Type": "text/plain"}
    assert call(port, "POST", "/api/v1/burp/issues", ISSUES, form)[0] == 415
    huge = {**auth, "Content-Length": str(local_api.MAX_BODY + 1)}
    assert call(port, "POST", "/api/v1/burp/issues", None, huge)[0] == 413
    status, data = call(port, "POST", "/api/v1/burp/issues", "{}", auth)
    assert status == 409 and "issues" in data["error"]
    assert call(port, "POST", "/api/v1/other", ISSUES, auth)[0] == 404
    with Session_() as s:
        assert s.query(AuditLog).filter_by(action="api.denied").count() == 2


def test_api_needs_an_active_assessment(settings, server):
    port, tok = server
    auth = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}
    status, data = call(port, "POST", "/api/v1/burp/issues", ISSUES, auth)
    assert status == 409 and "no active assessment" in data["error"]


def test_token_is_random_persistent_and_rotatable(settings):
    a = local_api.token(settings)
    assert len(a) >= 40 and local_api.token(settings) == a
    assert local_api.token(settings, rotate=True) != a
    assert Path(settings.home / "api.token").read_text().strip() != a
