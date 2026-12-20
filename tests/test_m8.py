"""M8: AI explanations/summary. The real anthropic SDK runs against a mock HTTP transport
(SIMULATED model answers), so the request we send is checked, not just our own code."""

import json
from pathlib import Path

import anthropic
import httpx2
import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from pentrace import ai
from pentrace.cli.main import app
from pentrace.core import assessments as svc
from pentrace.core import intel
from pentrace.dashboard import create_app
from pentrace.db import AuditLog, Evidence, Finding, make_session_factory
from tests.conftest import FIXTURES

GOOD = {
    "verdict": "supported",
    "explanation": [
        {"text": "The response reflects the q parameter unencoded.", "refs": ["E-0001"]},
        {"text": "It also proves remote code execution.", "refs": ["E-0099"]},  # invented
        {"text": "Users are affected.", "refs": []},  # uncited
    ],
    "false_positive_hints": [{"text": "Tentative confidence in the export.", "refs": ["e-0001"]}],
    "manual_checks": ["Repeat the request in a browser and check the encoding."],
}


class FakeClaude:
    """SIMULATED Messages API: records each request, replies with `answer`."""

    def __init__(self) -> None:
        self.requests: list[httpx2.Request] = []
        self.answer: dict = GOOD
        self.stop = "end_turn"
        self.status = 200

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        if self.status != 200:
            return httpx2.Response(
                self.status, json={"type": "error", "error": {"type": "x", "message": "nope"}}
            )
        text = [] if self.stop == "refusal" else [{"type": "text", "text": json.dumps(self.answer)}]
        return httpx2.Response(
            200,
            json={
                "id": "msg_test",
                "type": "message",
                "role": "assistant",
                "model": "claude-opus-5-5",
                "content": text,
                "stop_reason": self.stop,
                "stop_sequence": None,
                "usage": {"input_tokens": 1, "output_tokens": 1},
            },
        )

    def body(self, i: int = -1) -> dict:
        return json.loads(self.requests[i].content)


@pytest.fixture
def claude(monkeypatch):
    fake = FakeClaude()
    real = anthropic.Anthropic
    monkeypatch.setattr(
        anthropic,
        "Anthropic",
        lambda: real(
            api_key="test-key",
            max_retries=0,
            http_client=anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(fake)),
        ),
    )
    return fake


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


def test_explain_request_is_redacted_and_lists_what_is_sent(Session_, web):
    with Session_() as s:
        req = ai.explain_request(s.get(Finding, 1))
    assert req.refs == {"E-0001"} and req.target == "F-0001" and not req.notes
    assert (
        '<evidence id="E-0001" tool="burp"' in req.prompt and "Cross-site scripting" in req.prompt
    )
    assert "R0VUIC9zZWFyY2g" not in req.prompt  # base64 request with a session cookie: masked
    assert len(req.sha256) == 64


def test_explain_end_to_end_checks_citations_and_never_changes_status(Session_, web, claude):
    with Session_() as s:
        f = s.get(Finding, 1)
        req = ai.explain_request(f)
        result = ai.ask(s, req, "claude-opus-5-5")
        assert isinstance(result, ai.Explanation) and result.verdict == "supported"
        issues = ai.problems(result, req.refs)
        assert len(issues) == 2
        assert "E-0099" in issues[0] and issues[1].startswith("no citation")
        assert s.get(Finding, 1).status == "new"  # advice only
        log = s.query(AuditLog).filter_by(action="ai.request").one()
        detail = json.loads(log.detail)
        assert log.decision == "ok" and log.target == "F-0001"
        assert detail["sha256"] == req.sha256 and detail["refs"] == ["E-0001"]
        assert "Cross-site" not in log.detail  # the audit log keeps a hash, not the content
    body = claude.body()
    assert body["model"] == "claude-opus-5-5" and "tools" not in body  # cannot run anything
    assert body["output_config"]["effort"] == "high"
    assert body["output_config"]["format"]["type"] == "json_schema"
    assert body["fallbacks"] == "default"
    assert ai.FALLBACK_BETA in claude.requests[-1].headers["anthropic-beta"]
    assert ai.INSUFFICIENT in body["system"]
    assert body["messages"][0]["content"] == req.prompt


def test_no_intact_evidence_means_insufficient_and_nothing_sent(Session_, web, claude):
    with Session_() as s:
        Path(s.get(Evidence, 1).path).write_text("tampered")
        req = ai.explain_request(s.get(Finding, 1))
        assert req.refs == set() and "E-0001 left out" in req.notes[0]
        result = ai.ask(s, req, "claude-opus-5-5")
    assert result.verdict == ai.INSUFFICIENT and not claude.requests


@pytest.mark.parametrize(
    ("stop", "status", "message", "decision"),
    [
        ("refusal", 200, "declined", "refused"),
        ("end_turn", 401, "ant auth login", "error"),
        ("end_turn", 500, "API error 500", "error"),
    ],
)
def test_failures_are_reported_and_audited(Session_, web, claude, stop, status, message, decision):
    claude.stop, claude.status = stop, status
    with Session_() as s:
        with pytest.raises(ai.AIError, match=message):
            ai.ask(s, ai.explain_request(s.get(Finding, 1)), "claude-opus-5-5")
        assert s.query(AuditLog).filter_by(action="ai.request").one().decision == decision


def test_summary_skips_false_positives_and_says_what_was_left_out(Session_, web, monkeypatch):
    with Session_() as s:
        s.get(Finding, 2).status = "false_positive"
        s.commit()
        a = svc.get(s, "A-0001")
        req = ai.summary_request(s, a)
        assert req.refs == {"F-0001", "E-0001"} and "F-0002" not in req.prompt
        assert "unreviewed scanner output" in req.prompt
        monkeypatch.setattr(ai, "SUMMARY_BUDGET", 10)
        assert "left out" in ai.summary_request(s, a).notes[0]


def test_excerpt_keeps_lines_near_the_finding(tmp_path):
    big = tmp_path / "out.txt"
    lines = [f"noise line {i}" for i in range(5000)]
    lines[4000] = "GET /search?q=<script> 200 token=abc123"
    big.write_text("\n".join(lines))
    text = ai._excerpt(Evidence(path=str(big)), ["/search"])
    assert text.startswith("(excerpt of") and "/search" in text and "abc123" not in text
    assert "noise line 3997" in text and "noise line 10\n" not in text


def test_dashboard_sends_only_the_previewed_text(settings, web, claude, Session_):
    client = TestClient(create_app(settings, "tok"), base_url="http://127.0.0.1")
    h = {"Authorization": "Bearer tok"}
    assert client.get("/api/ai/explain/F-0001").status_code == 401
    p = client.get("/api/ai/explain/F-0001", headers=h).json()
    assert p["refs"] == ["E-0001"] and p["model"] == "claude-opus-5-5" and not claude.requests
    assert (
        client.post("/api/ai/explain/F-0001", headers=h, json={"sha256": "0" * 64}).status_code
        == 409
    )
    r = client.post("/api/ai/explain/F-0001", headers=h, json={"sha256": p["sha256"]})
    assert r.status_code == 200 and r.json()["result"]["verdict"] == "supported"
    assert claude.body()["messages"][0]["content"] == p["prompt"]
    claude.answer = {"verdict": "supported", "overview": [], "top_risks": [], "caveats": []}
    p = client.get("/api/ai/summary", headers=h).json()
    assert (
        client.post("/api/ai/summary", headers=h, json={"sha256": p["sha256"]}).status_code == 200
    )
    claude.status = 401
    r = client.post("/api/ai/summary", headers=h, json={"sha256": p["sha256"]})
    assert r.status_code == 502 and "ant auth login" in r.json()["detail"]


def test_cli_previews_and_asks_before_sending(settings, web, claude):
    runner = CliRunner()
    r = runner.invoke(app, ["ai", "explain", "F-0001", "--preview"])
    assert (
        r.exit_code == 0 and '<evidence id="E-0001"' in r.output and "nothing was sent" in r.output
    )
    r = runner.invoke(app, ["ai", "explain", "F-0001"], input="n\n")
    assert r.exit_code == 1 and "redacted" in r.output and not claude.requests
    r = runner.invoke(app, ["ai", "explain", "F-0001", "--yes"])
    assert r.exit_code == 0 and "Verdict: supported" in r.output and "E-0099" in r.output
    assert "never changes" in r.output and len(claude.requests) == 1
