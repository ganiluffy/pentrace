from datetime import timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.exc import DatabaseError

from pentrace.core import assessments as svc
from pentrace.db import utcnow
from tests.conftest import fake_dns


def make(session, **kw):
    data = {
        "name": "Local Security Lab",
        "organization": "Home lab",
        "authorized_by": "Tester",
        "targets": ["127.0.0.1", "172.20.0.0/24"],
    } | kw
    return svc.create(session, svc.AssessmentIn(**data))


def test_create_and_lookup(session):
    a = make(session)
    assert a.code == "A-0001"
    assert {t.value for t in a.targets} == {"127.0.0.1", "172.20.0.0/24"}
    assert svc.get(session, "A-0001").id == a.id
    assert svc.get(session, "1").id == a.id
    assert svc.get(session, "Local Security Lab").id == a.id
    assert svc.recent_audit(session)[0].action == "assessment.create"


def test_duplicate_targets_are_merged(session):
    a = make(session, targets=["127.0.0.1", " 127.0.0.1"])
    assert len(a.targets) == 1


@pytest.mark.parametrize(
    "bad",
    [
        {"name": "   "},
        {"targets": []},
        {"targets": ["0.0.0.0/0"]},
        {"targets": ["127.0.0.1; rm -rf /"]},
        {"allowed_ports": "80;443"},
        {"valid_days": 0},
    ],
)
def test_invalid_input_rejected(session, bad):
    with pytest.raises(ValidationError):
        make(session, **bad)


def test_duplicate_name_rejected(session):
    make(session)
    with pytest.raises(ValueError, match="already exists"):
        make(session)


def test_authorize(session):
    a = make(session)
    svc.authorize(a)
    with pytest.raises(svc.NotAuthorized, match="intrusive"):
        svc.authorize(a, intrusive=True)
    with pytest.raises(svc.NotAuthorized, match="expired"):
        svc.authorize(a, now=utcnow() + timedelta(days=31))
    svc.close(session, a)
    with pytest.raises(svc.NotAuthorized, match="closed"):
        svc.authorize(a)


def test_authorize_category(session):
    a = make(session, categories=["network"])
    svc.authorize(a, category="network")
    with pytest.raises(svc.NotAuthorized, match="web"):
        svc.authorize(a, category="web")


def test_check_target_is_audited(session):
    a = make(session)
    assert svc.check_target(session, a, "127.0.0.1").allowed
    assert not svc.check_target(session, a, "8.8.8.8").allowed
    assert not svc.check_target(session, a, "x.lab", resolve=fake_dns({})).allowed
    log = svc.recent_audit(session, 3)
    assert [(r.target, r.decision) for r in log] == [
        ("x.lab", "blocked"),
        ("8.8.8.8", "blocked"),
        ("127.0.0.1", "allowed"),
    ]


def test_closed_assessment_blocks_checks(session):
    a = make(session)
    svc.close(session, a)
    d = svc.check_target(session, a, "127.0.0.1")
    assert not d.allowed and "closed" in d.reason


def test_audit_log_is_append_only(session):
    make(session)
    with pytest.raises(DatabaseError, match="append-only"):
        session.execute(text("UPDATE audit_log SET actor='x'"))
    session.rollback()
    with pytest.raises(DatabaseError, match="append-only"):
        session.execute(text("DELETE FROM audit_log"))


def test_active_assessment(session, settings):
    assert svc.get_active(session, settings) is None
    a = make(session)
    svc.set_active(settings, a)
    assert svc.get_active(session, settings).id == a.id
