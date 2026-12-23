"""보안 사건(OPS #13). 규칙에 맞는 이벤트를 받으면 통합 API 가 사건을 하나 만든다."""
import copy
import json
import uuid

import pytest
from alembic import command
from alembic.config import Config

from app.approvals import handle_click
from app.db import MIGRATIONS, connect
from tests.conftest import INFRA_ROLE, MAEMUSAE_TOKEN, ROOT, settings
from tests.test_ingest import post  # noqa: F401 - fixture
from tests.test_rollback import with_proposal

LOCKED = json.loads((ROOT / "tests/fixtures/security-event.json").read_text())


def security_event(timestamp="2026-11-30T05:12:30.120Z", event_name="auth.login_failed", **security) -> dict:
    e = copy.deepcopy(LOCKED)
    e.update(event_id=str(uuid.uuid4()), timestamp=timestamp, event_name=event_name)
    e["security"].update(security)
    return e


def incidents(c) -> list[dict]:
    with c.db.connection() as conn:
        return conn.execute(
            """SELECT i.incident_id, i.service, i.rule_id, i.severity, i.status, s.data_exposure, h.entry_type, h.audit_event_id::text
               FROM sec_incident_info i JOIN sec_incident_summary s USING (incident_id) JOIN sec_incident_history h USING (incident_id)
               ORDER BY i.incident_id""").fetchall()


def test_account_lock_opens_one_incident_however_often_it_arrives(post, system):  # noqa: F811
    locked = security_event()
    assert post(locked, headers=MAEMUSAE_TOKEN).json()["opened"] == ["SEC-20261130-001"]
    assert post(locked, locked, headers=MAEMUSAE_TOKEN).json()["opened"] == []
    assert incidents(system) == [{"incident_id": "SEC-20261130-001", "service": "maemusae-api", "rule_id": "A-01",
                                  "severity": "P4", "status": "detected", "data_exposure": "unknown",
                                  "entry_type": "detection", "audit_event_id": locked["event_id"]}]


@pytest.mark.parametrize("security", [
    {"failed_count": 3},  # 아직 잠기지 않았다
    {"failed_count": None, "lock_threshold": None},  # 잠긴 계정에 다시 로그인했다
    {"rule_id": None},
])
def test_failures_that_do_not_lock_open_nothing(post, system, security):  # noqa: F811
    assert post(security_event(**security), headers=MAEMUSAE_TOKEN).json()["opened"] == []
    assert incidents(system) == []


def test_refresh_token_reuse_is_p2(post, system):  # noqa: F811
    reused = security_event(event_name="auth.refresh_reused", rule_id="A-03", failed_count=None, lock_threshold=None,
                            revoked_count=4)
    post(reused, headers=MAEMUSAE_TOKEN)
    assert [(r["rule_id"], r["severity"]) for r in incidents(system)] == [("A-03", "P2")]


def test_numbers_follow_the_korean_date(post, system):  # noqa: F811
    resp = post(security_event("2026-11-30T14:59:59.000Z"), security_event("2026-11-30T15:00:00.000Z"),
                security_event("2026-11-30T16:00:00.000Z"), headers=MAEMUSAE_TOKEN)
    assert resp.json()["opened"] == ["SEC-20261130-001", "SEC-20261201-001", "SEC-20261201-002"]


def test_another_service_cannot_claim_to_be_maemusae(post, system):  # noqa: F811
    assert post(security_event()).status_code == 400
    assert post(security_event(), origin={"namespace": "watchnyang", "container": "worker"}).status_code == 400
    assert post(security_event(), origin={"namespace": "maemusae", "container": "api"}).status_code == 400
    assert incidents(system) == []


def test_unauthorized_rollback_click_opens_an_incident(system, github):
    with_proposal(system)
    handle_click(system.approvals, "inc1", "U-DEV", ["R-FULLSTACK"], "C", "M")
    handle_click(system.approvals, "inc1", "U-ALICE", [INFRA_ROLE], "C", "M")
    assert [(r["service"], r["rule_id"], r["severity"]) for r in incidents(system)] == [("watchnyang-ops-approvals", "W-01", "P3")]


def alembic() -> Config:
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(MIGRATIONS / "security"))
    cfg.attributes["connect"] = lambda: connect(settings(), options="-c search_path=security,public")
    return cfg


def test_old_inc_numbers_become_sec_and_numbering_continues(post, system):  # noqa: F811
    post(security_event(), security_event(), headers=MAEMUSAE_TOKEN)
    try:
        command.downgrade(alembic(), "s0004")
        assert [r["incident_id"] for r in incidents(system)] == ["INC-20261130-001", "INC-20261130-002"]
    finally:
        command.upgrade(alembic(), "head")
    assert [r["incident_id"] for r in incidents(system)] == ["SEC-20261130-001", "SEC-20261130-002"]
    assert post(security_event(), headers=MAEMUSAE_TOKEN).json()["opened"] == ["SEC-20261130-003"]
