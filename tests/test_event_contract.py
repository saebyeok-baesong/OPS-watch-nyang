"""OPS 가 내는 이벤트가 SPEC 공통 이벤트 형식 1.0 을 통과하는지 본다(contracts/common-event-format.md).

스키마가 모든 객체에 required 와 additionalProperties: false 를 걸어, 통과하면 키 구성도 같다.
다른 테스트가 낸 이벤트는 conftest 의 system fixture 가 끝날 때 같은 방법으로 검사한다.
"""
import httpx
import pytest
from fastapi.testclient import TestClient

from app.alerts import Alert
from app.approvals import handle_click, record_click
from app.events import Event, error_code
from app.main import alert_fields, create_app
from app.rollback import Approval, Status, open_pr
from app.worker import emit_card, process_analyze
from tests.conftest import INFRA_ROLE, TOKEN, format_errors
from tests.test_events import history, lines
from tests.test_pipeline import drain, evidence, post  # noqa: F401 - evidence 는 fixture
from tests.test_rollback import PLAN, incident, with_proposal


def payloads(c, incident_id: str) -> dict[str, dict]:
    return {r["detail_body"]["event_name"]: r["detail_body"] for r in history(c, incident_id)}


def test_incident_events_carry_their_values_in_the_common_shape(evidence, webhook):  # noqa: F811
    c = evidence
    [incident_id] = post(c, webhook, 0)["accepted"]
    [final] = drain(c)
    ev = payloads(c, incident_id)
    received, rc, closed = ev["inf.alert.received"], ev["inf.ai.root_cause_analyzed"], ev["inf.incident.closed"]
    assert received["actor"] == {"ref": None} and received["error"] == {"code": None}
    assert (received["infra"]["alert"]["group_size"], received["infra"]["alert"]["deduplicated"]) == (1, False)
    assert received["infra"]["deploy"]["deployed_at"] == "2026-11-24T05:08:00.000Z"
    assert set(received["security"].values()) == {None}
    assert ev["inf.evidence.collected"]["infra"]["evidence"] == {"has_stacktrace": True}
    assert ev["inf.ai.runbook_retrieved"]["infra"]["ai"]["doc_count"] == len(final["context_docs"])
    with c.db.connection() as conn:
        usd = conn.execute("SELECT usd FROM llm_calls WHERE llm_call_id = %s", (rc["infra"]["ai"]["llm_call_id"],)).fetchone()["usd"]
    assert rc["infra"]["ai"]["usd_micros"] == round(usd * 1_000_000) > 0
    assert closed["infra"]["reason_code"] == final["outcome"] == "analyzed"
    assert closed["infra"]["ai"]["spent_usd_micros"] == round(final["cost"]["usd"] * 1_000_000)


def test_failures_use_the_common_shape(system, webhook, monkeypatch):
    c = system
    c.use(infra=type("Down", (), {"history": lambda *_: (_ for _ in ()).throw(httpx.ConnectError("down"))})())
    body = {**webhook, "alerts": [webhook["alerts"][0]]}
    [incident_id] = TestClient(create_app(c.api), headers=TOKEN).post("/api/v1/alerts/alertmanager", json=body).json()["accepted"]
    [(msg_id, job)] = list(c.api.queue.consume("w1", count=1, block_ms=10))

    def broken(*_):
        raise RuntimeError("boom")

    monkeypatch.setattr("app.worker.run_graph", broken)
    process_analyze(c.worker, msg_id, job)
    emit_card(c.worker, incident_id, "C-INC", "")
    ev = payloads(c, incident_id)
    assert ev["inf.evidence.lookup_failed"]["error"] == {"code": "INFRA_HISTORY_HTTP"}
    assert ev["inf.incident.failed"]["error"] == {"code": "RUNTIME_ERROR"}
    assert ev["inf.card.post_failed"]["error"] == {"code": "DISCORD_POST"}


def test_refused_rollback_uses_the_common_shape(system, github):
    with_proposal(system)
    pr = open_pr(system.infra, "inc1", "INF-20261124-01", incident(), PLAN)
    record_click(system.approvals, "inc1", "U-ALICE", Approval(Status.REJECTED, "다른 파일도 바뀌었다", PLAN, pr))
    refused = payloads(system, "inc1")["inf.rollback.refused"]
    assert refused["infra"]["action"] == {"type": "rollback", "result": "rejected", "pr": pr.number}
    assert refused["infra"]["reason_code"] == "diff_problem"


def test_click_on_unknown_incident_does_not_copy_the_button_value(system, capsys):
    handle_click(system.approvals, "nope", "U-ALICE", [INFRA_ROLE], "C", "M")
    [line] = lines(capsys)
    assert format_errors(line) == []
    assert line["incident_id"] is None and "nope" not in str(line)


def test_alert_labels_outside_the_format_are_normalized(webhook):
    labels = {**webhook["alerts"][0]["labels"], "severity": "page", "pod": ""}
    fields = alert_fields(Alert.model_validate({**webhook["alerts"][0], "labels": labels}))
    assert fields["alert"]["severity"] == "unknown" and fields["target"]["pod"] is None


@pytest.mark.parametrize("name,code", [("RuntimeError", "RUNTIME_ERROR"), ("HTTPStatusError", "HTTP_STATUS_ERROR"),
                                       ("APIConnectionError", "API_CONNECTION_ERROR"), ("_Private", "PRIVATE")])
def test_exception_names_become_error_codes(name, code):
    assert error_code(type(name, (Exception,), {})()) == code


def test_key_outside_the_format_is_rejected():
    with pytest.raises(ValueError):
        Event("inf.incident.closed", ai={"usd": 0.1})
