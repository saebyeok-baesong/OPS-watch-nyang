"""인프라 이벤트 로그. 장애 화면 히스토리와 Loki 로 가는 JSON 줄이 설계(watchnyang-infra-events)와 같은지 본다."""
import json
import re
from datetime import datetime, timezone

import pytest

from app.approvals import handle_click
from app.events import EVENTS, Event, pseudonym_ref
from app.worker import process
from tests.conftest import INFRA_ROLE
from tests.test_pipeline import drain, evidence, post  # noqa: F401 - evidence 는 fixture
from tests.test_rollback import with_proposal

REQUIRED = {"schema_version", "event_id", "timestamp", "tenant_id", "service", "environment", "source", "category",
            "event_name", "level", "outcome", "actor", "privacy"}


def history(c, incident_id: str) -> list[dict]:
    with c.db.connection() as conn:
        return conn.execute("""SELECT entry_type, filter_group, title, actor_label, model, llm_call_id, detail_body
                               FROM inf_incident_history WHERE incident_id = %s ORDER BY occurred_at, id""",
                            (incident_id,)).fetchall()


def lines(capsys) -> list[dict]:
    return [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.startswith('{"schema_version"')]


def test_code_bug_incident_leaves_its_timeline(evidence, webhook, github, capsys):  # noqa: F811
    c = evidence
    [incident_id] = post(c, webhook, 0)["accepted"]
    drain(c)
    rows = history(c, incident_id)
    assert [r["detail_body"]["event_name"] for r in rows] == [
        "inf.alert.received", "inf.incident.opened", "inf.evidence.collected", "inf.ai.classified",
        "inf.ai.runbook_retrieved", "inf.ai.root_cause_analyzed", "inf.rollback.proposed", "inf.card.posted",
        "inf.incident.closed",
    ]
    by_name = {r["detail_body"]["event_name"]: r for r in rows}
    received = by_name["inf.alert.received"]["detail_body"]
    assert received["incident_id"].startswith("INF-") and received["level"] == "ERROR" and received["source"] == "collector"
    assert received["alert"]["name"] == "MaemusaeUnhandledException" and received["target"]["app"] == "api"
    assert received["deploy"]["previous"] and received["request_id"]
    rc = by_name["inf.ai.root_cause_analyzed"]
    assert (rc["entry_type"], rc["filter_group"], rc["actor_label"], rc["model"]) == ("ai_step", "ai", "AI 고성능 모델", "fake:heavy")
    assert rc["llm_call_id"] == rc["detail_body"]["ai"]["llm_call_id"]
    assert by_name["inf.rollback.proposed"]["detail_body"]["action"]["pr"] == github.pulls[0]["number"]
    closed = by_name["inf.incident.closed"]["detail_body"]
    started = datetime.fromisoformat(webhook["alerts"][0]["startsAt"])
    assert closed["meta"]["elapsed_sec"] == pytest.approx((datetime.now(timezone.utc) - started).total_seconds(), abs=60)
    logged = lines(capsys)
    assert [line["event_id"] for line in logged] == [r["detail_body"]["event_id"] for r in rows], "로그와 히스토리가 같은 이벤트다"
    assert all(REQUIRED <= line.keys() for line in logged)


def test_redelivered_message_does_not_repeat_the_timeline(evidence, webhook, github):  # noqa: F811
    c = evidence
    [incident_id] = post(c, webhook, 0)["accepted"]
    [(msg_id, job)] = list(c.queue.consume("w1", count=1, block_ms=10))
    process(c, msg_id, job)
    before = len(history(c, incident_id))
    process(c, msg_id, job)
    assert len(history(c, incident_id)) == before


def test_alertmanager_resending_an_open_alert_leaves_one_row(evidence, webhook):  # noqa: F811
    c = evidence
    [incident_id] = post(c, webhook, 0)["accepted"]
    for _ in range(3):
        assert post(c, webhook, 0)["already_open"] == [incident_id]
    names = [r["detail_body"]["event_name"] for r in history(c, incident_id)]
    assert names.count("inf.alert.deduplicated") == 1


def test_resolved_alert_is_on_the_timeline(evidence, webhook):  # noqa: F811
    c = evidence
    [incident_id] = post(c, webhook, 0)["accepted"]
    resolved = {**webhook["alerts"][0], "status": "resolved", "endsAt": "2026-11-24T05:30:00Z"}
    post_body = {**webhook, "alerts": [resolved]}
    from fastapi.testclient import TestClient

    from app.main import create_app
    from tests.conftest import TOKEN
    TestClient(create_app(c), headers=TOKEN).post("/api/v1/alerts/alertmanager", json=post_body)
    [row] = [r for r in history(c, incident_id) if r["detail_body"]["event_name"] == "inf.alert.resolved"]
    assert (row["entry_type"], row["filter_group"]) == ("resolved", "alert")


def test_clicks_are_recorded_with_a_pseudonym(container, github):
    with_proposal(container, github)
    handle_click(container, "inc1", "U-DEV", ["R-FULLSTACK"], "C", "M")
    handle_click(container, "inc1", "U-ALICE", [INFRA_ROLE], "C", "M")
    rows = history(container, "inc1")
    assert [r["detail_body"]["event_name"] for r in rows] == ["inf.rollback.clicked", "inf.rollback.clicked", "inf.rollback.merged"]
    denied, approved, merged = (r["detail_body"] for r in rows)
    assert denied["reason_code"] == "not_allowed" and denied["outcome"] == "failure"
    assert approved["action"]["result"] == "merged" and merged["action"]["pr"] == approved["action"]["pr"]
    assert re.fullmatch(r"op_v1_[0-9a-f]{64}", denied["actor"]["ref"]) and denied["actor"] != approved["actor"]
    assert "U-DEV" not in json.dumps(denied) and "U-ALICE" not in json.dumps(approved)


def test_click_on_unknown_incident_is_only_logged(container, capsys):
    handle_click(container, "nope", "U-ALICE", [INFRA_ROLE], "C", "M")
    [line] = lines(capsys)
    assert line["event_name"] == "inf.rollback.clicked" and line["reason_code"] == "unknown_incident"
    assert "incident_id" not in line


def test_registry_matches_the_design():
    assert len(EVENTS) == 24 and all(name.startswith("inf.") for name in EVENTS)
    with pytest.raises(ValueError):
        Event("inf.not.a.thing", "x")


# SPEC fixtures/events/pseudonym-vectors.json 의 운영자 항목. SPEC 이 바뀌면 같이 바꾼다
PSEUDONYM_VECTORS = [
    ("123456789012345678", "op_v1_a036e58af8514bbd388a90a0f2e6e45d500d2d1f68beb970348ffae518a3111b"),
    ("cli:김민규", "op_v1_4ce254a6e5b54bcec94f0f0dac1d4e1309e73b0f2c15b0533d504bbe8ec776d2"),
]


@pytest.mark.parametrize("raw,ref", PSEUDONYM_VECTORS)
def test_actor_pseudonym_matches_spec_vectors(raw, ref):
    key = b"watchnyang-spec-test-key-not-a-secret-v1"
    assert pseudonym_ref(key, "watchnyang-default", "op", raw) == ref
