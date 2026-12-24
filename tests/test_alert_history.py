import copy

from fastapi.testclient import TestClient

from app.main import create_app
from tests.conftest import EXTERNAL_TOKEN, FULLSTACK_TOKEN, TOKEN

URL = "/api/v1/alerts/history"


def rows(system) -> list[dict]:
    with system.db.connection() as conn:
        return conn.execute("SELECT * FROM inf_alert ORDER BY alert_fired_at, alert_id").fetchall()


def ops_down(webhook, **overrides) -> dict:
    alert = {**webhook["alerts"][0], "status": "firing", "fingerprint": "ops-down",
             "labels": {"alertname": "OpsApiDown", "namespace": "watchnyang", "severity": "critical"},
             "annotations": {"summary": "통합 API 가 응답하지 않습니다"}, "endsAt": "0001-01-01T00:00:00Z", **overrides}
    return {**webhook, "alerts": [alert]}


def test_alert_that_is_not_an_incident_is_kept_without_opening_one(system, webhook):
    client = TestClient(create_app(system.api), headers=TOKEN)
    assert client.post(URL, json=ops_down(webhook)).status_code == 204

    [row] = rows(system)
    assert (row["alert_name"], row["alert_severity"], row["alert_message"], row["alert_resolved_at"]) == \
        ("OpsApiDown", "critical", "통합 API 가 응답하지 않습니다", None)
    assert row["alert_payload"]["labels"]["namespace"] == "watchnyang"
    with system.db.connection() as conn:
        assert conn.execute("SELECT count(*) AS n FROM inf_incident_info").fetchone()["n"] == 0
    assert list(system.api.queue.consume("t", count=10, block_ms=10)) == []


def test_repeats_and_resolution_stay_one_row(system, webhook):
    client = TestClient(create_app(system.api), headers=TOKEN)
    firing = ops_down(webhook)
    resolved = ops_down(webhook, status="resolved", endsAt="2026-11-24T05:30:00Z")
    for body in (firing, firing, resolved, resolved, firing):
        assert client.post(URL, json=body).status_code == 204
    [row] = rows(system)
    assert row["alert_resolved_at"].isoformat() == "2026-11-24T05:30:00+00:00", "늦게 온 발생 알림이 해소를 되돌리지 않는다"

    client.post(URL, json=ops_down(webhook, startsAt="2026-11-24T07:00:00Z"))
    assert [r["alert_resolved_at"] is None for r in rows(system)] == [False, True], "다시 울리면 새 행이다"


def test_resolution_without_a_seen_firing_is_kept(system, webhook):
    TestClient(create_app(system.api), headers=TOKEN).post(
        URL, json=ops_down(webhook, status="resolved", endsAt="2026-11-24T05:30:00Z"))
    assert [r["alert_resolved_at"] is not None for r in rows(system)] == [True]


def test_history_joins_the_incident_of_the_same_alert(system, webhook):
    client = TestClient(create_app(system.api), headers=TOKEN)
    body = {**webhook, "alerts": [copy.deepcopy(webhook["alerts"][0])]}
    [incident_id] = client.post("/api/v1/alerts/alertmanager", json=body).json()["accepted"]
    client.post(URL, json=body)
    with system.db.connection() as conn:
        found = conn.execute("""SELECT i.incident_id FROM inf_alert a JOIN inf_incident_info i
                                ON i.alert_fingerprint = a.alert_fingerprint AND i.alert_started_at = a.alert_fired_at""").fetchall()
    assert [r["incident_id"] for r in found] == [incident_id]


def test_only_alertmanager_writes_history(system, webhook):
    for headers in ({}, FULLSTACK_TOKEN, EXTERNAL_TOKEN):
        assert TestClient(create_app(system.api), headers=headers).post(URL, json=webhook).status_code == 401
    assert rows(system) == []
