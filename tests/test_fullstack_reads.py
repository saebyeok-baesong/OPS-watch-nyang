"""풀스택 웹이 fullstack 토큰으로 읽는 장애 목록, 한 건, 일일 보고."""
from datetime import date

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from tests.conftest import FULLSTACK_TOKEN, TOKEN, WORKER_TOKEN


@pytest.fixture
def incidents(system, webhook) -> tuple[TestClient, dict[str, str]]:
    """한국 날짜 경계 양쪽에 걸친 장애 셋. 알림 이름 -> 장애 ID."""
    starts = {"MaemusaeUnhandledException": "2026-11-23T15:00:00.000Z",  # 11-24 00:00 KST
              "KubePodCrashLooping": "2026-11-23T14:59:59.000Z",  # 11-23 23:59 KST
              "KubePodOOMKilled": "2026-11-24T05:00:00.000Z"}  # 11-24 14:00 KST
    for alert in webhook["alerts"]:
        alert.update(status="firing", startsAt=starts[alert["labels"]["alertname"]])
    accepted = TestClient(create_app(system.api), headers=TOKEN).post("/api/v1/alerts/alertmanager", json=webhook).json()["accepted"]
    client = TestClient(create_app(system.api), headers=FULLSTACK_TOKEN)
    ids = {i["alertname"]: i["incident_id"] for i in client.get("/api/v1/incidents").json()["incidents"]}
    assert sorted(ids.values()) == sorted(accepted)
    return client, ids


def names(res) -> list[str]:
    assert res.status_code == 200, res.text
    return [i["alertname"] for i in res.json()["incidents"]]


def test_list_is_newest_first_and_cut_by_korean_date(incidents):
    client, _ = incidents
    assert names(client.get("/api/v1/incidents")) == ["KubePodOOMKilled", "MaemusaeUnhandledException", "KubePodCrashLooping"]
    assert names(client.get("/api/v1/incidents", params={"day": "2026-11-24"})) == ["KubePodOOMKilled", "MaemusaeUnhandledException"]
    assert names(client.get("/api/v1/incidents", params={"day": "2026-11-23"})) == ["KubePodCrashLooping"]
    assert names(client.get("/api/v1/incidents", params={"limit": 1})) == ["KubePodOOMKilled"]
    assert names(client.get("/api/v1/incidents", params={"status": "analyzed"})) == []
    assert client.get("/api/v1/incidents", params={"limit": 201}).status_code == 422


def test_one_incident_carries_the_ai_report(incidents, system):
    client, ids = incidents
    incident_id = ids["KubePodOOMKilled"]
    assert client.get(f"/api/v1/incidents/{incident_id}").json()["report"] is None, "분석 전에는 본문이 없다"

    worker = TestClient(create_app(system.api), headers=WORKER_TOKEN)
    saved = worker.put(f"/api/v1/incidents/{incident_id}/status", json={"status": "analyzed", "report": "## 원인\nOOM", "result": {}})
    assert saved.status_code == 200

    body = client.get(f"/api/v1/incidents/{incident_id}").json()
    assert (body["status"], body["report"]) == ("analyzed", "## 원인\nOOM")
    assert names(client.get("/api/v1/incidents", params={"status": "analyzed"})) == ["KubePodOOMKilled"]


def test_daily_report_has_that_days_incidents_and_the_posted_security_report(incidents, system):
    client, _ = incidents
    report = client.get("/api/v1/reports/daily/2026-11-24").json()
    assert [i["alertname"] for i in report["incidents"]] == ["KubePodOOMKilled", "MaemusaeUnhandledException"]
    assert report["security"] is None, "보안 보고가 아직 없다"

    day = date(2026, 11, 24)
    system.api.security.claim_report(day)
    assert client.get("/api/v1/reports/daily/2026-11-24").json()["security"] is None, "만드는 중인 보고는 내보내지 않는다"

    system.api.security.finish_report(day, {"trivy": {"HIGH": 2}}, 1, "HIGH 2건", ["이미지 올리기"], "M-1")
    security = client.get("/api/v1/reports/daily/2026-11-24").json()["security"]
    assert {k: security[k] for k in ("counts", "new_count", "summary", "top_actions")} == \
        {"counts": {"trivy": {"HIGH": 2}}, "new_count": 1, "summary": "HIGH 2건", "top_actions": ["이미지 올리기"]}
    assert security["posted_at"]


def test_only_the_fullstack_token_reads_the_list_and_daily_report(incidents, system):
    for headers in (TOKEN, WORKER_TOKEN, {}):
        other = TestClient(create_app(system.api), headers=headers)
        assert other.get("/api/v1/incidents").status_code == 401
        assert other.get("/api/v1/reports/daily/2026-11-24").status_code == 401


def test_one_incident_carries_its_history_oldest_first(incidents):
    client, ids = incidents
    history = client.get(f"/api/v1/incidents/{ids['MaemusaeUnhandledException']}").json()["history"]
    assert [(h["entry_type"], h["title"]) for h in history] == [
        ("alert", "MaemusaeUnhandledException 경보"), ("receive", "장애 접수"), ("receive", "근거 수집")]
    assert history[0]["occurred_at"] == "2026-11-23T15:00:00Z", "경보 행은 알림이 시작한 시각이다"
    assert all(h["event_id"] for h in history) and "detail_body" not in history[0], "원본 이벤트는 event_id 로 찾는다"
