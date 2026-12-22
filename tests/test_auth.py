"""토큰마다 부를 수 있는 API 가 다르다."""
from fastapi.testclient import TestClient

from app.main import create_app
from tests.conftest import EXTERNAL_TOKEN, FULLSTACK_TOKEN, TOKEN


def test_fullstack_token_only_reads_incidents(system, webhook):
    incident_id = TestClient(create_app(system.api), headers=TOKEN).post("/api/v1/alerts/alertmanager", json=webhook).json()["accepted"][0]
    client = TestClient(create_app(system.api), headers=FULLSTACK_TOKEN)

    res = client.get(f"/api/v1/incidents/{incident_id}")
    assert res.status_code == 200 and res.json()["incident_id"] == incident_id

    refused = {
        "alerts": client.post("/api/v1/alerts/alertmanager", json=webhook),
        "events": client.post("/api/v1/events", json={"events": []}),
        "security": client.post("/api/v1/security/kube-bench", json={}),
        "status": client.put(f"/api/v1/incidents/{incident_id}/status", json={}),
        "save metrics": client.post("/api/v1/incidents/metrics/save-finished"),
        "actions": client.post(f"/api/v1/incidents/{incident_id}/actions/rollback", json={}),
    }
    assert {name: r.status_code for name, r in refused.items()} == dict.fromkeys(refused, 401), "조회 말고는 아무것도 바꾸지 못한다"


def test_empty_fullstack_token_lets_nobody_in(system, webhook):
    """FULLSTACK_TOKEN 을 넣지 않은 환경에서 빈 토큰으로 조회할 수 없다."""
    system.api.settings.fullstack_token = ""
    incident_id = TestClient(create_app(system.api), headers=TOKEN).post("/api/v1/alerts/alertmanager", json=webhook).json()["accepted"][0]
    for header in ("", "Bearer ", "Bearer"):
        res = TestClient(create_app(system.api), headers={"Authorization": header}).get(f"/api/v1/incidents/{incident_id}")
        assert res.status_code == 401, header


def test_external_token_only_sends_events_summaries_and_security_reports(system, webhook):
    """클러스터 밖에서 ALB 로 들어오는 토큰이다. 보내기만 하고 읽거나 바꾸지 못한다."""
    incident_id = TestClient(create_app(system.api), headers=TOKEN).post("/api/v1/alerts/alertmanager", json=webhook).json()["accepted"][0]
    client = TestClient(create_app(system.api), headers=EXTERNAL_TOKEN)

    assert client.post("/api/v1/events", json={"events": []}).status_code == 200
    assert client.post("/api/v1/security/gitleaks", json={"target": "x", "report": []}).status_code == 202
    summary = {"service": "external", "window_end": "2026-12-22T01:00:00Z", "window_sec": 60, "requests": 10, "server_errors": 1}
    assert client.post("/api/v1/ingest/http-summary", json=summary).status_code == 202
    assert client.post("/api/v1/ingest/http-summary", json={**summary, "service": "maemusae-api"}).status_code == 422, "매무새 요약인 척 못 한다"

    refused = {
        "alerts": client.post("/api/v1/alerts/alertmanager", json=webhook),
        "read": client.get(f"/api/v1/incidents/{incident_id}"),
        "list": client.get("/api/v1/incidents"),
        "otlp": client.post("/otlp/v1/traces", content=b""),
        "status": client.put(f"/api/v1/incidents/{incident_id}/status", json={}),
        "actions": client.post(f"/api/v1/incidents/{incident_id}/actions/rollback", json={}),
    }
    assert {name: r.status_code for name, r in refused.items()} == dict.fromkeys(refused, 401)


def test_empty_external_token_lets_nobody_in(system):
    system.api.settings.external_token = ""
    for header in ("", "Bearer ", "Bearer"):
        res = TestClient(create_app(system.api), headers={"Authorization": header}).post("/api/v1/events", json={"events": []})
        assert res.status_code == 401, header
