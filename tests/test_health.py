"""Redis 나 DB 가 멈췄을 때 api 가 무엇을 받고 무엇을 거절하는지."""
import copy

import psycopg
import pytest
from fastapi.testclient import TestClient

from app.events import Event
from app.main import create_app
from tests.conftest import TOKEN

ALERTS = "/api/v1/alerts/alertmanager"


@pytest.fixture
def client(container):
    return TestClient(create_app(container), headers=TOKEN)


def redis_up(c, up: bool) -> None:
    c.redis.connection_pool.connection_kwargs["server"].connected = up


def incidents(c) -> int:
    with c.db.connection() as conn:
        return conn.execute("SELECT count(*) AS n FROM inf_incident_info").fetchone()["n"]


def one(webhook, **changes) -> dict:
    return {**copy.deepcopy(webhook), "alerts": [{**webhook["alerts"][0], **changes}]}


def test_alert_during_a_redis_outage_is_accepted_when_it_is_sent_again(container, client, webhook):
    redis_up(container, False)
    assert client.post(ALERTS, json=one(webhook)).status_code == 503
    assert incidents(container) == 0

    redis_up(container, True)
    assert len(client.post(ALERTS, json=one(webhook)).json()["accepted"]) == 1
    assert incidents(container) == 1 and container.queue.depth()["waiting"] == 1


def test_redis_dying_between_the_incident_and_the_job_leaves_neither(container, client, webhook, monkeypatch):
    create = container.store.create

    def create_then_redis_dies(*args):
        create(*args)
        redis_up(container, False)

    monkeypatch.setattr(container.store, "create", create_then_redis_dies)
    assert client.post(ALERTS, json=one(webhook)).status_code == 503
    assert incidents(container) == 0

    monkeypatch.undo()
    redis_up(container, True)
    assert len(client.post(ALERTS, json=one(webhook)).json()["accepted"]) == 1
    assert container.queue.depth()["waiting"] == 1


def test_resolution_during_a_redis_outage_is_not_lost(container, client, webhook):
    client.post(ALERTS, json=one(webhook))
    resolved = one(webhook, status="resolved", endsAt="2026-11-24T05:30:00Z")
    redis_up(container, False)
    assert client.post(ALERTS, json=resolved).status_code == 503
    redis_up(container, True)
    assert len(client.post(ALERTS, json=resolved).json()["resolved"]) == 1


def test_incident_with_history_cannot_be_discarded(container, client, webhook):
    [incident_id] = client.post(ALERTS, json=one(webhook)).json()["accepted"]
    container.events.emit(Event("inf.incident.opened", "장애 접수", incident_id, key="opened"))
    with pytest.raises(psycopg.errors.ForeignKeyViolation):
        container.store.discard(incident_id)


def test_redis_outage_keeps_the_pod_in_service_and_shows_in_metrics(container, client):
    assert 'dependency_up{name="redis"} 1.0' in client.get("/metrics").text
    redis_up(container, False)
    assert client.get("/livez").status_code == client.get("/readyz").status_code == 200
    metrics = client.get("/metrics")
    assert metrics.status_code == 200 and 'dependency_up{name="redis"} 0.0' in metrics.text


def test_database_outage_takes_the_pod_out_but_does_not_restart_it(container, client, monkeypatch):
    def refuse(*_a, **_k):
        raise psycopg.OperationalError("down")

    monkeypatch.setattr(container.db, "connection", refuse)
    assert client.get("/readyz").status_code == 503
    assert client.get("/livez").status_code == 200
