"""매무새가 통합 API 로 바로 보내는 이벤트. category 로 나눠 원본을 저장하고 처음 받은 것만 센다."""
import copy
import time
import uuid

import pytest
from fastapi.testclient import TestClient
from psycopg_pool import ConnectionPool

from app.main import create_app
from app.metrics import Metrics
from tests.conftest import MAEMUSAE_TOKEN, WORKER_TOKEN
from tests.test_ingest import post  # noqa: F401 - fixture
from tests.test_pipeline import drain, evidence, post as post_alert  # noqa: F401 - evidence 는 fixture
from tests.test_security_incidents import LOCKED, security_event


def unhandled(**overrides) -> dict:
    e = copy.deepcopy(LOCKED)
    e.update(event_id=str(uuid.uuid4()), category="application", event_name="app.exception.unhandled", level="ERROR",
             outcome="failure", error={"code": "KEY_ERROR"}, security=dict.fromkeys(LOCKED["security"]), **overrides)
    e["infra"]["target"].update(namespace="maemusae", app="api", container="api", pod="api-7c9f8d6b5d-x2kqp")
    return e


def stored(c, table: str) -> list[tuple]:
    with c.db.connection() as conn:
        return [tuple(r.values()) for r in conn.execute(
            f"SELECT event_id::text, service, event_name, level, incident_id FROM {table} ORDER BY occurred_at, event_id")]


def metric(c, line: str) -> str | None:
    """line 으로 시작하는 줄의 값."""
    for row in c.api.metrics.render().decode().splitlines():
        if row.startswith(line + " "):
            return row.removeprefix(line + " ")
    return None


EXC = 'ingest_events_total{category="application",event_name="app.exception.unhandled",service="maemusae-api"}'
LOGIN = 'ingest_events_total{category="security",event_name="auth.login_failed",service="maemusae-api"}'


def test_events_go_to_the_table_of_their_category(post, system):  # noqa: F811
    exc, login = unhandled(), security_event(failed_count=1)
    assert post(exc, login, headers=MAEMUSAE_TOKEN).json() == {"stored": 0, "received": 2, "opened": []}
    assert stored(system, "inf_service_event") == [(exc["event_id"], "maemusae-api", "app.exception.unhandled", "ERROR", None)]
    assert stored(system, "sec_event") == [(login["event_id"], "maemusae-api", "auth.login_failed", "WARN", None)]
    assert (metric(system, EXC), metric(system, LOGIN)) == ("1.0", "1.0")


def test_the_same_event_is_stored_and_counted_once(post, system):  # noqa: F811
    exc = unhandled()
    post(exc, exc, headers=MAEMUSAE_TOKEN)
    post(exc, unhandled(), headers=MAEMUSAE_TOKEN)
    assert len(stored(system, "inf_service_event")) == 2
    assert metric(system, EXC) == "2.0"


def test_a_rejected_batch_stores_and_counts_nothing(post, system):  # noqa: F811
    assert post(unhandled(), unhandled(service="watchnyang-ops-api"), headers=MAEMUSAE_TOKEN).status_code == 400
    assert stored(system, "inf_service_event") == [] and metric(system, EXC) is None


def test_a_locked_account_is_stored_and_opens_an_incident(post, system):  # noqa: F811
    locked = security_event()
    assert post(locked, headers=MAEMUSAE_TOKEN).json()["opened"] == ["SEC-20261130-001"]
    assert [r[0] for r in stored(system, "sec_event")] == [locked["event_id"]]


def test_watchnyang_events_are_stored_too(evidence, webhook):  # noqa: F811
    post_alert(evidence, webhook, 0)
    drain(evidence)
    infra, audit = stored(evidence, "inf_service_event"), stored(evidence, "sec_event")
    assert {r[1] for r in infra + audit} == {"watchnyang-ops-api", "watchnyang-ops-worker"}
    assert "inf.alert.received" in {r[2] for r in infra} and "inf.card.posted" in {r[2] for r in audit}
    assert metric(evidence, 'ingest_events_total{category="infrastructure",event_name="inf.incident.opened",'
                            'service="watchnyang-ops-api"}') == "1.0"


SUMMARY = {"service": "maemusae-api", "window_end": "2026-12-15T05:12:00.000Z", "window_sec": 60, "requests": 1234,
           "server_errors": 5}


@pytest.fixture
def summary(system):
    client = TestClient(create_app(system.api))
    return lambda body, headers=MAEMUSAE_TOKEN: client.post("/api/v1/ingest/http-summary", json=body, headers=headers)


def test_a_summary_adds_to_the_counters(summary, system):
    assert (r := summary(SUMMARY)).status_code == 202 and r.json() == {"accepted": True}
    summary({**SUMMARY, "requests": 6, "server_errors": 0})
    assert metric(system, 'service_http_requests_total{service="maemusae-api"}') == "1240.0"
    assert metric(system, 'service_http_server_errors_total{service="maemusae-api"}') == "5.0"
    with system.db.connection() as conn:
        assert conn.execute("SELECT count(*) AS n FROM inf_service_event").fetchone()["n"] == 0


def test_a_quiet_minute_still_marks_the_summary_as_received(summary, system):
    received = 'service_http_summary_received_timestamp_seconds{service="maemusae-api"}'
    assert metric(system, received) is None, "한 번도 받지 않았으면 지표가 없어 경보가 울리지 않는다"
    before = time.time()
    summary({**SUMMARY, "requests": 0, "server_errors": 0})
    assert before <= float(metric(system, received)) <= time.time()


@pytest.mark.parametrize("bad", [
    {"server_errors": 1235}, {"requests": -1}, {"requests": 1.5}, {"requests": "12"}, {"window_sec": 0}, {"window_sec": 301},
    {"window_end": "2026-12-15T05:12:00"}, {"service": "watchnyang-ops-api"}, {"extra": 1},
])
def test_a_wrong_summary_is_422_and_counts_nothing(summary, system, bad):
    assert summary({**SUMMARY, **bad}).status_code == 422
    assert metric(system, 'service_http_requests_total{service="maemusae-api"}') is None


def test_only_maemusae_sends_summaries(summary):
    assert summary(SUMMARY, headers=WORKER_TOKEN).status_code == 401


def test_open_security_incidents_are_counted_at_scrape(post, system):  # noqa: F811
    reused = security_event(event_name="auth.refresh_reused", rule_id="A-03", failed_count=None, lock_threshold=None)
    post(security_event(), security_event(timestamp="2026-11-30T06:00:00.000Z"), reused, headers=MAEMUSAE_TOKEN)
    with system.db.connection() as conn:
        conn.execute("UPDATE sec_incident_info SET status = 'closed' WHERE incident_id = 'SEC-20261130-002'")
    assert metric(system, 'security_incidents_open{service="maemusae-api",severity="P4"}') == "1.0"
    assert metric(system, 'security_incidents_open{service="maemusae-api",severity="P2"}') == "1.0"


def test_metrics_are_served_while_the_database_is_down(system):
    down = ConnectionPool("postgresql://ops:ops@localhost:1/watchnyang", min_size=1, open=True)
    try:
        system.api.__dict__["metrics"] = Metrics(system.api.queue, system.api.redis, down)
        resp = TestClient(create_app(system.api)).get("/metrics")
    finally:
        down.close()
    assert resp.status_code == 200 and "ops_queue_waiting" in resp.text and "security_incidents_open" not in resp.text
