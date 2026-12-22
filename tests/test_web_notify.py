"""장애가 생기거나 바뀌면 와치냥 웹에 서명한 알림을 보낸다. 웹이 받지 못하면 늦춰서 다시 보낸다."""
import hashlib
import hmac
import json
from datetime import datetime, timezone

import httpx
import pytest

from app import web_notify
from app.incident import Incident
from app.web_notify import WebNotifier

SECRET = "web-secret"
URL = "http://watchnyang-web/api/ops/notifications"


class FakeWeb:
    def __init__(self):
        self.received: list[httpx.Request] = []
        self.status = 200

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if self.status is None:
            raise httpx.ConnectError("refused", request=request)
        self.received.append(request)
        return httpx.Response(self.status)

    def events(self) -> list[tuple[str, str]]:
        return [(json.loads(r.content)["display_id"], json.loads(r.content)["event"]) for r in self.received]


@pytest.fixture
def web() -> FakeWeb:
    return FakeWeb()


@pytest.fixture
def notifier(system, web) -> WebNotifier:
    return WebNotifier(system.api.db, httpx.Client(transport=httpx.MockTransport(web)), URL, SECRET, system.api.metrics)


def incident(system, incident_id: str) -> str:
    system.api.store.create(incident_id, "fp-" + incident_id, Incident(
        alertname="MaemusaeHighErrorRate", alert_fingerprint=incident_id, app="api", namespace="maemusae", severity="warning",
        message="m", occurred_at=datetime(2026, 12, 22, 5, tzinfo=timezone.utc)))
    return system.api.store.get(incident_id).display_id


def test_each_change_of_an_incident_is_told_once_and_signed(system, notifier, web):
    shown = incident(system, "inc1")
    notifier.notify()
    system.api.store.set_status("inc1", "analyzed", "보고서", {})
    system.api.store.resolve_alert("inc1", datetime(2026, 12, 22, 5, 20, tzinfo=timezone.utc))
    notifier.notify()
    system.api.store.save_metrics("inc1", {"status": "final"})
    notifier.notify()
    notifier.notify()
    assert web.events() == [(shown, "incident.created"), (shown, "incident.analyzed"), (shown, "incident.resolved"),
                            (shown, "incident.metrics_final")]

    request = web.received[1]
    body = json.loads(request.content)
    assert body == {"event_id": "inc1:incident.analyzed", "event": "incident.analyzed", "detected_at": body["detected_at"],
                    "incident_id": "inc1", "display_id": shown, "alertname": "MaemusaeHighErrorRate", "app": "api",
                    "namespace": "maemusae", "severity": "warning", "status": "analyzed",
                    "alert_started_at": "2026-12-22T05:00:00.000Z", "alert_resolved_at": "2026-12-22T05:20:00.000Z"}
    timestamp = request.headers["X-Watchnyang-Timestamp"]
    expected = hmac.new(SECRET.encode(), f"{timestamp}.".encode() + request.content, hashlib.sha256).hexdigest()
    assert request.headers["X-Watchnyang-Signature"] == f"sha256={expected}"
    assert request.headers["X-Watchnyang-Event-Id"] == "inc1:incident.analyzed"


def test_a_refused_notification_waits_and_is_sent_again(system, notifier, web):
    shown = incident(system, "inc1")
    incident(system, "inc2")
    web.status = 503
    notifier.notify()
    assert len(web.received) == 1, "웹이 받지 못하면 그 차례에는 더 보내지 않는다"
    web.status, web.received = 200, []
    notifier.notify()
    assert [e for _, e in web.events()] == ["incident.created"] and web.events()[0][0] != shown, "실패한 것은 늦춰서 보낸다"
    with system.db.connection() as conn:
        row = conn.execute("SELECT tries, last_error, next_at > now() AS later FROM inf_web_notification WHERE incident_id = 'inc1'").fetchone()
        assert (row["tries"], row["later"]) == (1, True) and "503" in row["last_error"]
        conn.execute("UPDATE inf_web_notification SET next_at = now()")
    notifier.notify()
    assert web.events()[-1] == (shown, "incident.created")


def test_it_gives_up_after_max_tries(system, notifier, web):
    incident(system, "inc1")
    web.status = None
    for _ in range(web_notify.MAX_TRIES + 2):
        notifier.notify()
        with system.db.connection() as conn:
            conn.execute("UPDATE inf_web_notification SET next_at = now()")
    with system.db.connection() as conn:
        assert conn.execute("SELECT tries, sent_at FROM inf_web_notification").fetchone() == {"tries": web_notify.MAX_TRIES, "sent_at": None}
    assert system.api.metrics.web_notified.labels(event="incident.created", outcome="dropped")._value.get() == 1


def test_old_incidents_are_not_told_when_first_turned_on(system, notifier, web):
    incident(system, "old")
    with system.db.connection() as conn:
        conn.execute("UPDATE inf_incident_info SET created_at = now() - interval '3 days'")
    notifier.notify()
    assert web.received == []


def test_two_pods_tell_once(system, notifier, web):
    incident(system, "inc1")
    other = WebNotifier(system.api.db, httpx.Client(transport=httpx.MockTransport(web)), URL, SECRET, system.api.metrics)
    notifier.notify()
    other.notify()
    assert len(web.received) == 1


def test_an_address_without_a_secret_is_refused(system):
    with pytest.raises(ValueError):
        WebNotifier(system.api.db, httpx.Client(), URL, "", system.api.metrics)
