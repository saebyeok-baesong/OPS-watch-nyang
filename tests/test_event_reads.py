"""시간 구간의 이벤트와 로그 줄을 와치냥 웹이 읽는다. 응답은 SPEC contracts/events-logs-read.md 의 스키마를 지킨다."""
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest
from opentelemetry.proto.common.v1.common_pb2 import AnyValue
from opentelemetry.proto.logs.v1.logs_pb2 import LogRecord
from referencing import Registry, Resource

from app.main import create_app
from tests.conftest import (APPROVALS_TOKEN, EXTERNAL_TOKEN, FULLSTACK_TOKEN, MAEMUSAE_TOKEN, ROOT, SECURITY_TOKEN, TOKEN,
                            WORKER_TOKEN)
from tests.test_ingest import event, post  # noqa: F401 - fixture
from tests.test_otlp import PROTOBUF, kv, resource
from tests.test_security_incidents import security_event
from tests.test_service_events import unhandled

COMMON = Resource.from_contents(json.loads((ROOT / "app/common-event-1.0.schema.json").read_text()))
SCHEMA = {name: Draft202012Validator(json.loads((ROOT / f"tests/fixtures/{name}-page.schema.json").read_text()),
                                     registry=COMMON @ Registry()) for name in ("events", "logs")}
DAY = {"start": "2026-11-30T00:00:00Z", "end": "2026-12-01T00:00:00Z"}
NOW = datetime.now(timezone.utc).replace(microsecond=0)
HOUR = {"start": (NOW - timedelta(hours=1)).isoformat(), "end": NOW.isoformat()}


@pytest.fixture
def read(system):
    client = TestClient(create_app(system.api), headers=FULLSTACK_TOKEN)

    def _read(name: str, status: int = 200, **params) -> dict:
        res = client.get(f"/api/v1/{name}", params={**(DAY if name == "events" else HOUR), **params})
        assert res.status_code == status, res.text
        if status == 200:
            errors = [e.message for e in SCHEMA[name].iter_errors(res.json())]
            assert not errors, errors
        return res.json()
    return _read


def ids(page: dict) -> list[str]:
    return [e["event"]["event_id"] for e in page["events"]]


def bodies(page: dict) -> list[str | None]:
    return [r["body"] for r in page["logs"]]


def line(body: str | None, at: datetime, severity="ERROR", trace: int | None = None, **attrs) -> LogRecord:
    return LogRecord(time_unix_nano=int(at.timestamp()) * 10**9, severity_text=severity,
                     body=None if body is None else AnyValue(string_value=body), attributes=kv(**attrs),
                     **({"trace_id": trace.to_bytes(16, "big"), "span_id": trace.to_bytes(8, "big")} if trace else {}))


def send(system, *records: LogRecord) -> None:
    req = ExportLogsServiceRequest()
    g = req.resource_logs.add()
    g.resource.attributes.extend(resource())
    s = g.scope_logs.add()
    s.scope.name = "app.error"
    s.log_records.extend(records)
    res = TestClient(create_app(system.api), headers=MAEMUSAE_TOKEN).post("/otlp/v1/logs", content=req.SerializeToString(),
                                                                          headers=PROTOBUF)
    assert res.status_code == 200, res.text


def pages(read, name: str, rows: str, **params) -> list[list[dict]]:
    out, cursor = [], {}
    while True:
        page = read(name, **params, **cursor)
        out.append(page[rows])
        if page["next_cursor"] is None:
            return out
        cursor = {"cursor": page["next_cursor"]}


def test_events_of_both_kinds_come_newest_first_as_they_were_sent(post, read):  # noqa: F811
    login = security_event("2026-11-30T05:00:00.000Z", failed_count=1)
    exc = unhandled(timestamp="2026-11-30T06:00:00.000Z")
    post(login, exc, headers=MAEMUSAE_TOKEN)
    page = read("events")
    assert [e["event"] for e in page["events"]] == [exc, login]
    assert (page["total"], page["start"], page["end"]) == (2, "2026-11-30T00:00:00.000Z", "2026-12-01T00:00:00.000Z")


def test_the_window_takes_its_start_and_leaves_its_end(post, read):  # noqa: F811
    edge = [unhandled(timestamp=t) for t in ("2026-11-29T23:59:59.999Z", "2026-11-30T00:00:00.000Z", "2026-11-30T23:59:59.999Z",
                                             "2026-12-01T00:00:00.000Z")]
    post(*edge, headers=MAEMUSAE_TOKEN)
    assert ids(read("events")) == [edge[2]["event_id"], edge[1]["event_id"]]


def test_a_security_event_names_the_incident_it_opened(post, read):  # noqa: F811
    locked, other = security_event(), security_event(failed_count=1)
    post(locked, other, headers=MAEMUSAE_TOKEN)
    page = read("events", incident_id="SEC-20261130-001")
    assert ids(page) == [locked["event_id"]]
    assert page["events"][0]["incident_ids"] == ["SEC-20261130-001"]
    assert page["events"][0]["event"]["incident_id"] is None
    assert page["total"] == 1


def test_an_infrastructure_event_is_found_by_its_incident_number(post, event, read):  # noqa: F811
    e = event(timestamp="2026-11-30T05:00:00.000Z")
    post(e, event(timestamp="2026-11-30T05:00:01.000Z", incident_id=None))
    page = read("events", incident_id=e["incident_id"])
    assert (ids(page), page["events"][0]["incident_ids"]) == ([e["event_id"]], [e["incident_id"]])


def test_event_conditions_all_apply_and_repeat(post, read):  # noqa: F811
    login, exc = security_event(failed_count=1), unhandled()
    post(login, exc, headers=MAEMUSAE_TOKEN)
    assert ids(read("events", category="security")) == [login["event_id"]]
    assert set(ids(read("events", category=["security", "application"]))) == {login["event_id"], exc["event_id"]}
    assert ids(read("events", level="ERROR")) == [exc["event_id"]]
    assert ids(read("events", event_name="auth.login_failed")) == [login["event_id"]]
    assert ids(read("events", event_name="auth.login_failed", level="ERROR")) == []
    assert read("events", service=["maemusae-api", "external"])["total"] == 2
    assert read("events", service="nobody") | {"start": None, "end": None} == {
        "start": None, "end": None, "total": 0, "events": [], "next_cursor": None}


def test_events_at_the_same_moment_are_paged_once_each(post, read):  # noqa: F811
    sent = [unhandled(timestamp="2026-11-30T05:00:00.000Z") for _ in range(3)] + [
        security_event("2026-11-30T05:00:00.000Z", failed_count=1) for _ in range(2)]
    post(*sent, headers=MAEMUSAE_TOKEN)
    got = pages(read, "events", "events", limit=2)
    assert [len(p) for p in got] == [2, 2, 1]
    assert [e["event"]["event_id"] for p in got for e in p] == sorted((e["event_id"] for e in sent), reverse=True)


def test_an_event_that_arrives_late_does_not_shift_the_next_page(post, read):  # noqa: F811
    old, new = unhandled(timestamp="2026-11-30T05:00:00.000Z"), unhandled(timestamp="2026-11-30T06:00:00.000Z")
    post(old, new, headers=MAEMUSAE_TOKEN)
    first = read("events", limit=1)
    post(unhandled(timestamp="2026-11-30T07:00:00.000Z"), headers=MAEMUSAE_TOKEN)
    second = read("events", limit=1, cursor=first["next_cursor"])
    assert (ids(first), ids(second), second["next_cursor"]) == ([new["event_id"]], [old["event_id"]], None)


def test_a_log_line_comes_without_who_sent_it(system, read):
    at = NOW - timedelta(minutes=5)
    send(system, line("처리하지 못한 예외", at, trace=7, request_id="req7",
                      **{"exception.type": "KeyError", "client.address": "58.235.174.52", "user_agent.original": "Mozilla/5.0"}))
    page = read("logs")
    [row] = page["logs"]
    assert row | {"log_id": None} == {
        "log_id": None, "time": at.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "severity": "ERROR", "logger": "app.error",
        "container": "api", "body": "처리하지 못한 예외", "request_id": "req7", "trace_id": f"{7:032x}", "span_id": f"{7:016x}",
        "attrs": {"exception.type": "KeyError"}}
    assert (page["service"], page["expired"], page["next_cursor"]) == ("maemusae-api", False, None)


def test_a_log_line_outside_a_request_has_no_ids(system, read):
    send(system, line(None, NOW - timedelta(minutes=5), request_id="-"))
    [row] = read("logs")["logs"]
    assert (row["body"], row["request_id"], row["trace_id"], row["span_id"], row["attrs"]) == (None, None, None, None, {})


def test_log_conditions_and_window(system, read):
    at = NOW - timedelta(minutes=5)
    send(system, line("a", at, trace=1, request_id="r1"), line("b", at + timedelta(seconds=1), severity="WARN", trace=2, request_id="r2"),
         line("시작", NOW - timedelta(hours=1), severity="INFO"), line("끝", NOW))
    assert bodies(read("logs")) == ["b", "a", "시작"]
    assert bodies(read("logs", severity=["WARN", "INFO"])) == ["b", "시작"]
    assert bodies(read("logs", request_id="r1")) == ["a"]
    assert bodies(read("logs", trace_id=f"{2:032x}")) == ["b"]
    assert bodies(read("logs", trace_id=f"{2:032x}", severity="ERROR")) == []


def test_log_lines_at_the_same_moment_are_paged_once_each(system, read):
    send(system, *(line(str(n), NOW - timedelta(minutes=5)) for n in range(5)))
    got = pages(read, "logs", "logs", limit=2)
    assert [[r["body"] for r in p] for p in got] == [["4", "3"], ["2", "1"], ["0"]]


def test_logs_older_than_they_are_kept_say_so(read):
    start = NOW - timedelta(days=31)
    page = read("logs", start=start.isoformat(), end=(start + timedelta(hours=1)).isoformat())
    assert (page["expired"], page["logs"]) == (True, [])


@pytest.mark.parametrize(("name", "params"), [
    ("events", {"start": "2026-11-30T00:00:00"}),  # 시간대가 없다
    ("events", {"start": DAY["end"]}),
    ("events", {"end": "2026-12-31T00:00:01Z"}),
    ("events", {"limit": 0}),
    ("events", {"limit": 201}),
    ("events", {"cursor": "아무거나"}),
    ("events", {"cursor": "MjAyNi0xMS0zMFQwMDowMDowMHwx"}),  # 2026-11-30T00:00:00|1
    ("events", {"category": "other"}),
    ("events", {"level": "CRITICAL"}),
    ("events", {"incident_id": "INC-20261130-001"}),
    ("events", {"event_name": "a\0"}),
    ("logs", {"start": (NOW - timedelta(hours=24, seconds=1)).isoformat()}),
    ("logs", {"severity": "FATAL"}),
    ("logs", {"trace_id": "xyz"}),
    ("logs", {"cursor": "MjAyNi0xMS0zMFQwMDowMDowMCswMDowMHx4"}),  # 2026-11-30T00:00:00+00:00|x
])
def test_a_wrong_condition_is_refused(read, name, params):
    assert read(name, status=422, **params)["detail"]


def test_the_longest_windows_are_allowed(read):
    read("events", end="2026-12-31T00:00:00Z")
    read("logs", start=(NOW - timedelta(hours=24)).isoformat())
    read("logs", status=404, service="nobody")


@pytest.mark.parametrize("token", [{}, TOKEN, SECURITY_TOKEN, WORKER_TOKEN, APPROVALS_TOKEN, MAEMUSAE_TOKEN, EXTERNAL_TOKEN])
@pytest.mark.parametrize("name", ["events", "logs"])
def test_only_the_web_reads(system, name, token):
    assert TestClient(create_app(system.api), headers=token).get(f"/api/v1/{name}", params=HOUR).status_code == 401
