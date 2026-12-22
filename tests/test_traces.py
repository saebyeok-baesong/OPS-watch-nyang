"""OTLP 로 받은 트레이스를 와치냥 웹이 읽는다. 응답은 SPEC contracts/traces-read.md 의 스키마를 지킨다."""
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.proto.trace.v1.trace_pb2 import Span, Status

from app.incident import Incident
from app.main import create_app
from app.traces import KST
from tests.conftest import FULLSTACK_TOKEN, MAEMUSAE_TOKEN, ROOT
from tests.test_otlp import PROTOBUF, kv, resource

SCHEMA = {name: Draft202012Validator(json.loads((ROOT / f"tests/fixtures/{name}.schema.json").read_text()))
          for name in ("incident-traces", "trace", "daily-traces")}
NOW = datetime.now(timezone.utc).replace(microsecond=0)
ALERT = NOW - timedelta(minutes=10)
SERVER, CLIENT = Span.SPAN_KIND_SERVER, Span.SPAN_KIND_CLIENT


def span(n: int, at: datetime, ms: float, code: int | None = 200, route: str | None = "/api/orders/{order_id}",
         kind=SERVER, parent: int | None = None, trace: int | None = None, error: bool = False, **attrs) -> Span:
    start = int(at.timestamp() * 1e9)
    http = {"http.request.method": "GET", "http.route": route, "http.response.status_code": code,
            "request_id": f"req{n}", "client.address": "58.235.174.52", "user_agent.original": "Mozilla/5.0"} if kind == SERVER else {}
    return Span(trace_id=(trace or n).to_bytes(16, "big"), span_id=n.to_bytes(8, "big"),
                parent_span_id=parent.to_bytes(8, "big") if parent else b"", name=f"span {n}", kind=kind,
                start_time_unix_nano=start, end_time_unix_nano=start + int(ms * 1e6),
                status=Status(code=Status.STATUS_CODE_ERROR if error else Status.STATUS_CODE_UNSET),
                attributes=kv(**{k: v for k, v in {**http, **attrs}.items() if v is not None}))


def send(system, *spans: Span, scope="opentelemetry.instrumentation.fastapi") -> None:
    req = ExportTraceServiceRequest()
    g = req.resource_spans.add()
    g.resource.attributes.extend(resource())
    s = g.scope_spans.add()
    s.scope.name = scope
    s.spans.extend(spans)
    res = TestClient(create_app(system.api), headers=MAEMUSAE_TOKEN).post("/otlp/v1/traces", content=req.SerializeToString(),
                                                                          headers=PROTOBUF)
    assert res.status_code == 200


def incident(system, incident_id="inc1", app="api", started=ALERT, resolved: datetime | None = NOW) -> str:
    system.api.store.create(incident_id, "fp", Incident(
        alertname="MaemusaeHighErrorRate", alert_fingerprint=incident_id, app=app, namespace="maemusae", severity="warning",
        message="m", occurred_at=started))
    if resolved:
        system.api.store.resolve_alert(incident_id, resolved)
    return incident_id


def get(system, path: str, schema: str | None = None, status: int = 200) -> dict:
    res = TestClient(create_app(system.api), headers=FULLSTACK_TOKEN).get(path)
    assert res.status_code == status, res.text
    body = res.json()
    if schema:
        assert not list(SCHEMA[schema].iter_errors(body)), list(SCHEMA[schema].iter_errors(body))[0].message
    return body


def test_incident_lists_failed_and_slow_requests_in_its_window(system):
    """구간은 경보 5분 전부터 해소까지다. 그 밖의 요청과 서버가 아닌 span 은 세지 않는다."""
    send(system,
         span(1, ALERT - timedelta(minutes=4), 30, code=500),
         span(2, ALERT - timedelta(minutes=2), 2500),
         span(3, ALERT, 812.4, code=503),
         span(4, ALERT + timedelta(minutes=1), 5, code=404, route=None),
         span(5, ALERT + timedelta(minutes=2), 40, error=True),
         span(6, ALERT - timedelta(minutes=6), 9000, code=500),
         span(7, NOW + timedelta(seconds=1), 9000, code=500),
         span(8, ALERT, 7000, kind=CLIENT, parent=3, trace=3))
    body = get(system, f"/api/v1/incidents/{incident(system)}/traces?limit=2", "incident-traces")
    assert (body["service"], body["server_spans"], body["error_spans"], body["expired"]) == ("maemusae-api", 5, 3, False)
    assert [s["request_id"] for s in body["errors"]] == ["req5", "req3"], "오류는 최근 것부터"
    assert [s["request_id"] for s in body["slowest"]] == ["req2", "req3"]
    assert body["errors"][1] | {"start": None} == {
        "trace_id": f"{3:032x}", "span_id": f"{3:016x}", "request_id": "req3", "name": "span 3", "method": "GET",
        "route": "/api/orders/{order_id}", "status_code": 503, "start": None, "duration_ms": 812.4, "error": True,
        "status_message": None}
    assert body["start"] == (ALERT - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_incident_without_traces_says_so_instead_of_zero(system):
    assert get(system, f"/api/v1/incidents/{incident(system, app='web')}/traces", "incident-traces")["server_spans"] is None
    old = get(system, f"/api/v1/incidents/{incident(system, 'old', started=NOW - timedelta(days=31))}/traces", "incident-traces")
    assert (old["expired"], old["server_spans"]) == (True, 0)
    get(system, "/api/v1/incidents/nope/traces", status=404)
    get(system, f"/api/v1/incidents/{incident(system, 'big')}/traces?limit=51", status=422)


def test_a_trace_comes_whole_without_who_sent_it(system):
    send(system, span(11, ALERT, 812.4, code=500, trace=10))
    send(system, span(12, ALERT + timedelta(milliseconds=15), 760.2, kind=CLIENT, parent=11, trace=10,
                      **{"db.system": "postgresql"}), scope="opentelemetry.instrumentation.sqlalchemy")
    body = get(system, f"/api/v1/traces/{10:032x}", "trace")
    server, query = body["spans"]
    assert (server["parent_span_id"], query["parent_span_id"]) == (None, f"{11:016x}")
    assert (query["kind"], query["scope"], query["attrs"]) == ("client", "opentelemetry.instrumentation.sqlalchemy",
                                                                {"db.system": "postgresql"})
    assert "client.address" not in server["attrs"] and "user_agent.original" not in server["attrs"]
    assert server["attrs"]["request_id"] == "req11"
    get(system, f"/api/v1/traces/{99:032x}", status=404)
    get(system, "/api/v1/traces/not-a-trace", status=404)


def test_the_day_is_counted_by_route_in_korean_time(system):
    day = (NOW.astimezone(KST) - timedelta(days=1)).date()
    midnight = datetime.combine(day, datetime.min.time(), KST).astimezone(timezone.utc)
    send(system, *[span(20 + i, midnight + timedelta(minutes=i), ms) for i, ms in enumerate([10, 20, 30, 40, 1000])],
         span(30, midnight + timedelta(hours=1), 5, code=500),
         span(31, midnight + timedelta(hours=2), 7, code=404, route=None),
         span(32, midnight + timedelta(hours=3), 9, error=True, route="/api/auth/terms"),
         span(33, midnight - timedelta(seconds=1), 9, code=500))
    body = get(system, f"/api/v1/reports/daily/{day}/traces", "daily-traces")
    assert (body["start"][11:], body["server_spans"], body["error_spans"]) == ("15:00:00.000Z", 8, 2)
    orders, terms, unmatched = body["routes"]
    assert orders == {"method": "GET", "route": "/api/orders/{order_id}", "requests": 6, "server_errors": 1,
                      "error_rate": 0.1667, "p95_ms": 760.0, "max_ms": 1000.0}
    assert terms["server_errors"] == 0, "상태만 error 인 것은 5xx 로 세지 않는다"
    assert (unmatched["route"], unmatched["requests"]) == (None, 1), "경로가 맞지 않은 요청은 맨 뒤에 따로 센다"
    get(system, f"/api/v1/reports/daily/{day}/traces?service=maemusae-web", status=404)


@pytest.mark.parametrize("path", ["/api/v1/incidents/inc1/traces", f"/api/v1/traces/{1:032x}", "/api/v1/reports/daily/2026-12-21/traces"])
def test_only_the_web_reads_traces(system, path):
    assert TestClient(create_app(system.api), headers=MAEMUSAE_TOKEN).get(path).status_code == 401
