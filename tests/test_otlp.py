"""매무새가 OTLP/HTTP 로 보낸 로그, 트레이스, 지표를 받아 inf_telemetry 에 쓴다(SPEC contracts/service-otlp.md)."""
import gzip
import json
from datetime import date, timedelta

import httpx
import pytest
from fastapi.testclient import TestClient
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest, ExportLogsServiceResponse
from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import ExportMetricsServiceRequest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.proto.common.v1.common_pb2 import AnyValue, KeyValue
from opentelemetry.proto.logs.v1.logs_pb2 import LogRecord
from opentelemetry.proto.metrics.v1.metrics_pb2 import HistogramDataPoint, Metric
from opentelemetry.proto.trace.v1.trace_pb2 import Span, Status

from app import db
from app.main import create_app
from tests.conftest import FULLSTACK_TOKEN, MAEMUSAE_TOKEN, settings

PROTOBUF = {"Content-Type": "application/x-protobuf"}
TRACE = bytes.fromhex("4bf92f3577b34da6a3ce929d0e0e4736")
SPAN = bytes.fromhex("00f067aa0ba902b7")
T0 = 1_766_293_200_000_000_000  # 2025-12-21T05:00:00Z


def kv(**values) -> list[KeyValue]:
    out = []
    for k, v in values.items():
        value = AnyValue(int_value=v) if isinstance(v, int) else AnyValue(string_value=v)
        out.append(KeyValue(key=k, value=value))
    return out


def resource(**override) -> list[KeyValue]:
    attrs = {"service.name": "maemusae-api", "service.instance.id": "api-7c9d4b-x2k8q", "service.version": "ab12cd3",
             "deployment.environment.name": "production", "k8s.namespace.name": "maemusae", "k8s.pod.name": "api-7c9d4b-x2k8q",
             "k8s.container.name": "api", "k8s.cluster.name": "maemusae", **override}
    return [KeyValue(key=k, value=AnyValue(string_value=v)) for k, v in attrs.items() if v is not None]


def logs(*groups: list[KeyValue]) -> ExportLogsServiceRequest:
    req = ExportLogsServiceRequest()
    for attrs in groups:
        g = req.resource_logs.add()
        g.resource.attributes.extend(attrs)
        s = g.scope_logs.add()
        s.scope.name = "app.error"
        s.log_records.append(LogRecord(
            time_unix_nano=T0, severity_number=17, severity_text="ERROR", trace_id=TRACE, span_id=SPAN,
            body=AnyValue(string_value="주문 조회 실패 kim@example.com Bearer abc.def"),
            attributes=kv(request_id="9f1c2d7e4b6a", **{"exception.type": "KeyError",
                                                        "exception.stacktrace": "KeyError: 010-1234-5678"})))
    return req


FORWARD = {"prometheus_url": "http://prometheus:9090", "loki_url": "http://loki:3100", "otlp_logs_to_loki": True}


@pytest.fixture
def client(system) -> TestClient:
    system.api.settings = system.api.settings.model_copy(update=FORWARD)
    return TestClient(create_app(system.api), headers=MAEMUSAE_TOKEN)


def stored(system, type_: str) -> list[dict]:
    with system.db.connection() as conn:
        return [r["data"] for r in conn.execute("SELECT data FROM inf_telemetry WHERE type = %s ORDER BY time", (type_,))]


def batches(system) -> list[str]:
    with system.db.connection() as conn:
        return [r["signal"] for r in conn.execute("SELECT signal FROM inf_telemetry_batch ORDER BY batch_id")]


def test_logs_are_stored_masked_and_queued_for_alloy(system, client):
    res = client.post("/otlp/v1/logs", content=gzip.compress(logs(resource()).SerializeToString()),
                      headers={**PROTOBUF, "Content-Encoding": "gzip"})
    assert res.status_code == 200, res.text
    assert res.headers["content-type"] == "application/x-protobuf"
    assert not ExportLogsServiceResponse.FromString(res.content).HasField("partial_success")
    [row] = stored(system, "log")
    assert row == {"service": "maemusae-api", "instance": "api-7c9d4b-x2k8q", "container": "api", "scope": "app.error",
                   "severity": "ERROR", "body": "주문 조회 실패 k***@example.com [REDACTED]",
                   "attrs": {"request_id": "9f1c2d7e4b6a", "exception.type": "KeyError",
                             "exception.stacktrace": "KeyError: [전화번호]"},
                   "trace_id": TRACE.hex(), "span_id": SPAN.hex()}
    assert batches(system) == ["logs"]
    with system.db.connection() as conn:
        payload = conn.execute("SELECT payload FROM inf_telemetry_batch").fetchone()["payload"]
    assert b"kim@" not in payload and b"abc.def" not in payload, "Alloy 로 넘기는 원본도 가린 뒤의 값이다"


def test_a_bad_resource_group_is_dropped_and_reported_the_rest_is_kept(system, client):
    req = logs(resource(), resource(**{"k8s.container.name": None}), resource(**{"service.name": "other"}))
    res = client.post("/otlp/v1/logs", content=req.SerializeToString(), headers=PROTOBUF)
    assert res.status_code == 200
    partial = ExportLogsServiceResponse.FromString(res.content).partial_success
    assert partial.rejected_log_records == 2
    assert partial.error_message == "resource: missing: 1, service: origin: 1"
    assert len(stored(system, "log")) == 1
    metrics = client.get("/metrics").text
    assert 'ingest_rejected_total{reason="resource: missing",service="maemusae-api"} 1.0' in metrics
    assert 'ingest_telemetry_records_total{service="maemusae-api",signal="logs"} 1.0' in metrics


def test_spans_stay_in_the_database_only(system, client):
    req = ExportTraceServiceRequest()
    g = req.resource_spans.add()
    g.resource.attributes.extend(resource())
    s = g.scope_spans.add()
    s.scope.name = "opentelemetry.instrumentation.fastapi"
    span = Span(trace_id=TRACE, span_id=SPAN, name="GET /orders/{id}", kind=Span.SPAN_KIND_SERVER,
                start_time_unix_nano=T0, end_time_unix_nano=T0 + 900_000_000,
                status=Status(code=Status.STATUS_CODE_ERROR, message="실패 kim@example.com"),
                attributes=kv(**{"http.route": "/orders/{id}", "http.response.status_code": 500}))
    span.events.add(name="exception", time_unix_nano=T0 + 800_000_000,
                    attributes=kv(**{"exception.message": "token sk-abcdefghijklmnopqrstu"}))
    s.spans.append(span)
    assert client.post("/otlp/v1/traces", content=req.SerializeToString(), headers=PROTOBUF).status_code == 200
    [row] = stored(system, "span")
    assert row["kind"] == "server" and row["status"] == "error" and row["duration_ms"] == 900
    assert row["status_message"] == "실패 k***@example.com"
    assert row["events"][0]["attrs"] == {"exception.message": "token [REDACTED]"}
    assert row["parent_span_id"] is None and row["trace_id"] == TRACE.hex()
    assert batches(system) == [], "트레이스는 Tempo 를 두기 전까지 Alloy 로 넘기지 않는다"


def test_query_strings_are_not_stored(system, client):
    req = ExportTraceServiceRequest()
    g = req.resource_spans.add()
    g.resource.attributes.extend(resource())
    g.scope_spans.add().spans.append(Span(
        trace_id=TRACE, span_id=SPAN, name="GET /callback", start_time_unix_nano=T0, end_time_unix_nano=T0 + 1,
        attributes=kv(**{"url.path": "/callback", "url.query": "code=s3cret", "url.full": "https://provider.example/me?token=s3cret"})))
    assert client.post("/otlp/v1/traces", content=req.SerializeToString(), headers=PROTOBUF).status_code == 200
    [row] = stored(system, "span")
    assert row["attrs"] == {"url.path": "/callback", "url.full": "https://provider.example/me"}


def test_histogram_points_are_one_row_each(system, client):
    req = ExportMetricsServiceRequest()
    g = req.resource_metrics.add()
    g.resource.attributes.extend(resource())
    m = Metric(name="http.server.request.duration", unit="s")
    for status_code, count in ((200, 110), (500, 10)):
        m.histogram.data_points.append(HistogramDataPoint(
            start_time_unix_nano=T0, time_unix_nano=T0 + 15_000_000_000, count=count, sum=1.5,
            bucket_counts=[count, 0, 0], explicit_bounds=[0.1, 0.5],
            attributes=kv(**{"http.route": "/orders/{id}", "http.response.status_code": status_code})))
    g.scope_metrics.add().metrics.append(m)
    assert client.post("/otlp/v1/metrics", content=req.SerializeToString(), headers=PROTOBUF).status_code == 200
    rows = stored(system, "metric")
    assert [(r["kind"], r["attrs"]["http.response.status_code"], r["count"]) for r in rows] == [
        ("histogram", 200, 110), ("histogram", 500, 10)]
    assert rows[0]["buckets"] == [110, 0, 0] and rows[0]["bounds"] == [0.1, 0.5]
    assert batches(system) == ["metrics"]


@pytest.mark.parametrize("headers, body, code", [
    (FULLSTACK_TOKEN | PROTOBUF, b"", 401),
    (MAEMUSAE_TOKEN | {"Content-Type": "application/json"}, b"{}", 415),
    (MAEMUSAE_TOKEN | PROTOBUF, b"\xff\xff", 400),
    (MAEMUSAE_TOKEN | PROTOBUF | {"Content-Encoding": "gzip"}, b"not gzip", 400),
    (MAEMUSAE_TOKEN | PROTOBUF, b"\0" * (4 * 1024 * 1024 + 1), 413),
])
def test_refused_requests_store_nothing(system, headers, body, code):
    res = TestClient(create_app(system.api)).post("/otlp/v1/logs", content=body, headers=headers)
    assert res.status_code == code, res.text
    assert stored(system, "log") == [] and batches(system) == []


def test_partitions_are_made_ahead_and_dropped_after_30_days(database):
    today = date.today()

    def days() -> set[date]:
        with db.connect(settings()) as conn:
            return {date.fromisoformat(f"{n[14:18]}-{n[18:20]}-{n[20:22]}") for (n,) in conn.execute(
                "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
                "WHERE i.inhparent = 'infra_incident.inf_telemetry'::regclass")}

    try:
        db.maintain_partitions(settings(), today + timedelta(days=31))
        assert min(days()) == today + timedelta(days=1)
        assert max(days()) == today + timedelta(days=34)
        db.maintain_partitions(settings(), today + timedelta(days=31))
    finally:
        db.maintain_partitions(settings(), today)
    assert {today + timedelta(days=n) for n in range(4)} <= days()


def test_nothing_is_queued_when_there_is_nowhere_to_forward(system):
    system.api.settings = system.api.settings.model_copy(update={**FORWARD, "otlp_logs_to_loki": False, "prometheus_url": ""})
    client = TestClient(create_app(system.api), headers=MAEMUSAE_TOKEN)
    assert client.post("/otlp/v1/logs", content=logs(resource()).SerializeToString(), headers=PROTOBUF).status_code == 200
    assert len(stored(system, "log")) == 1 and batches(system) == []


GUARDRAIL = {"guardrail_url": "http://guardrail"}


def guarded(system, handler) -> TestClient:
    """가드레일 자리에 handler 를 둔 통합 API."""
    system.api.settings = system.api.settings.model_copy(update={**FORWARD, **GUARDRAIL})
    system.api.guardrail.http = httpx.Client(base_url="http://guardrail", transport=httpx.MockTransport(handler))
    return TestClient(create_app(system.api), headers=MAEMUSAE_TOKEN)


def sanitized(request: httpx.Request, clean=lambda t: t.replace("hunter2", "[SECRET]")) -> httpx.Response:
    texts = json.loads(request.content)["texts"]
    if len(texts) > 64:
        return httpx.Response(422)
    return httpx.Response(200, json={"results": [{"sanitized_text": clean(t), "privacy_status": "sanitized"} for t in texts]})


def password_logs(n: int = 1) -> bytes:
    req = logs(resource())
    [scope] = req.resource_logs[0].scope_logs
    del scope.log_records[:]
    for i in range(n):
        scope.log_records.append(LogRecord(time_unix_nano=T0 + i, body=AnyValue(string_value=f"{i} kim@example.com hunter2"),
                                           attributes=kv(**{"exception.stacktrace": "pw hunter2"})))
    return req.SerializeToString()


def test_guardrail_masks_logs_after_our_own_rules(system):
    seen = []

    def handler(request):
        seen.extend(json.loads(request.content)["texts"])
        return sanitized(request)

    assert guarded(system, handler).post("/otlp/v1/logs", content=password_logs(70), headers=PROTOBUF).status_code == 200
    rows = stored(system, "log")
    assert [r["body"] for r in rows] == [f"{i} k***@example.com [SECRET]" for i in range(70)], "나눠 보내도 순서가 맞다"
    assert {r["attrs"]["exception.stacktrace"] for r in rows} == {"pw [SECRET]"}
    assert not any("kim@" in t for t in seen), "가드레일에도 먼저 가린 글자를 보낸다"
    with system.db.connection() as conn:
        assert b"hunter2" not in conn.execute("SELECT payload FROM inf_telemetry_batch").fetchone()["payload"]


def test_guardrail_masks_span_attributes_events_and_status(system):
    req = ExportTraceServiceRequest()
    g = req.resource_spans.add()
    g.resource.attributes.extend(resource())
    span = Span(trace_id=TRACE, span_id=SPAN, name="GET /orders/{id}", start_time_unix_nano=T0, end_time_unix_nano=T0 + 1,
                status=Status(message="hunter2"), attributes=kv(a="hunter2", **{"http.route": "/orders/{id}"}))
    span.events.add(name="exception", time_unix_nano=T0, attributes=kv(b="hunter2"))
    g.scope_spans.add().spans.append(span)
    assert guarded(system, sanitized).post("/otlp/v1/traces", content=req.SerializeToString(), headers=PROTOBUF).status_code == 200
    [row] = stored(system, "span")
    assert row["attrs"] == {"a": "[SECRET]", "http.route": "/orders/{id}"}
    assert row["events"][0]["attrs"] == {"b": "[SECRET]"} and row["status_message"] == "[SECRET]"


def timeout(_request):
    raise httpx.ReadTimeout("slow")


@pytest.mark.parametrize("handler", [
    timeout,
    lambda r: httpx.Response(500),
    lambda r: httpx.Response(200, json={"results": []}),
    lambda r: httpx.Response(200, text="hunter2"),
])
def test_nothing_is_stored_when_the_guardrail_fails(system, handler, caplog):
    client = guarded(system, handler)
    assert client.post("/otlp/v1/logs", content=password_logs(), headers=PROTOBUF).status_code == 503
    assert stored(system, "log") == [] and batches(system) == []
    assert "hunter2" not in caplog.text
    assert 'ingest_guardrail_failures_total{reason="unavailable"} 1.0' in client.get("/metrics").text


def test_metrics_do_not_need_the_guardrail(system):
    req = ExportMetricsServiceRequest()
    g = req.resource_metrics.add()
    g.resource.attributes.extend(resource())
    m = Metric(name="http.server.request.duration", unit="s")
    m.histogram.data_points.append(HistogramDataPoint(time_unix_nano=T0, count=1, attributes=kv(**{"http.route": "/"})))
    g.scope_metrics.add().metrics.append(m)
    assert guarded(system, timeout).post("/otlp/v1/metrics", content=req.SerializeToString(), headers=PROTOBUF).status_code == 200
    assert len(stored(system, "metric")) == 1


def test_a_text_the_guardrail_could_not_finish_is_dropped_and_the_rest_is_kept(system):
    def handler(request):
        return httpx.Response(200, json={"results": [
            {"sanitized_text": t, "privacy_status": "safe_fallback" if t.startswith("0") else "sanitized"}
            for t in json.loads(request.content)["texts"]]})

    assert guarded(system, handler).post("/otlp/v1/logs", content=password_logs(2), headers=PROTOBUF).status_code == 200
    assert [r["body"] for r in stored(system, "log")] == ["[마스킹 실패]", "1 k***@example.com hunter2"]
