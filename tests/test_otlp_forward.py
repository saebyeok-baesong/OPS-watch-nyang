"""받은 OTLP 원본을 Prometheus(지표), Loki(로그)로 넘긴다. 넘기면 지우고, 실패하면 늦춰 다시 보낸다."""
import json

import httpx
import pytest
from fastapi.testclient import TestClient
from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import ExportMetricsServiceRequest
from opentelemetry.proto.metrics.v1.metrics_pb2 import Metric, NumberDataPoint

from app.main import create_app
from app.otlp import as_dict
from app.otlp_forward import MAX_TRIES, Forwarder
from tests.conftest import MAEMUSAE_TOKEN
from tests.test_otlp import FORWARD, PROTOBUF, T0, TRACE, batches, logs, resource


class Receiver:
    """가짜 Prometheus 와 Loki. status 로 답한다."""

    def __init__(self):
        self.status = 204
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        status = self.status(request) if callable(self.status) else self.status
        return httpx.Response(status, text="nope")


@pytest.fixture
def sent(system):
    system.api.settings = system.api.settings.model_copy(update=FORWARD)
    client = TestClient(create_app(system.api), headers=MAEMUSAE_TOKEN)
    receiver = Receiver()
    forwarder = Forwarder(system.api.db, httpx.Client(transport=httpx.MockTransport(receiver)), FORWARD["prometheus_url"],
                          FORWARD["loki_url"], system.api.metrics)
    return client, receiver, forwarder


def tries(system) -> list[tuple[int, str | None]]:
    with system.db.connection() as conn:
        return [(r["tries"], r["last_error"]) for r in conn.execute("SELECT tries, last_error FROM inf_telemetry_batch")]


def test_log_lines_keep_the_stdout_json_shape_and_labels(system, sent):
    client, receiver, forwarder = sent
    client.post("/otlp/v1/logs", content=logs(resource()).SerializeToString(), headers=PROTOBUF)
    assert forwarder.forward() == 1
    [req] = receiver.requests
    assert str(req.url) == "http://loki:3100/loki/api/v1/push"
    [stream] = json.loads(req.content)["streams"]
    assert stream["stream"] == {"cluster": "maemusae", "namespace": "maemusae", "container": "api", "pod": "api-7c9d4b-x2k8q"}
    [[ts, line]] = stream["values"]
    assert ts == str(T0)
    assert json.loads(line) == {"time": "2025-12-21T05:00:00.000Z", "level": "ERROR", "logger": "app.error",
                                "message": "주문 조회 실패 k***@example.com [REDACTED]", "request_id": "9f1c2d7e4b6a",
                                "exc_info": "KeyError: [전화번호]", "trace_id": TRACE.hex()}
    assert batches(system) == []


def test_metrics_carry_the_labels_prometheus_promotes(system, sent):
    client, receiver, forwarder = sent
    req = ExportMetricsServiceRequest()
    g = req.resource_metrics.add()
    g.resource.attributes.extend(resource())
    g.scope_metrics.add().metrics.append(Metric(name="process.cpu.utilization", gauge={"data_points": [
        NumberDataPoint(time_unix_nano=T0, as_double=0.5)]}))
    client.post("/otlp/v1/metrics", content=req.SerializeToString(), headers=PROTOBUF)
    forwarder.forward()
    [out] = receiver.requests
    assert str(out.url) == "http://prometheus:9090/api/v1/otlp/v1/metrics"
    attrs = as_dict(ExportMetricsServiceRequest.FromString(out.content).resource_metrics[0].resource.attributes)
    assert {k: attrs[k] for k in ("namespace", "container", "pod", "service.name")} == {
        "namespace": "maemusae", "container": "api", "pod": "api-7c9d4b-x2k8q", "service.name": "maemusae-api"}


def test_a_failed_send_waits_and_a_rejected_one_is_dropped(system, sent):
    client, receiver, forwarder = sent
    client.post("/otlp/v1/logs", content=logs(resource()).SerializeToString(), headers=PROTOBUF)
    receiver.status = 503
    assert forwarder.forward() == 1
    [(n, error)] = tries(system)
    assert n == 1 and error.startswith("HTTPStatusError: Server error '503")
    assert forwarder.forward() == 0, "30초가 지나기 전에는 다시 보내지 않는다"
    with system.db.connection() as conn:
        conn.execute("UPDATE inf_telemetry_batch SET received_at = received_at - interval '1 minute'")
    receiver.status = 400
    assert forwarder.forward() == 1
    assert batches(system) == []
    assert 'ingest_telemetry_forwarded_total{outcome="rejected",signal="logs"} 1.0' in client.get("/metrics").text


def test_a_batch_that_never_goes_through_is_dropped_after_the_last_try(system, sent):
    client, receiver, forwarder = sent
    client.post("/otlp/v1/logs", content=logs(resource()).SerializeToString(), headers=PROTOBUF)
    receiver.status = 503
    with system.db.connection() as conn:
        conn.execute("UPDATE inf_telemetry_batch SET tries = %s, received_at = now() - interval '1 day'", (MAX_TRIES - 1,))
    forwarder.forward()
    assert batches(system) == []
    assert 'ingest_telemetry_forwarded_total{outcome="dropped",signal="logs"} 1.0' in client.get("/metrics").text


def test_a_receiver_that_is_down_is_tried_once_per_round_and_the_other_signal_still_goes(system, sent):
    client, receiver, forwarder = sent
    for _ in range(3):
        client.post("/otlp/v1/logs", content=logs(resource()).SerializeToString(), headers=PROTOBUF)
    req = ExportMetricsServiceRequest()
    g = req.resource_metrics.add()
    g.resource.attributes.extend(resource())
    g.scope_metrics.add().metrics.append(Metric(name="process.cpu.utilization", gauge={"data_points": [
        NumberDataPoint(time_unix_nano=T0, as_double=0.5)]}))
    client.post("/otlp/v1/metrics", content=req.SerializeToString(), headers=PROTOBUF)
    receiver.status = lambda r: 503 if "loki" in str(r.url) else 204
    assert forwarder.forward() == 2
    assert [r.url.host for r in receiver.requests] == ["loki", "prometheus"]
    assert sorted(n for n, _ in tries(system)) == [0, 0, 1]
