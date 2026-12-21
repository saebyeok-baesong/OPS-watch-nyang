"""inf_telemetry_batch 의 원본을 넘긴다. 지표는 Prometheus OTLP 수신기로, 로그는 Loki push API 로(SPEC service-otlp.md).

Prometheus 는 리소스 속성 namespace, container, pod 를 라벨로 올린다(INFRA promoteResourceAttributes). 그래서 넘기기 전에
k8s.* 값을 그 이름으로 더한다. Loki 줄은 매무새 stdout JSON 과 같은 모양으로 다시 만들어 OPS 조회와 Grafana 검색이 바뀌지 않는다.
넘기면 행을 지운다. 받는 쪽이 거절하면(4xx) 다시 보내도 같으니 지우고 센다. 그 밖의 실패는 tries 만큼 30초씩 늦춰 다시 보낸다.
받는 쪽이 멈추면 그 신호는 이번 차례에 더 보내지 않는다. 행을 잠근 채 시간 제한을 20번 기다리면 api 의 DB 연결 하나를 오래 잡기 때문이다.
"""
import json
import logging
import threading
from datetime import datetime, timezone
from typing import Any

import httpx
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest
from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import ExportMetricsServiceRequest
from opentelemetry.proto.common.v1.common_pb2 import AnyValue, KeyValue
from psycopg_pool import ConnectionPool

from app.otlp import as_dict, as_python

log = logging.getLogger(__name__)

EVERY_SEC = 2
BATCH = 20
MAX_TRIES = 20  # 30초씩 늘려 다시 보내면 마지막 시도는 받은 지 약 1시간 45분 뒤
PROMOTED = {"namespace": "k8s.namespace.name", "container": "k8s.container.name", "pod": "k8s.pod.name"}
LOKI_LABELS = {"cluster": "k8s.cluster.name", **PROMOTED}
# OTLP 로그 속성 -> 매무새 stdout JSON 칸 (SPEC log-shipping.md)
LOG_FIELDS = {"exception.stacktrace": "exc_info", "http.request.method": "method", "url.path": "path",
              "http.response.status_code": "status", "duration_ms": "duration_ms"}


class Rejected(Exception):
    """받는 쪽이 이 묶음을 받지 않는다. 다시 보내도 같다."""


def promote(payload: bytes) -> bytes:
    req = ExportMetricsServiceRequest.FromString(payload)
    for group in req.resource_metrics:
        attrs = as_dict(group.resource.attributes)
        group.resource.attributes.extend(KeyValue(key=label, value=AnyValue(string_value=attrs[source]))
                                         for label, source in PROMOTED.items())
    return req.SerializeToString()


def _line(scope: str, record: Any) -> str:
    attrs = as_dict(record.attributes)
    nanos = record.time_unix_nano or record.observed_time_unix_nano
    line = {"time": datetime.fromtimestamp(nanos / 1e9, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "level": record.severity_text, "logger": scope, "message": as_python(record.body),
            "request_id": attrs.get("request_id", "-")}
    line |= {old: attrs[new] for new, old in LOG_FIELDS.items() if new in attrs}
    if record.trace_id:
        line["trace_id"] = record.trace_id.hex()
    return json.dumps(line, ensure_ascii=False)


def loki_streams(payload: bytes) -> dict:
    streams = []
    for group in ExportLogsServiceRequest.FromString(payload).resource_logs:
        attrs = as_dict(group.resource.attributes)
        values = [[str(r.time_unix_nano or r.observed_time_unix_nano), _line(scope.scope.name, r)]
                  for scope in group.scope_logs for r in scope.log_records]
        streams.append({"stream": {label: attrs[source] for label, source in LOKI_LABELS.items()}, "values": values})
    return {"streams": streams}


class Forwarder:
    def __init__(self, pool: ConnectionPool, http: httpx.Client, prometheus_url: str, loki_url: str, metrics):
        self.pool, self.http, self.metrics = pool, http, metrics
        self.prometheus_url, self.loki_url = prometheus_url.rstrip("/"), loki_url.rstrip("/")

    def send(self, signal: str, payload: bytes) -> None:
        if signal == "metrics":
            resp = self.http.post(f"{self.prometheus_url}/api/v1/otlp/v1/metrics", content=promote(payload),
                                  headers={"Content-Type": "application/x-protobuf"})
        else:
            resp = self.http.post(f"{self.loki_url}/loki/api/v1/push", json=loki_streams(payload))
        if 400 <= resp.status_code < 500 and resp.status_code != 429:
            raise Rejected(f"{resp.status_code} {resp.text[:300]}")
        resp.raise_for_status()

    def forward(self) -> int:
        """넘길 때가 된 행을 넘긴다. 처리한 행 수. 여러 Pod 가 함께 돌아도 한 행은 하나만 잡는다."""
        down: set[str] = set()
        done = 0
        with self.pool.connection() as conn, conn.transaction():
            rows = conn.execute(
                """SELECT batch_id, signal, payload, tries FROM inf_telemetry_batch
                   WHERE received_at + tries * interval '30 seconds' <= now()
                   ORDER BY batch_id LIMIT %s FOR UPDATE SKIP LOCKED""", (BATCH,)).fetchall()
            for r in rows:
                if r["signal"] in down:
                    continue
                done += 1
                outcome = "sent"
                try:
                    self.send(r["signal"], bytes(r["payload"]))
                except Rejected as e:
                    outcome = "rejected"
                    log.error("telemetry rejected: batch_id=%s signal=%s %s", r["batch_id"], r["signal"], e)
                except (httpx.HTTPError, OSError) as e:
                    down.add(r["signal"])
                    if r["tries"] + 1 < MAX_TRIES:
                        conn.execute("UPDATE inf_telemetry_batch SET tries = tries + 1, last_error = %s WHERE batch_id = %s",
                                     (f"{type(e).__name__}: {e}"[:500], r["batch_id"]))
                        self.metrics.forwarded.labels(signal=r["signal"], outcome="retry").inc()
                        continue
                    outcome = "dropped"
                    log.error("telemetry dropped after %d tries: batch_id=%s signal=%s %s", MAX_TRIES, r["batch_id"], r["signal"], e)
                conn.execute("DELETE FROM inf_telemetry_batch WHERE batch_id = %s", (r["batch_id"],))
                self.metrics.forwarded.labels(signal=r["signal"], outcome=outcome).inc()
        return done

    def run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                if self.forward() == BATCH:
                    continue
            except Exception as e:  # noqa: BLE001
                log.error("telemetry forward failed: %s: %s", type(e).__name__, e)
            stop.wait(EVERY_SEC)
