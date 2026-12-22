"""OTLP/HTTP 로 받은 매무새 로그, 트레이스, 지표. SPEC contracts/service-otlp.md.

리소스 묶음마다 검사한다. 맞는 묶음만 가려서 저장하고, 틀린 묶음은 건수와 사유를 partial_success 로 돌려준다(OTLP 표준).
가리기는 매무새 redact_pii 와 같은 규칙이다. 규칙을 바꿀 때는 두 곳을 함께 바꾼다.
로그와 트레이스는 그다음 가드레일(app/guardrail.py)로 한 번 더 가린다. 두 규칙이 서로 놓치는 것이 있어 둘 다 쓴다.
"""
import re
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from datetime import datetime, timezone
from typing import Any, Literal, NamedTuple

from google.protobuf.message import DecodeError, Message
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest, ExportLogsServiceResponse
from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import (ExportMetricsServiceRequest,
                                                                          ExportMetricsServiceResponse)
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest, ExportTraceServiceResponse
from opentelemetry.proto.common.v1.common_pb2 import AnyValue, KeyValue
from opentelemetry.proto.logs.v1.logs_pb2 import ResourceLogs, SeverityNumber
from opentelemetry.proto.metrics.v1.metrics_pb2 import ResourceMetrics
from opentelemetry.proto.trace.v1.trace_pb2 import ResourceSpans, Span, Status
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

SignalName = Literal["logs", "traces", "metrics"]
RESOURCE = ("service.name", "service.instance.id", "service.version", "deployment.environment.name",
            "k8s.namespace.name", "k8s.pod.name", "k8s.container.name", "k8s.cluster.name")
ENVIRONMENTS = {"production", "staging", "development"}

_EMAIL_RE = re.compile(r"([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
_PHONE_RE = re.compile(r"(?<![\d])(?:\+?82[- ]?|0)(?:1[016789]|[2-6]\d?)[- ]?\d{3,4}[- ]?\d{4}(?![\d])")
_SECRET_RE = re.compile(r"(?i)(Bearer\s+[A-Za-z0-9._\-]+|sk-[A-Za-z0-9_\-]{16,})")


def redact(text: str) -> str:
    """PostgreSQL jsonb 가 받지 않는 NUL 도 지운다."""
    text = _EMAIL_RE.sub(r"\1***@\2", text.replace("\0", ""))
    text = _PHONE_RE.sub("[전화번호]", text)
    return _SECRET_RE.sub("[REDACTED]", text)


class Text(NamedTuple):
    """가릴 글자가 든 칸."""

    message: Message
    field: str

    def get(self) -> str:
        return getattr(self.message, self.field)

    def set(self, value: str) -> None:
        setattr(self.message, self.field, value)


def _value_texts(v: AnyValue) -> Iterator[Text]:
    kind = v.WhichOneof("value")
    if kind == "string_value":
        yield Text(v, "string_value")
    elif kind == "array_value":
        for x in v.array_value.values:
            yield from _value_texts(x)
    elif kind == "kvlist_value":
        yield from _attr_texts(v.kvlist_value.values)


def _attr_texts(kvs: Iterable[KeyValue]) -> Iterator[Text]:
    for kv in kvs:
        kv.key = kv.key.replace("\0", "")
        yield from _value_texts(kv.value)


def _log_texts(group: ResourceLogs) -> Iterator[Text]:
    for scope in group.scope_logs:
        for r in scope.log_records:
            yield from _value_texts(r.body)
            yield from _attr_texts(r.attributes)


def _span_texts(group: ResourceSpans) -> Iterator[Text]:
    for scope in group.scope_spans:
        for s in scope.spans:
            yield from _attr_texts(s.attributes)
            for e in s.events:
                yield from _attr_texts(e.attributes)
            yield Text(s.status, "message")


def _point_texts(group: ResourceMetrics) -> Iterator[Text]:
    for scope in group.scope_metrics:
        for m in scope.metrics:
            if kind := m.WhichOneof("data"):
                for p in getattr(m, kind).data_points:
                    yield from _attr_texts(p.attributes)


def as_python(v: AnyValue) -> Any:
    kind = v.WhichOneof("value")
    if kind is None:
        return None
    if kind == "array_value":
        return [as_python(x) for x in v.array_value.values]
    if kind == "kvlist_value":
        return as_dict(v.kvlist_value.values)
    if kind == "bytes_value":
        return v.bytes_value.hex()
    return getattr(v, kind)


def as_dict(kvs: Iterable[KeyValue]) -> dict:
    return {kv.key: as_python(kv.value) for kv in kvs}


def _without_query(attrs: dict) -> dict:
    """주소의 ? 뒤는 저장하지 않는다(SPEC service-otlp.md). 로그인 코드와 검색어는 모양이 없어 마스킹으로 찾지 못한다. 매무새도 보내기 전에 지운다."""
    kept = {k: v for k, v in attrs.items() if k != "url.query"}
    if isinstance(url := kept.get("url.full"), str):
        kept["url.full"] = url.partition("?")[0]
    return kept


def _time(nanos: int) -> datetime:
    return datetime.fromtimestamp(nanos / 1e9, timezone.utc)


def _ids(trace_id: bytes, span_id: bytes) -> dict:
    return {"trace_id": trace_id.hex(), "span_id": span_id.hex()} if trace_id else {}


class Row(NamedTuple):
    type: Literal["log", "span", "metric"]
    time: datetime
    data: dict


def _logs(group: ResourceLogs, base: dict) -> Iterator[Row]:
    for scope in group.scope_logs:
        for r in scope.log_records:
            severity = r.severity_text or SeverityNumber.Name(r.severity_number).removeprefix("SEVERITY_NUMBER_")
            yield Row("log", _time(r.time_unix_nano or r.observed_time_unix_nano),
                      {**base, "scope": scope.scope.name, "severity": severity, "body": as_python(r.body),
                       "attrs": as_dict(r.attributes), **_ids(r.trace_id, r.span_id)})


def _spans(group: ResourceSpans, base: dict) -> Iterator[Row]:
    for scope in group.scope_spans:
        for s in scope.spans:
            yield Row("span", _time(s.start_time_unix_nano), {
                **base, "scope": scope.scope.name, "name": s.name,
                "kind": Span.SpanKind.Name(s.kind).removeprefix("SPAN_KIND_").lower(),
                "end": _time(s.end_time_unix_nano).isoformat(),
                "duration_ms": round((s.end_time_unix_nano - s.start_time_unix_nano) / 1e6, 3),
                "status": Status.StatusCode.Name(s.status.code).removeprefix("STATUS_CODE_").lower(),
                "status_message": s.status.message or None, "attrs": _without_query(as_dict(s.attributes)),
                "events": [{"name": e.name, "time": _time(e.time_unix_nano).isoformat(), "attrs": as_dict(e.attributes)}
                           for e in s.events],
                **_ids(s.trace_id, s.span_id), "parent_span_id": s.parent_span_id.hex() or None})


def _metrics(group: ResourceMetrics, base: dict) -> Iterator[Row]:
    for scope in group.scope_metrics:
        for m in scope.metrics:
            kind = m.WhichOneof("data")
            if kind is None:
                continue
            for p in getattr(m, kind).data_points:
                point = {**base, "scope": scope.scope.name, "name": m.name, "unit": m.unit, "kind": kind,
                         "start": _time(p.start_time_unix_nano).isoformat(), "attrs": as_dict(p.attributes)}
                if kind in ("gauge", "sum"):
                    point["value"] = p.as_double if p.WhichOneof("value") == "as_double" else p.as_int
                else:
                    point |= {"count": p.count, "sum": p.sum}
                    if kind == "histogram":
                        point |= {"buckets": list(p.bucket_counts), "bounds": list(p.explicit_bounds)}
                yield Row("metric", _time(p.time_unix_nano), point)


def _count_logs(group: ResourceLogs) -> int:
    return sum(len(s.log_records) for s in group.scope_logs)


def _count_spans(group: ResourceSpans) -> int:
    return sum(len(s.spans) for s in group.scope_spans)


def _count_points(group: ResourceMetrics) -> int:
    return sum(len(getattr(m, kind).data_points) for s in group.scope_metrics for m in s.metrics
               if (kind := m.WhichOneof("data")))


class Signal(NamedTuple):
    request: type[Message]
    response: type[Message]
    groups: str  # 요청에서 리소스 묶음이 든 칸
    texts: Callable[[Any], Iterator[Text]]
    rows: Callable[[Any, dict], Iterator[Row]]
    count: Callable[[Any], int]
    rejected: str  # partial_success 에서 버린 건수를 적는 칸


SIGNALS: dict[SignalName, Signal] = {
    "logs": Signal(ExportLogsServiceRequest, ExportLogsServiceResponse, "resource_logs", _log_texts, _logs, _count_logs,
                   "rejected_log_records"),
    "traces": Signal(ExportTraceServiceRequest, ExportTraceServiceResponse, "resource_spans", _span_texts, _spans, _count_spans,
                     "rejected_spans"),
    "metrics": Signal(ExportMetricsServiceRequest, ExportMetricsServiceResponse, "resource_metrics", _point_texts, _metrics,
                      _count_points, "rejected_data_points"),
}


class InvalidRequest(ValueError):
    pass


def _problem(resource: dict, service: str) -> str | None:
    if any(not isinstance(resource.get(k), str) or not resource[k] for k in RESOURCE):
        return "resource: missing"
    if resource["service.name"] != service:
        return "service: origin"
    if resource["deployment.environment.name"] not in ENVIRONMENTS:
        return "resource: environment"
    return None


class Received(NamedTuple):
    rows: list[Row]
    payload: bytes | None  # 넘길 원본. 맞는 묶음만, 가린 뒤
    rejected: Counter  # 사유 -> 버린 건수


Sanitize = Callable[[list[str]], list[str]]


def _mask(texts: list[Text], sanitize: Sanitize | None) -> None:
    for t in texts:
        t.set(redact(t.get()))
    if sanitize and (filled := [t for t in texts if t.get()]):
        for t, clean in zip(filled, sanitize([t.get() for t in filled]), strict=True):
            t.set(clean.replace("\0", ""))


def receive(name: SignalName, body: bytes, service: str, forward: bool, sanitize: Sanitize | None = None) -> Received:
    """forward 면 넘길 원본도 만든다. sanitize 는 글자 목록을 받아 같은 순서로 가린 글자를 돌려준다."""
    signal = SIGNALS[name]
    request = signal.request()
    try:
        request.ParseFromString(body)
    except DecodeError as e:
        raise InvalidRequest("body: protobuf") from e
    kept = signal.request()
    bases: list[dict] = []
    rejected: Counter = Counter()
    for group in getattr(request, signal.groups):
        resource = as_dict(group.resource.attributes)
        if problem := _problem(resource, service):
            rejected[problem] += signal.count(group)
            continue
        bases.append({"service": resource["service.name"], "instance": resource["service.instance.id"],
                      "container": resource["k8s.container.name"]})
        getattr(kept, signal.groups).append(group)
    groups = getattr(kept, signal.groups)
    _mask([t for group in groups for t in signal.texts(group)], sanitize)
    rows = [row for group, base in zip(groups, bases, strict=True) for row in signal.rows(group, base)]
    payload = kept.SerializeToString() if forward and rows else None
    return Received(rows, payload, rejected)


def response(name: SignalName, rejected: Counter) -> bytes:
    signal = SIGNALS[name]
    out = signal.response()
    if total := sum(rejected.values()):
        setattr(out.partial_success, signal.rejected, total)
        out.partial_success.error_message = ", ".join(f"{reason}: {n}" for reason, n in sorted(rejected.items()))
    return out.SerializeToString()


class TelemetryStore:
    def __init__(self, pool: ConnectionPool):
        self.pool = pool

    def save(self, name: SignalName, received: Received) -> None:
        """기록과 넘길 원본을 한 트랜잭션으로 쓴다."""
        if not received.rows:
            return
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            if received.payload is not None:
                cur.execute("INSERT INTO inf_telemetry_batch (signal, payload) VALUES (%s, %s)", (name, received.payload))
            cur.executemany("INSERT INTO inf_telemetry (type, time, data) VALUES (%s, %s, %s)",
                            [(r.type, r.time, Jsonb(r.data)) for r in received.rows])
