"""매무새가 OTLP 로 보낸 트레이스를 와치냥 웹에 읽어 준다. 응답은 SPEC contracts/traces-read.md 의 스키마를 지킨다."""
from datetime import date, datetime, time, timedelta, timezone
from typing import Annotated, Any
from zoneinfo import ZoneInfo

from psycopg_pool import ConnectionPool
from pydantic import BaseModel, PlainSerializer

from app.incident_metrics import HTTP_SERVICES, incident_span
from app.core.store import IncidentRecord

KEEP = timedelta(days=30)  # ops-partitions 가 이보다 오래된 파티션을 지운다
KST = ZoneInfo("Asia/Seoul")
ROUTES = 50
HIDDEN_ATTRS = ("client.address", "user_agent.original")  # 접속자를 알아볼 수 있어 웹에 주지 않는다
SERVICES = frozenset(HTTP_SERVICES.values())

Ms = Annotated[datetime, PlainSerializer(
    lambda t: t.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"), when_used="json")]

SERVER = "type = 'span' AND data->>'service' = %(service)s AND data->>'kind' = 'server' AND time >= %(start)s AND time < %(end)s"
STATUS_CODE = "(data->'attrs'->>'http.response.status_code')::int"
ERROR = f"({STATUS_CODE} >= 500 OR data->>'status' = 'error')"
SUMMARY = f"""SELECT time, data, {ERROR} AS error FROM inf_telemetry WHERE {SERVER}"""


class SpanSummary(BaseModel):
    trace_id: str
    span_id: str
    request_id: str | None
    name: str
    method: str | None
    route: str | None
    status_code: int | None
    start: Ms
    duration_ms: float
    error: bool
    status_message: str | None

    @classmethod
    def of(cls, row: dict) -> "SpanSummary":
        d, attrs = row["data"], row["data"]["attrs"]
        return cls(trace_id=d["trace_id"], span_id=d["span_id"], request_id=attrs.get("request_id"), name=d["name"],
                   method=attrs.get("http.request.method"), route=attrs.get("http.route"),
                   status_code=attrs.get("http.response.status_code"), start=row["time"], duration_ms=d["duration_ms"],
                   error=bool(row["error"]), status_message=d["status_message"])


class IncidentTraces(BaseModel):
    incident_id: str
    service: str | None
    start: Ms
    end: Ms
    expired: bool
    server_spans: int | None
    error_spans: int | None
    errors: list[SpanSummary]
    slowest: list[SpanSummary]


class SpanEvent(BaseModel):
    name: str
    time: Ms
    attrs: dict[str, Any]


class SpanDetail(BaseModel):
    span_id: str
    parent_span_id: str | None
    service: str
    name: str
    kind: str
    scope: str
    start: Ms
    end: Ms
    duration_ms: float
    status: str
    status_message: str | None
    attrs: dict[str, Any]
    events: list[SpanEvent]


class Trace(BaseModel):
    trace_id: str
    spans: list[SpanDetail]


class RouteStat(BaseModel):
    method: str | None
    route: str | None
    requests: int
    server_errors: int
    error_rate: float
    p95_ms: float
    max_ms: float


class DailyTraces(BaseModel):
    date: date
    service: str
    start: Ms
    end: Ms
    expired: bool
    server_spans: int
    error_spans: int
    routes: list[RouteStat]


def kst_day(day: date) -> tuple[datetime, datetime]:
    start = datetime.combine(day, time(), KST).astimezone(timezone.utc)
    return start, datetime.combine(day + timedelta(days=1), time(), KST).astimezone(timezone.utc)


class TraceReader:
    def __init__(self, pool: ConnectionPool):
        self.pool = pool

    def _counts(self, conn, q: dict) -> tuple[int, int]:
        row = conn.execute(f"SELECT count(*) AS n, count(*) FILTER (WHERE {ERROR}) AS e FROM inf_telemetry WHERE {SERVER}", q).fetchone()
        return row["n"], row["e"]

    def incident(self, record: IncidentRecord, now: datetime, limit: int) -> IncidentTraces:
        start, end = incident_span(record.incident.occurred_at, record.alert_resolved_at, now)
        service = HTTP_SERVICES.get((record.incident.namespace, record.incident.app))
        out = IncidentTraces(incident_id=record.incident_id, service=service, start=start, end=end,
                             expired=start < now - KEEP, server_spans=None, error_spans=None, errors=[], slowest=[])
        if service is None:
            return out
        if out.expired:
            return out.model_copy(update={"server_spans": 0, "error_spans": 0})
        q = {"service": service, "start": start, "end": end, "limit": limit}
        with self.pool.connection() as conn:
            total, errors = self._counts(conn, q)
            failed = conn.execute(f"{SUMMARY} AND {ERROR} ORDER BY time DESC, data->>'span_id' LIMIT %(limit)s", q).fetchall()
            slow = conn.execute(f"{SUMMARY} ORDER BY (data->>'duration_ms')::float DESC, data->>'span_id' LIMIT %(limit)s", q).fetchall()
        return out.model_copy(update={"server_spans": total, "error_spans": errors,
                                      "errors": [SpanSummary.of(r) for r in failed], "slowest": [SpanSummary.of(r) for r in slow]})

    def trace(self, trace_id: str) -> Trace | None:
        with self.pool.connection() as conn:
            rows = conn.execute("""SELECT time, data FROM inf_telemetry WHERE type = 'span' AND data ? 'trace_id' AND data->>'trace_id' = %s
                                   ORDER BY time, data->>'span_id'""", (trace_id,)).fetchall()
        if not rows:
            return None
        return Trace(trace_id=trace_id, spans=[SpanDetail(
            **{k: r["data"][k] for k in ("span_id", "parent_span_id", "service", "name", "kind", "scope", "end",
                                          "duration_ms", "status", "status_message", "events")},
            start=r["time"], attrs={k: v for k, v in r["data"]["attrs"].items() if k not in HIDDEN_ATTRS}) for r in rows])

    def daily(self, day: date, service: str, now: datetime) -> DailyTraces:
        start, end = kst_day(day)
        out = DailyTraces(date=day, service=service, start=start, end=end, expired=start < now - KEEP,
                          server_spans=0, error_spans=0, routes=[])
        if out.expired:
            return out
        q = {"service": service, "start": start, "end": end, "routes": ROUTES}
        duration = "(data->>'duration_ms')::float"
        with self.pool.connection() as conn:
            total, errors = self._counts(conn, q)
            rows = conn.execute(
                f"""SELECT data->'attrs'->>'http.request.method' AS method, data->'attrs'->>'http.route' AS route,
                           count(*) AS requests, count(*) FILTER (WHERE {STATUS_CODE} >= 500) AS server_errors,
                           percentile_cont(0.95) WITHIN GROUP (ORDER BY {duration}) AS p95, max({duration}) AS max
                    FROM inf_telemetry WHERE {SERVER}
                    GROUP BY 1, 2 ORDER BY requests DESC, method NULLS LAST, route NULLS LAST LIMIT %(routes)s""", q).fetchall()
        return out.model_copy(update={"server_spans": total, "error_spans": errors, "routes": [RouteStat(
            method=r["method"], route=r["route"], requests=r["requests"], server_errors=r["server_errors"],
            error_rate=round(r["server_errors"] / r["requests"], 4), p95_ms=round(r["p95"], 3), max_ms=r["max"]) for r in rows]})
