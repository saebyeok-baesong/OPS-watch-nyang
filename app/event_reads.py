"""시간 구간의 이벤트와 매무새 로그 줄을 와치냥 웹에 읽어 준다. 응답은 SPEC contracts/events-logs-read.md 의 스키마를 지킨다."""
import base64
import json
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal, NamedTuple
from uuid import UUID

from psycopg_pool import ConnectionPool
from pydantic import AwareDatetime, BaseModel, StringConstraints

from app.traces import HIDDEN_ATTRS, KEEP, Ms

EVENTS_MAX = timedelta(days=31)
LOGS_MAX = timedelta(hours=24)

Category = Literal["security", "audit", "infrastructure", "application"]
Level = Literal["DEBUG", "INFO", "WARN", "ERROR", "FATAL"]
Severity = Literal["DEBUG", "INFO", "WARN", "ERROR", "CRITICAL"]
Term = Annotated[str, StringConstraints(pattern=r"^[^\x00]+$")]  # PostgreSQL 은 NUL 이 든 글자를 받지 않는다
IncidentNo = Annotated[str, StringConstraints(pattern=r"^(INF|SEC)-[0-9]{8}-[0-9]{2,3}$")]
TraceId = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")]


class InvalidRead(ValueError):
    pass


class Window(NamedTuple):
    start: datetime
    end: datetime

    @classmethod
    def of(cls, start: AwareDatetime, end: AwareDatetime, longest: timedelta) -> "Window":
        if start >= end:
            raise InvalidRead("start must be before end")
        if end - start > longest:
            raise InvalidRead(f"range must be at most {longest // timedelta(hours=1)} hours")
        return cls(start, end)


class Cursor(NamedTuple):
    """앞쪽의 마지막 행. 다음 쪽은 이보다 오래된 행부터다."""

    time: datetime
    id: str

    def encode(self) -> str:
        return base64.urlsafe_b64encode(f"{self.time.isoformat()}|{self.id}".encode()).decode()

    @classmethod
    def decode(cls, value: str, id_type: type[UUID] | type[int]) -> "Cursor":
        try:
            time, _, row_id = base64.b64decode(value, altchars=b"-_", validate=True).decode().partition("|")
            cursor = cls(datetime.fromisoformat(time), str(id_type(row_id)))
        except ValueError as e:
            raise InvalidRead("invalid cursor") from e
        if cursor.time.tzinfo is None or (id_type is int and not 0 <= int(cursor.id) < 2**63):
            raise InvalidRead("invalid cursor")
        return cursor


class EventRow(BaseModel):
    received_at: Ms
    incident_ids: list[str]
    event: dict[str, Any]


class EventsPage(BaseModel):
    start: Ms
    end: Ms
    total: int
    events: list[EventRow]
    next_cursor: str | None


class LogRow(BaseModel):
    log_id: str
    time: Ms
    severity: str
    logger: str
    container: str
    body: str | None
    request_id: str | None
    trace_id: str | None
    span_id: str | None
    attrs: dict[str, Any]

    @classmethod
    def of(cls, row: dict) -> "LogRow":
        d, attrs = row["data"], row["data"]["attrs"]
        body = d["body"]
        request_id = attrs.get("request_id")
        return cls(log_id=str(row["telemetry_id"]), time=row["time"], severity=d["severity"], logger=d["scope"],
                   container=d["container"],
                   body=body if body is None or isinstance(body, str) else json.dumps(body, ensure_ascii=False),
                   request_id=None if request_id in ("", "-") else request_id,  # 매무새는 요청 밖의 로그에 - 를 넣는다
                   trace_id=d.get("trace_id"), span_id=d.get("span_id") or None,
                   attrs={k: v for k, v in attrs.items() if k not in (*HIDDEN_ATTRS, "request_id")})


class LogsPage(BaseModel):
    service: str
    start: Ms
    end: Ms
    expired: bool
    logs: list[LogRow]
    next_cursor: str | None


def _next(rows: list[dict], limit: int, time: str, row_id: str) -> str | None:
    """한 행을 더 읽어 다음 쪽이 있는지 안다."""
    return Cursor(rows[limit - 1][time], str(rows[limit - 1][row_id])).encode() if len(rows) > limit else None


class EventReader:
    def __init__(self, pool: ConnectionPool):
        self.pool = pool

    def events(self, window: Window, limit: int, cursor: str | None = None, category: list[Category] | None = None,
               service: list[str] | None = None, level: list[Level] | None = None, event_name: str | None = None,
               incident_id: str | None = None) -> EventsPage:
        after = Cursor.decode(cursor, UUID) if cursor else None
        where = ["occurred_at >= %(start)s", "occurred_at < %(end)s"]
        if category:
            where.append("payload->>'category' = ANY(%(category)s)")
        if service:
            where.append("service = ANY(%(service)s)")
        if level:
            where.append("level = ANY(%(level)s)")
        if event_name:
            where.append("event_name = %(event_name)s")
        if incident_id:
            # 보안 이벤트는 사건보다 먼저 저장되어 incident_id 가 비어 있다
            where.append("""(incident_id = %(incident_id)s OR event_id =
                             (SELECT detection_event_id FROM sec_incident_info WHERE incident_id = %(incident_id)s))""")
        q = {**window._asdict(), "category": category, "service": service, "level": level, "event_name": event_name,
             "incident_id": incident_id, "limit": limit + 1, **({"after": after.time, "after_id": after.id} if after else {})}
        matched = " UNION ALL ".join(
            f"SELECT event_id, occurred_at, received_at, payload FROM {table} WHERE {' AND '.join(where)}"
            for table in ("sec_event", "inf_service_event"))
        older = "WHERE (e.occurred_at, e.event_id) < (%(after)s, %(after_id)s::uuid)" if after else ""
        with self.pool.connection() as conn:
            total = conn.execute(f"SELECT count(*) AS n FROM ({matched}) e", q).fetchone()["n"]
            rows = conn.execute(
                f"""SELECT e.*, i.incident_id AS opened FROM ({matched}) e
                    LEFT JOIN sec_incident_info i ON i.detection_event_id = e.event_id {older}
                    ORDER BY e.occurred_at DESC, e.event_id DESC LIMIT %(limit)s""", q).fetchall()
        return EventsPage(start=window.start, end=window.end, total=total, next_cursor=_next(rows, limit, "occurred_at", "event_id"),
                          events=[EventRow(received_at=r["received_at"], event=r["payload"], incident_ids=list(dict.fromkeys(
                              i for i in (r["payload"]["incident_id"], r["opened"]) if i))) for r in rows[:limit]])

    def logs(self, window: Window, now: datetime, limit: int, service: str, cursor: str | None = None,
             severity: list[Severity] | None = None, request_id: str | None = None, trace_id: str | None = None) -> LogsPage:
        after = Cursor.decode(cursor, int) if cursor else None
        where = ["type = 'log'", "data->>'service' = %(service)s", "time >= %(start)s", "time < %(end)s"]
        if severity:
            where.append("data->>'severity' = ANY(%(severity)s)")
        if request_id:
            where.append("data->'attrs'->>'request_id' = %(request_id)s")
        if trace_id:
            where.append("data ? 'trace_id' AND data->>'trace_id' = %(trace_id)s")
        if after:
            where.append("(time, telemetry_id) < (%(after)s, %(after_id)s::bigint)")
        q = {**window._asdict(), "service": service, "severity": severity, "request_id": request_id, "trace_id": trace_id,
             "limit": limit + 1, **({"after": after.time, "after_id": after.id} if after else {})}
        with self.pool.connection() as conn:
            rows = conn.execute(f"""SELECT telemetry_id, time, data FROM inf_telemetry WHERE {' AND '.join(where)}
                                    ORDER BY time DESC, telemetry_id DESC LIMIT %(limit)s""", q).fetchall()
        return LogsPage(service=service, start=window.start, end=window.end, expired=window.start < now - KEEP,
                        logs=[LogRow.of(r) for r in rows[:limit]], next_cursor=_next(rows, limit, "time", "telemetry_id"))
