"""통합 API 의 이벤트 저장. SPEC 공통 이벤트 형식 1.0 을 검사하고 원본 테이블과 장애 히스토리(inf_incident_history)에 넣는다.

원본은 category 로 나눈다. security, audit 은 sec_event, application, infrastructure 는 inf_service_event.

형식을 바꾸거나 채워 주지 않는다. 맞으면 그대로 저장하고 틀리면 거절한다. 같은 event_id 는 처음 온 것만 남는다.
화면에 보일 제목과 작성자는 이벤트 내용만으로 정한다. 바로 보낸 이벤트와 나중에 Loki 에서 다시 보낸 이벤트가 같은 행이 된다.
스키마 파일은 SPEC contracts/schemas/common-event-1.0.schema.json 의 사본이다. 여기서 고치지 않는다.
"""
import json
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any, NamedTuple
from uuid import UUID

from jsonschema import Draft202012Validator
from psycopg import sql
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictInt, model_validator

from app.events import EVENTS, FILTER

MAX_EVENTS = 500
TABLE = {"security": "sec_event", "audit": "sec_event", "application": "inf_service_event", "infrastructure": "inf_service_event"}


def _end_of_string(node: dict) -> dict:
    """JSON Schema 의 $ 는 문자열 끝이지만 파이썬의 $ 는 마지막 줄바꿈 앞에서도 맞는다."""
    if isinstance(pattern := node.get("pattern"), str):
        node["pattern"] = pattern.removesuffix("$") + r"\Z"
    return node


VALIDATOR = Draft202012Validator(
    json.loads(Path(__file__).with_name("common-event-1.0.schema.json").read_text(), object_hook=_end_of_string))

# 토큰 -> 그 토큰으로 보낼 수 있는 service
CALLER_SERVICE = {
    "worker": "watchnyang-ops-worker",
    "approvals": "watchnyang-ops-approvals",
    "maemusae": "maemusae-api",
    "external": "external",
}
# 로그가 나온 컨테이너 -> 그 컨테이너가 쓸 수 있는 service. 라벨은 Alloy 가 붙여서 프로그램이 속일 수 없다
ORIGIN_SERVICE = {
    ("watchnyang", "api"): "watchnyang-ops-api",
    ("watchnyang", "worker"): "watchnyang-ops-worker",
    ("watchnyang", "approvals"): "watchnyang-ops-approvals",
}


class Origin(BaseModel):
    """Loki 라벨. worker 가 다른 프로그램의 이벤트를 대신 보낼 때만 붙인다."""

    model_config = ConfigDict(extra="forbid")
    namespace: str
    container: str


class Item(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event: Any
    origin: Origin | None = None


class EventBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[Item] = Field(max_length=MAX_EVENTS)


class HttpSummary(BaseModel):
    """서비스가 1분마다 보내는 HTTP 요청 수. 저장하지 않고 지표만 올린다. 상태 확인과 /metrics 요청은 빼고 센다."""

    model_config = ConfigDict(extra="forbid")
    service: str
    window_end: AwareDatetime
    window_sec: StrictInt = Field(ge=1, le=300)
    requests: StrictInt = Field(ge=0)
    server_errors: StrictInt = Field(ge=0)

    @model_validator(mode="after")
    def _errors_within_requests(self) -> "HttpSummary":
        if self.server_errors > self.requests:
            raise ValueError("server_errors > requests")
        return self


class InvalidEvent(ValueError):
    """이유에는 칸 이름만 적는다. 값에는 가리지 못한 개인정보가 있을 수 있다."""


class HistoryRow(NamedTuple):
    event_id: UUID
    occurred_at: datetime
    filter_group: str
    entry_type: str
    badge_label: str
    title: str
    actor_label: str
    model: str | None
    llm_call_id: int | None
    with_alert_message: bool  # 본문 한 줄에 경보 문구를 쓴다
    detail_body: Jsonb
    display_id: str


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)


def check(event: Any, service: str | None) -> None:
    """service 는 보낸 쪽이 쓸 수 있는 이름이다."""
    for error in VALIDATOR.iter_errors(event):
        raise InvalidEvent(f"{'.'.join(map(str, error.absolute_path)) or 'event'}: {error.validator}")
    if event["service"] != service:
        raise InvalidEvent("service: origin")
    # 스키마의 문자열은 통과하지만 PostgreSQL jsonb 가 받지 않는 글자
    if any(ch == "\0" or "\ud800" <= ch <= "\udfff" for text in _strings(event) for ch in text):
        raise InvalidEvent("event: encoding")
    try:
        datetime.fromisoformat(event["timestamp"])
    except ValueError:
        raise InvalidEvent("timestamp: date") from None
    if event["event_name"].startswith("inf."):
        if event["event_name"] not in EVENTS:
            raise InvalidEvent("event_name: unknown")
        # inf. 이벤트는 와치냥 자신의 것이다. 장애 히스토리에 들어가고 W- 규칙이 본다
        if not service.startswith("watchnyang-ops-"):
            raise InvalidEvent("event_name: service")


def history_row(event: dict) -> HistoryRow | None:
    """검사를 지난 이벤트의 히스토리 행. 장애에 연결되지 않은 이벤트는 로그로만 남긴다."""
    spec = EVENTS.get(event["event_name"])
    if spec is None or event["incident_id"] is None:
        return None
    infra = event["infra"]
    return HistoryRow(
        event_id=UUID(event["event_id"]), occurred_at=datetime.fromisoformat(event["timestamp"]),
        filter_group=FILTER[spec.entry_type], entry_type=spec.entry_type, badge_label=spec.badge,
        title=spec.title.format(**infra), actor_label=spec.actor, model=infra["ai"]["model"],
        llm_call_id=infra["ai"]["llm_call_id"], with_alert_message=event["event_name"] == "inf.alert.received",
        detail_body=Jsonb(event), display_id=event["incident_id"])


class Saved(NamedTuple):
    history: int  # 장애 히스토리에 새로 넣은 행 수
    new: list[dict]  # 처음 받은 이벤트


class EventStore:
    def __init__(self, pool: ConnectionPool):
        self.pool = pool

    def save(self, events: list[dict]) -> Saved:
        """검사를 지난 이벤트를 모두 저장하거나 하나도 저장하지 않는다. 없는 장애의 히스토리 행은 넣지 않는다."""
        if not events:
            return Saved(0, [])
        rows = [r for e in events if (r := history_row(e))]
        new_ids: set[str] = set()
        history = 0
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            for table in sorted(set(TABLE.values())):
                if part := [e for e in events if TABLE[e["category"]] == table]:
                    new_ids |= {r["event_id"] for r in conn.execute(sql.SQL(
                        """INSERT INTO {} (event_id, occurred_at, service, event_name, level, incident_id, payload)
                           SELECT (e->>'event_id')::uuid, (e->>'timestamp')::timestamptz, e->>'service', e->>'event_name',
                                  e->>'level', e->>'incident_id', e
                           FROM jsonb_array_elements(%s) e
                           ON CONFLICT (event_id) DO NOTHING
                           RETURNING event_id::text""").format(sql.Identifier(table)), (Jsonb(part),))}
            if rows:
                cur.executemany(
                    """INSERT INTO inf_incident_history (incident_id, event_id, occurred_at, filter_group, entry_type, badge_label, entry_title,
                                                        actor_label, model, llm_call_id, summary_text, detail_body)
                       SELECT incident_id, %(event_id)s, %(occurred_at)s, %(filter_group)s, %(entry_type)s, %(badge_label)s, %(title)s,
                              %(actor_label)s, %(model)s, (SELECT llm_call_id FROM llm_calls WHERE llm_call_id = %(llm_call_id)s::numeric),
                              CASE WHEN %(with_alert_message)s THEN left(message, 200) END, %(detail_body)s
                       FROM inf_incident_info WHERE display_id = %(display_id)s
                       ON CONFLICT (event_id) DO NOTHING""",
                    [r._asdict() for r in rows])
                history = cur.rowcount
        return Saved(history, list({e["event_id"]: e for e in events if e["event_id"] in new_ids}.values()))
