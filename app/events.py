"""인프라 이벤트 로그(설계 watchnyang-infra-events, 24종).

이벤트 하나는 두 곳에 남는다. stdout 에 logger=ops.event JSON 한 줄(Alloy 가 Loki 로 보낸다), 장애에 연결된 이벤트면
inf_incident_history 한 행(detail_body 에 같은 JSON). 같은 key 로 다시 내면 같은 event_id 라 행이 더 생기지 않는다.
"""
import hashlib
import hmac
import json
import logging
import sys
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal, NamedTuple

from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

SCHEMA_VERSION = "1.0"
TENANT_ID = "watchnyang-default"
PRIVACY = {"policy_version": "2.0", "key_version": "v1", "status": "sanitized", "methods": ["field_policy", "hmac"]}
EVENT_NS = uuid.UUID("6f1c3f0e-7a52-4c0b-9d8e-2b5f4a1e9c37")

Category = Literal["infrastructure", "application", "audit"]
Level = Literal["DEBUG", "INFO", "WARN", "ERROR", "FATAL"]
EntryType = Literal["cluster", "deploy", "alert", "receive", "ai_step", "card", "action", "resolved", "note"]
Outcome = Literal["success", "failure", "unknown"]
Source = Literal["application", "container", "cloud", "collector"]


class Spec(NamedTuple):
    category: Category
    level: Level
    entry_type: EntryType
    badge: str
    source: Source = "application"


# 화면 필터 탭: AI 분석 / 감지·접수·해소 / 배포 / 조치·보고
FILTER: dict[EntryType, str] = {"ai_step": "ai", "alert": "alert", "receive": "alert", "resolved": "alert",
                                "cluster": "deploy", "deploy": "deploy", "card": "action", "action": "action", "note": "action"}

EVENTS: dict[str, Spec] = {
    "inf.cluster.started": Spec("infrastructure", "INFO", "cluster", "클러스터"),
    "inf.cluster.stopping": Spec("infrastructure", "INFO", "cluster", "클러스터"),
    "inf.deploy.synced": Spec("infrastructure", "INFO", "deploy", "배포"),
    "inf.alert.received": Spec("infrastructure", "WARN", "alert", "감지", "collector"),
    "inf.alert.deduplicated": Spec("infrastructure", "INFO", "alert", "감지", "collector"),
    "inf.alert.resolved": Spec("infrastructure", "INFO", "resolved", "해소", "collector"),
    "inf.incident.opened": Spec("infrastructure", "ERROR", "receive", "접수", "collector"),
    "inf.evidence.collected": Spec("infrastructure", "INFO", "receive", "접수", "collector"),
    "inf.evidence.lookup_failed": Spec("infrastructure", "WARN", "receive", "접수", "collector"),
    "inf.ai.classified": Spec("application", "INFO", "ai_step", "AI 분석"),
    "inf.ai.runbook_retrieved": Spec("application", "INFO", "ai_step", "AI 분석"),
    "inf.ai.root_cause_analyzed": Spec("application", "INFO", "ai_step", "AI 분석"),
    "inf.ai.fix_generated": Spec("application", "INFO", "ai_step", "AI 분석"),
    "inf.ai.budget_exceeded": Spec("application", "WARN", "ai_step", "AI 분석"),
    "inf.card.posted": Spec("audit", "INFO", "card", "알림"),
    "inf.card.post_failed": Spec("infrastructure", "ERROR", "card", "알림"),
    "inf.rollback.proposed": Spec("audit", "WARN", "action", "조치"),
    "inf.rollback.clicked": Spec("audit", "WARN", "action", "조치"),
    "inf.rollback.merged": Spec("infrastructure", "WARN", "action", "조치"),
    "inf.rollback.refused": Spec("audit", "WARN", "action", "조치"),
    "inf.incident.report_added": Spec("audit", "INFO", "note", "경과 보고"),
    "inf.incident.closed": Spec("infrastructure", "INFO", "ai_step", "분석 완료"),
    "inf.incident.failed": Spec("infrastructure", "ERROR", "ai_step", "분석 실패"),
    "inf.report.approved": Spec("audit", "INFO", "note", "보고서"),
}

LOG_LEVEL = {"DEBUG": logging.DEBUG, "INFO": logging.INFO, "WARN": logging.WARNING, "ERROR": logging.ERROR, "FATAL": logging.CRITICAL}

class _StdoutHandler(logging.StreamHandler):
    """쓸 때마다 지금의 sys.stdout 에 쓴다."""

    @property
    def stream(self):
        return sys.stdout

    @stream.setter
    def stream(self, _value) -> None:
        pass


log = logging.getLogger("ops.event")
# 다른 로그와 달리 앞에 시각, 이름을 붙이지 않는다. Loki 에서 줄 전체를 | json 으로 읽는다
log.propagate = False
if not log.handlers:
    _handler = _StdoutHandler()
    _handler.setFormatter(logging.Formatter("%(message)s"))
    log.addHandler(_handler)
log.setLevel(logging.INFO)


@dataclass(frozen=True)
class Event:
    name: str
    title: str
    incident_id: str | None = None  # 내부 hex ID. 로그에는 display_id(INF-YYYYMMDD-NN)로 바꿔 남긴다
    key: str | None = None  # 같은 일을 다시 낼 때 같은 event_id 가 되게 하는 값. 없으면 매번 새 ID
    level: Level | None = None
    outcome: Outcome = "success"
    occurred_at: datetime | None = None
    summary: str | None = None
    actor_label: str = "시스템"
    model: str | None = None
    llm_call_id: int | None = None
    request_id: str | None = None
    actor: dict | None = None
    alert: dict | None = None
    target: dict | None = None
    deploy: dict | None = None
    ai: dict | None = None
    action: dict | None = None
    error_code: str | None = None
    reason_code: str | None = None
    report_hash: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.name not in EVENTS:
            raise ValueError(f"unknown event: {self.name}")


def pseudonym_ref(key: bytes, tenant_id: str, kind: str, raw: str, key_version: str = "v1") -> str:
    """SPEC 공통 이벤트 형식의 가명. SERVICE app/audit/service.py hmac_ref 와 같은 방법이다.

    HMAC 입력은 JSON 배열 ["audit", tenant_id, 종류, 앞뒤 공백 없앤 소문자 값]이고(구분자 공백 없음,
    ASCII 밖 글자는 \\uXXXX), 결과는 HMAC-SHA256 16진수 64자 전체다. 기대값은 SPEC
    fixtures/events/pseudonym-vectors.json 에 있다.
    """
    msg = json.dumps(["audit", tenant_id, kind, raw.strip().lower()], separators=(",", ":")).encode()
    return f"{kind}_{key_version}_{hmac.new(key, msg, hashlib.sha256).hexdigest()}"


class EventLog:
    def __init__(self, pool: ConnectionPool, *, service: str, environment: str, actor_hmac_key: str):
        self.pool = pool
        self.service = service
        self.environment = environment
        self._actor_key = actor_hmac_key.encode()

    def actor_ref(self, user_id: str) -> dict:
        """Discord 사용자 ID 를 그대로 남기지 않는다. CLI 승인(cli:이름)도 같은 방식으로 가린다."""
        return {"ref": pseudonym_ref(self._actor_key, TENANT_ID, "op", user_id)}

    def emit(self, ev: Event) -> dict | None:
        """남긴 JSON. 같은 event_id 가 이미 남아 있으면 None."""
        spec = EVENTS[ev.name]
        occurred_at = ev.occurred_at or datetime.now(timezone.utc)
        event_id = str(uuid.uuid5(EVENT_NS, f"{ev.incident_id}:{ev.name}:{ev.key}") if ev.key else uuid.uuid4())
        payload = {
            "schema_version": SCHEMA_VERSION, "event_id": event_id,
            "timestamp": occurred_at.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "tenant_id": TENANT_ID, "service": self.service, "environment": self.environment, "source": spec.source,
            "category": spec.category, "event_name": ev.name, "level": ev.level or spec.level, "outcome": ev.outcome,
            "actor": ev.actor,
        }
        optional = {"request_id": ev.request_id, "alert": ev.alert, "target": ev.target, "deploy": ev.deploy, "ai": ev.ai,
                    "action": ev.action, "error": {"code": ev.error_code} if ev.error_code else None,
                    "reason_code": ev.reason_code, "report_hash": ev.report_hash, "meta": ev.meta or None}
        payload.update({k: v for k, v in optional.items() if v is not None})
        payload["privacy"] = PRIVACY
        if ev.incident_id:
            display_id = self._record(ev, spec, occurred_at, payload)
            if display_id is None:
                return None
            payload = {**payload, "incident_id": display_id}
        log.log(LOG_LEVEL[payload["level"]], json.dumps(payload, ensure_ascii=False, default=str))
        return payload

    def _record(self, ev: Event, spec: Spec, occurred_at: datetime, payload: dict) -> str | None:
        with self.pool.connection() as conn:
            row = conn.execute(
                """INSERT INTO inf_incident_history (incident_id, occurred_at, filter_group, entry_type, badge_label, title,
                                                    actor_label, model, summary_text, llm_call_id, detail_body)
                   SELECT i.incident_id, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                          %s::jsonb || jsonb_build_object('incident_id', i.display_id)
                   FROM inf_incident_info i
                   WHERE i.incident_id = %s
                     AND NOT EXISTS (SELECT 1 FROM inf_incident_history h
                                     WHERE h.incident_id = i.incident_id AND h.detail_body->>'event_id' = %s)
                   RETURNING detail_body->>'incident_id' AS display_id""",
                (occurred_at, FILTER[spec.entry_type], spec.entry_type, spec.badge, ev.title, ev.actor_label, ev.model,
                 ev.summary, ev.llm_call_id, Jsonb(payload), ev.incident_id, payload["event_id"]),
            ).fetchone()
        return row["display_id"] if row else None
