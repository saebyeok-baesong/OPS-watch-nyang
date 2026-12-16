"""보안 사건(OPS #13). 통합 API 가 검사를 마친 이벤트 중 규칙에 맞는 것마다 사건을 하나 만든다.

사건 여부와 심각도는 규칙이 정한다. 같은 탐지 이벤트를 다시 받아도 사건은 하나다(detection_event_id).
사건 번호는 INC-YYYYMMDD-NNN 이고 날짜는 한국 시간이다. 장애 번호 INF- 와 같다.
A- 규칙은 매무새의 것으로 SERVICE app/audit/service.py RULE_CATALOG 와 값이 같다. W- 규칙은 와치냥 자신의 것이다.
"""
from collections.abc import Callable
from datetime import datetime
from typing import Literal, NamedTuple
from uuid import UUID
from zoneinfo import ZoneInfo

from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

KST = ZoneInfo("Asia/Seoul")

Severity = Literal["P1", "P2", "P3", "P4"]

# SERVICE NOTIFY_SLA_MINUTES 와 같다
NOTIFY_SLA_MINUTES: dict[Severity, int] = {"P1": 30, "P2": 240, "P3": 1440, "P4": 1440}


class Rule(NamedTuple):
    rule_id: str
    title: str
    rule_name: str
    severity: Severity
    block_scope: str
    response_level: str
    auto_action_summary: str
    matches: Callable[[dict], bool]


def _newly_locked(e: dict) -> bool:
    """잠긴 계정에 다시 로그인한 이벤트도 A-01 을 단다. 잠금이 걸린 순간만 실패 횟수가 기준 횟수와 같다(SPEC 공통 형식)."""
    s = e["security"]
    return e["event_name"] == "auth.login_failed" and s["rule_id"] == "A-01" and s["lock_threshold"] is not None \
        and s["failed_count"] == s["lock_threshold"]


RULES: tuple[Rule, ...] = (
    Rule("A-01", "단일 계정 로그인 연속 실패 잠금", "단일 계정 로그인 실패 연속", "P4", "ACCOUNT", "L4",
         "계정 일시 잠금 (자동 해제)", _newly_locked),
    Rule("A-03", "리프레시 토큰 재사용 감지", "리프레시 토큰 재사용 감지", "P2", "SESSION", "L4",
         "리프레시 토큰 family 전체 폐기",
         lambda e: e["event_name"] == "auth.refresh_reused" and e["security"]["rule_id"] == "A-03"),
    Rule("W-01", "권한 없는 롤백 승인 클릭", "권한 없는 조치 승인", "P3", "REQUEST", "L0", "승인 거부 및 기록",
         lambda e: e["event_name"] == "inf.rollback.clicked" and e["infra"]["reason_code"] == "not_allowed"),
)


def detect(event: dict) -> Rule | None:
    """검사를 지난 이벤트에만 쓴다."""
    return next((r for r in RULES if r.matches(event)), None)


class Detection(NamedTuple):
    rule: Rule
    event: dict

    @property
    def event_id(self) -> UUID:
        return UUID(self.event["event_id"])

    @property
    def detected_at(self) -> datetime:
        return datetime.fromisoformat(self.event["timestamp"])


class SecIncidentStore:
    def __init__(self, pool: ConnectionPool):
        self.pool = pool

    def open(self, d: Detection) -> str | None:
        """새로 연 사건 번호. 이미 연 탐지 이벤트면 None."""
        r = d.rule
        with self.pool.connection() as conn, conn.transaction():
            # 동시에 받아도 같은 번호가 나오지 않게 커밋까지 채번을 한 줄로 세운다
            conn.execute("SELECT pg_advisory_xact_lock(hashtext('sec_incident_info.incident_id'))")
            if conn.execute("SELECT 1 FROM sec_incident_info WHERE detection_event_id = %s", (d.event_id,)).fetchone():
                return None
            day = d.detected_at.astimezone(KST).strftime("%Y%m%d")
            n = conn.execute(
                "SELECT coalesce(max(split_part(incident_id, '-', 3)::int), 0) + 1 AS n FROM sec_incident_info WHERE incident_id LIKE %s",
                (f"INC-{day}-%",)).fetchone()["n"]
            incident_id = f"INC-{day}-{n:03d}"
            conn.execute(
                """INSERT INTO sec_incident_info (incident_id, service, title, rule_id, rule_name, severity, block_scope,
                                                  response_level, owner_name, detected_at, notify_sla_minutes, detection_event_id)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, '보안 담당', %s, %s, %s)""",
                (incident_id, d.event["service"], r.title, r.rule_id, r.rule_name, r.severity, r.block_scope,
                 r.response_level, d.detected_at, NOTIFY_SLA_MINUTES[r.severity], d.event_id))
            conn.execute(
                """INSERT INTO sec_incident_summary (incident_id, based_on_at, auto_action_summary, auto_fields)
                   VALUES (%s, %s, %s, '{status,auto_action_summary}')""",
                (incident_id, d.detected_at, r.auto_action_summary))
            conn.execute(
                """INSERT INTO sec_incident_history (incident_id, occurred_at, filter_group, entry_type, badge_label, title,
                                                     actor_label, audit_event_id, detail_body)
                   VALUES (%s, %s, 'system', 'detection', '탐지', %s, '보안 탐지 모듈', %s, %s)""",
                (incident_id, d.detected_at, f"{r.rule_id} {r.title}", d.event_id,
                 Jsonb({"rule_id": r.rule_id, "severity": r.severity, "block_scope": r.block_scope,
                        "response_level": r.response_level, "auto_action": r.auto_action_summary, "event": d.event})))
        return incident_id

