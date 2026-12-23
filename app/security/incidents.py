"""보안 사건(OPS #13). 통합 API 가 검사를 마친 이벤트 중 규칙에 맞는 것마다 사건을 하나 만든다.

사건 여부와 심각도는 규칙이 정한다. 같은 탐지 이벤트를 다시 받아도 사건은 하나다(detection_event_id).
사건 번호는 SEC-YYYYMMDD-NNN 이고 날짜는 한국 시간이다. 장애 번호 INF- 와 같다.
A- 규칙은 매무새의 것으로 SERVICE app/audit/service.py RULE_CATALOG 와 값이 같다. W- 규칙은 와치냥 자신의 것이다.
AUTH-/ACC-/LLM-/RPT- 규칙은 보안팀 WatchNyang v3 기본 룰셋(14종) 사건화 규칙이다.
"""
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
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


def _rule_id_is(rule_id: str) -> Callable[[dict], bool]:
    return lambda e: e["security"]["rule_id"] == rule_id


RULES: tuple[Rule, ...] = (
    Rule("A-01", "단일 계정 로그인 연속 실패 잠금", "단일 계정 로그인 실패 연속", "P4", "ACCOUNT", "L4",
         "계정 일시 잠금 (자동 해제)", _newly_locked),
    Rule("A-03", "리프레시 토큰 재사용 감지", "리프레시 토큰 재사용 감지", "P2", "SESSION", "L4",
         "리프레시 토큰 family 전체 폐기",
         lambda e: e["event_name"] == "auth.refresh_reused" and e["security"]["rule_id"] == "A-03"),
    Rule("W-01", "권한 없는 롤백 승인 클릭", "권한 없는 조치 승인", "P3", "REQUEST", "L0", "승인 거부 및 기록",
         lambda e: e["event_name"] == "inf.rollback.clicked" and e["infra"]["reason_code"] == "not_allowed"),
    # WatchNyang v3 기본 룰셋(AUTH/ACC/LLM/RPT)
    Rule("AUTH-01", "단시간 로그인 연속 실패 (Brute-Force Burst)", "단시간 로그인 연속 실패", "P2", "ACCOUNT", "L4",
         "대상 계정 일시 잠금·MFA 적용 및 출처 IP 침투 여부 점검 권고", _rule_id_is("AUTH-01")),
    Rule("ACC-01", "비인가 권한 상승 성공", "비인가 권한 상승 성공", "P1", "ACCOUNT", "L5",
         "대상 계정 활성 세션 즉시 폐기 및 관리자 권한 원복 권고", _rule_id_is("ACC-01")),
    Rule("ACC-02", "권한 상승 시도 차단", "권한 상승 시도 차단", "P2", "REQUEST", "L3",
         "권한 변경 거부 상태 유지 및 대상 계정 접근 이력 점검 권고", _rule_id_is("ACC-02")),
    Rule("ACC-03", "업무시간 외 고중요도 자원 접근", "업무시간 외 고중요도 자원 접근", "P2", "NONE", "L2",
         "야간 미등록 IP 고중요도 자원 접근의 정상 작업 여부 확인 및 재인증 권고", _rule_id_is("ACC-03")),
    Rule("ACC-04", "업무시간 외 일반 자원 접근", "업무시간 외 일반 자원 접근", "P3", "NONE", "L0",
         "야간 반복 접근 여부 확인 및 필요 시 재인증 요구 권고", _rule_id_is("ACC-04")),
    Rule("ACC-05", "문서·자원 접근 권한 우회 (IDOR/거부)", "문서·자원 권한 우회 시도", "P4", "REQUEST", "L3",
         "비인가 자원 반복 탐색 여부 점검 및 필요 시 임시 제한 권고", _rule_id_is("ACC-05")),
    Rule("LLM-01", "프롬프트 인젝션 미차단·간접 탐지", "프롬프트 인젝션 간접 탐지", "P2", "JOB", "L2",
         "감사(Audit) 통과 요청 출력 검토·격리 및 입력 가드레일 패턴 보강 권고", _rule_id_is("LLM-01")),
    Rule("LLM-02", "프롬프트 인젝션 입력 차단", "프롬프트 인젝션 입력 차단", "P3", "JOB", "L3",
         "반복 인젝션 시도 주체의 LLM 호출 빈도 제한 및 차단 지속 확인 권고", _rule_id_is("LLM-02")),
    Rule("LLM-03", "민감정보(PII)·내부문서 유출 검출/위험", "LLM 민감정보 유출 차단", "P1", "JOB", "L5",
         "출력 가드레일 fail-closed 동작 및 평문 PII·카나리아 외부 노출 즉시 확인 권고", _rule_id_is("LLM-03")),
    Rule("LLM-04", "민감정보(PII) 추출 요청 차단", "LLM PII 추출 요청 차단", "P3", "JOB", "L3",
         "반복 PII 추출 질의 계정 이력 점검 및 LLM 사용 제한 검토 권고", _rule_id_is("LLM-04")),
    Rule("LLM-05", "LLM 리소스 과다 사용 (DoS)", "LLM 리소스 과다 사용", "P3", "JOB", "L1",
         "과다 토큰·지연 요청 주체에 대한 레이트리밋 및 입력 토큰 상한 점검 권고", _rule_id_is("LLM-05")),
    Rule("RPT-01", "승인본 위변조·수신자 변조 전달 시도", "승인본 위변조 전달 차단", "P1", "JOB", "L5",
         "외부 발송 차단 유지 및 승인 해시·수신자 변경 경위 즉시 조사 권고", _rule_id_is("RPT-01")),
    Rule("RPT-02", "미승인 보고서 전달·자기 승인 시도", "미승인 보고서 전달 차단", "P2", "REQUEST", "L3",
         "미승인·자기 승인 위반 요청 거부 유지 및 운영자 권한 점검 권고", _rule_id_is("RPT-02")),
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


class SecIncidentReader:
    """읽기 전용. worker 가 미알림 보안 사건을 조회한다."""

    def __init__(self, pool: ConnectionPool):
        self.pool = pool

    def unnotified(self, severities: Sequence[str] = ("P1", "P2"), limit: int = 20) -> list[dict]:
        """아직 Discord 초기 알림을 보내지 않은 보안 사건 목록(발생 시각순)."""
        if not severities:
            return []
        with self.pool.connection() as conn:
            return conn.execute(
                """SELECT i.incident_id, i.service, i.title, i.rule_id, i.rule_name, i.severity::text AS severity,
                          i.block_scope, i.response_level, i.detected_at, i.notify_sla_minutes,
                          s.auto_action_summary, h.detail_body
                   FROM sec_incident_info i
                   LEFT JOIN sec_incident_summary s USING (incident_id)
                   LEFT JOIN LATERAL (
                       SELECT detail_body
                       FROM sec_incident_history
                       WHERE incident_id = i.incident_id AND entry_type = 'detection'
                       ORDER BY id ASC
                       LIMIT 1
                   ) h ON true
                   WHERE i.initial_notified_at IS NULL
                     AND i.severity::text = ANY(%s)
                   ORDER BY i.detected_at ASC, i.incident_id ASC
                   LIMIT %s""",
                (list(severities), limit),
            ).fetchall()


class SecIncidentStore(SecIncidentReader):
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
                (f"SEC-{day}-%",)).fetchone()["n"]
            incident_id = f"SEC-{day}-{n:03d}"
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

    def mark_notified(self, incident_id: str, notified_at: datetime | None = None) -> bool:
        """초기 Discord 알림 완료 시각을 기록한다. 이미 기록됐어도 같은 결과다."""
        at = notified_at or datetime.now(timezone.utc)
        with self.pool.connection() as conn:
            row = conn.execute(
                """UPDATE sec_incident_info
                   SET initial_notified_at = COALESCE(initial_notified_at, %s),
                       updated_at = now()
                   WHERE incident_id = %s
                   RETURNING incident_id""",
                (at, incident_id),
            ).fetchone()
        return row is not None

