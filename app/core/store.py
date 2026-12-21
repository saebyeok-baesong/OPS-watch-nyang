"""장애 기록(infra_incident 스키마)."""
from datetime import date, datetime
from uuid import UUID

from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool
from pydantic import BaseModel

from app.incident import Incident

TERMINAL = {"runbook", "analyzed", "fix_proposed", "budget_exceeded", "llm_unavailable", "failed"}


class IncidentRecord(BaseModel):
    """GET /api/v1/incidents/{id} 의 본문이기도 하다."""

    incident_id: str
    display_id: str
    status: str
    fingerprint: str
    incident: Incident
    result: dict
    report: str | None
    card_channel_id: str | None
    card_message_id: str | None
    alert_resolved_at: datetime | None


class IncidentSummary(BaseModel):
    """목록의 한 줄. 근거와 보고서 본문은 한 건 조회로 본다."""

    incident_id: str
    display_id: str
    status: str
    alertname: str
    app: str
    namespace: str
    severity: str | None
    message: str
    ai_category: str | None
    alert_started_at: datetime
    alert_resolved_at: datetime | None
    created_at: datetime


RECORD_COLUMNS = """incident_id, display_id, analysis_status AS status, fingerprint, incident, analysis_result AS result, report,
                          card_channel_id, card_message_id, alert_resolved_at"""


class IncidentReader:
    def __init__(self, pool: ConnectionPool):
        self.pool = pool

    def get(self, incident_id: str) -> IncidentRecord | None:
        with self.pool.connection() as conn:
            row = conn.execute(
                f"SELECT {RECORD_COLUMNS} FROM inf_incident_info WHERE incident_id = %s",
                (incident_id,),
            ).fetchone()
        return IncidentRecord.model_validate(row) if row else None

    def summaries(self, day: date | None, status: str | None, limit: int) -> list[IncidentSummary]:
        """최근 시작한 것부터. day 는 알림이 시작한 한국 날짜다."""
        with self.pool.connection() as conn:
            rows = conn.execute(
                """SELECT incident_id, display_id, analysis_status AS status, alertname, app, namespace, severity, message,
                          ai_category, alert_started_at, alert_resolved_at, created_at
                   FROM inf_incident_info
                   WHERE (%(day)s::date IS NULL OR (alert_started_at AT TIME ZONE 'Asia/Seoul')::date = %(day)s)
                     AND (%(status)s::text IS NULL OR analysis_status = %(status)s)
                   ORDER BY alert_started_at DESC, display_id DESC LIMIT %(limit)s""",
                {"day": day, "status": status, "limit": limit},
            ).fetchall()
        return [IncidentSummary.model_validate(r) for r in rows]

    def display_id(self, incident_id: str) -> str | None:
        """화면과 이벤트에 쓰는 번호(INF-YYYYMMDD-NNN)."""
        with self.pool.connection() as conn:
            row = conn.execute("SELECT display_id FROM inf_incident_info WHERE incident_id = %s", (incident_id,)).fetchone()
        return row["display_id"] if row else None

    def llm_context(self, incident_id: str) -> dict:
        """LLM 입력(app.llm.prompts.build_inf_incident_llm_input)의 장애 기록 값."""
        with self.pool.connection() as conn:
            return conn.execute(
                """SELECT i.display_id, i.analysis_status AS status,
                          (SELECT count(*) FROM inf_incident_info p
                           WHERE p.fingerprint = i.fingerprint AND p.incident_id <> i.incident_id
                             AND p.alert_started_at >= i.alert_started_at - interval '24 hours' AND p.alert_started_at < i.alert_started_at
                          )::int AS prev_24h_incidents
                   FROM inf_incident_info i WHERE i.incident_id = %s""",
                (incident_id,),
            ).fetchone()

    def history(self, incident_id: str) -> list[dict]:
        """진행 기록, 오래된 것부터. 원본 이벤트(detail_body)는 event_id 로 찾는다."""
        with self.pool.connection() as conn:
            return conn.execute(
                """SELECT event_id, occurred_at, filter_group, entry_type, badge_label, entry_title AS title, actor_label, model,
                          summary_text, ai_overridden
                   FROM inf_incident_history WHERE incident_id = %s ORDER BY occurred_at, history_id""",
                (incident_id,),
            ).fetchall()

    def actions(self, incident_id: str) -> list[dict]:
        with self.pool.connection() as conn:
            return conn.execute(
                """SELECT action_type AS action, target, approver, action_status AS status, action_detail AS detail,
                          action_approved_at AS approved_at, action_finished_at AS finished_at
                   FROM inf_action WHERE incident_id = %s""",
                (incident_id,),
            ).fetchall()


class IncidentStore(IncidentReader):
    """쓰기. 통합 API 만 쓴다."""

    def create(self, incident_id: str, fp: str, inc: Incident) -> None:
        with self.pool.connection() as conn, conn.transaction():
            # 동시에 접수해도 같은 번호가 나오지 않게 커밋까지 채번을 한 줄로 세운다
            conn.execute("SELECT pg_advisory_xact_lock(hashtext('inf_incident_info.display_id'))")
            row = conn.execute(
                """SELECT to_char(now() AT TIME ZONE 'Asia/Seoul', 'YYYYMMDD') AS day,
                          coalesce(max(split_part(display_id, '-', 3)::int), 0) + 1 AS n
                   FROM inf_incident_info
                   WHERE display_id LIKE 'INF-' || to_char(now() AT TIME ZONE 'Asia/Seoul', 'YYYYMMDD') || '-%'""",
            ).fetchone()
            conn.execute(
                """INSERT INTO inf_incident_info (incident_id, display_id, fingerprint, alertname, alert_fingerprint, app,
                                                  namespace, severity, message, alert_started_at, incident, analysis_status)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'queued')""",
                (incident_id, f"INF-{row['day']}-{row['n']:03d}", fp, inc.alertname, inc.alert_fingerprint, inc.app,
                 inc.namespace, inc.severity, inc.message, inc.occurred_at, Jsonb(inc.model_dump(mode="json"))),
            )

    def discard(self, incident_id: str) -> None:
        """작업을 큐에 넣지 못한 장애를 지운다. 히스토리가 한 행이라도 있으면 외래 키가 막는다."""
        with self.pool.connection() as conn:
            conn.execute("DELETE FROM inf_incident_info WHERE incident_id = %s", (incident_id,))

    def open_alert_incident(self, alert_fingerprint: str) -> str | None:
        """같은 알림의 장애가 아직 해소되지 않았으면 그 ID. Alertmanager는 해소 전까지 같은 알림을 다시 보낸다."""
        with self.pool.connection() as conn:
            row = conn.execute(
                """SELECT incident_id FROM inf_incident_info WHERE alert_fingerprint = %s AND alert_resolved_at IS NULL
                   ORDER BY created_at DESC LIMIT 1""",
                (alert_fingerprint,),
            ).fetchone()
        return row["incident_id"] if row else None

    def resolve_alert(self, alert_fingerprint: str, resolved_at: datetime) -> list[str]:
        """처음 해소로 바뀐 장애 ID. 해소 알림이 다시 와도 빈 목록이다."""
        with self.pool.connection() as conn:
            rows = conn.execute(
                """UPDATE inf_incident_info SET alert_resolved_at = %s
                   WHERE alert_fingerprint = %s AND alert_resolved_at IS NULL RETURNING incident_id""",
                (resolved_at, alert_fingerprint),
            ).fetchall()
        return [r["incident_id"] for r in rows]

    def reopen_alert(self, incident_id: str) -> None:
        with self.pool.connection() as conn:
            conn.execute("UPDATE inf_incident_info SET alert_resolved_at = NULL WHERE incident_id = %s", (incident_id,))

    def metrics(self, incident_id: str) -> dict | None:
        """저장한 5xx 통계."""
        with self.pool.connection() as conn:
            row = conn.execute("SELECT incident_metrics FROM inf_incident_info WHERE incident_id = %s", (incident_id,)).fetchone()
        return row["incident_metrics"] if row else None

    def without_metrics(self, ended_before: datetime, started_before: datetime, limit: int) -> list[IncidentRecord]:
        """통계를 저장하지 않은 장애 중 ended_before 전에 해소됐거나, 해소와 상관없이 started_before 전에 시작한 것. 오래된 것부터."""
        with self.pool.connection() as conn:
            rows = conn.execute(
                f"""SELECT {RECORD_COLUMNS} FROM inf_incident_info
                    WHERE incident_metrics IS NULL AND (alert_resolved_at <= %s OR alert_started_at <= %s)
                    ORDER BY alert_started_at LIMIT %s""",
                (ended_before, started_before, limit),
            ).fetchall()
        return [IncidentRecord.model_validate(r) for r in rows]

    def save_metrics(self, incident_id: str, metrics: dict) -> None:
        with self.pool.connection() as conn:
            conn.execute("UPDATE inf_incident_info SET incident_metrics = %s WHERE incident_id = %s AND incident_metrics IS NULL",
                         (Jsonb(metrics), incident_id))

    def set_status(self, incident_id: str, status: str, report: str | None, result: dict) -> bool:
        cls = result.get("classification") or {}
        with self.pool.connection() as conn:
            return conn.execute(
                """UPDATE inf_incident_info SET analysis_status = %s, updated_at = now(), report = coalesce(%s, report),
                     ai_category = coalesce(%s, ai_category), needs_code_fix = coalesce(%s, needs_code_fix),
                     analysis_result = analysis_result || %s,
                     analysis_finished_at = CASE WHEN %s THEN now() ELSE analysis_finished_at END
                   WHERE incident_id = %s""",
                (status, report, cls.get("category"), cls.get("needs_code_fix"), Jsonb(result), status in TERMINAL,
                 incident_id),
            ).rowcount == 1

    def set_card(self, incident_id: str, channel_id: str, message_id: str) -> bool:
        with self.pool.connection() as conn:
            return conn.execute("UPDATE inf_incident_info SET card_channel_id = %s, card_message_id = %s WHERE incident_id = %s",
                                (channel_id, message_id, incident_id)).rowcount == 1

    def start_action(self, incident_id: str, action: str, target: str, approver: str, attempt_id: UUID) -> bool:
        """처음 승인이면 True. 같은 장애의 같은 조치는 한 번만 실행한다(두 사람이 동시에 눌러도).
        같은 attempt_id 로 다시 물으면 처음과 같은 답을 준다."""
        with self.pool.connection() as conn:
            conn.execute(
                """INSERT INTO inf_action (incident_id, action_type, target, approver, action_status, attempt_id)
                   VALUES (%s, %s, %s, %s, 'running', %s)
                   ON CONFLICT (incident_id, action_type) DO NOTHING""",
                (incident_id, action, target, approver, attempt_id),
            )
            row = conn.execute("SELECT attempt_id FROM inf_action WHERE incident_id = %s AND action_type = %s",
                               (incident_id, action)).fetchone()
        return row["attempt_id"] == attempt_id

    def finish_action(self, incident_id: str, action: str, status: str, detail: str) -> bool:
        with self.pool.connection() as conn:
            return conn.execute(
                """UPDATE inf_action SET action_status = %s, action_detail = %s, action_finished_at = now()
                   WHERE incident_id = %s AND action_type = %s""",
                (status, detail, incident_id, action),
            ).rowcount == 1
