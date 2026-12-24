"""경보 이력(inf_alert). 장애 접수와 따로 저장해서 한쪽이 실패해도 다른 쪽은 그대로 돈다."""
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

from app.alerts import Alert


class AlertHistory:
    def __init__(self, pool: ConnectionPool):
        self.pool = pool

    def save(self, alerts: list[Alert]) -> None:
        """Alertmanager 는 해소 전까지 같은 경보를 다시 보낸다. 다시 와도 한 행이고, 늦게 온 발생 알림이 해소 시각을 지우지 않는다."""
        with self.pool.connection() as conn, conn.transaction():
            for a in alerts:
                conn.execute(
                    """INSERT INTO inf_alert (alert_fingerprint, alert_fired_at, alert_name, alert_severity, alert_message,
                                              alert_resolved_at, alert_payload)
                       VALUES (%s, %s, %s, %s, %s, %s, %s)
                       ON CONFLICT (alert_fingerprint, alert_fired_at) DO UPDATE
                       SET alert_resolved_at = EXCLUDED.alert_resolved_at
                       WHERE inf_alert.alert_resolved_at IS NULL AND EXCLUDED.alert_resolved_at IS NOT NULL""",
                    (a.fingerprint, a.starts_at, a.name, a.labels.get("severity", "unknown"), a.text,
                     a.ends_at if a.status == "resolved" else None,
                     Jsonb({"labels": a.labels, "annotations": a.annotations})),
                )
