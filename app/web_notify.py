"""와치냥 웹에 장애가 생기거나 바뀌었다고 먼저 알린다. 웹은 알림을 받고 읽기 API 로 근거를 가져간다.

보낼 알림은 장애 기록의 상태에서 만든다. 접수되면 created, 분석이 끝나면 analyzed, 경보가 풀리면 resolved,
5xx 통계를 확정하면 metrics_final 이다. 장애마다 종류별로 한 번씩만 만들어서 여러 Pod 가 함께 돌아도 같다.
본문에는 근거를 넣지 않는다. 몸체와 시각으로 HMAC-SHA256 서명을 붙인다.
2xx 가 아니면 늦춰서 다시 보내고, MAX_TRIES 번 실패하면 그만둔다. 웹은 켜질 때 장애 목록으로 놓친 것을 맞춘다.
웹이 응답하지 않으면 그 차례에는 더 보내지 않는다. 행을 잠근 채 시간 제한을 여러 번 기다리지 않기 위해서다.
"""
import hashlib
import hmac
import json
import logging
import threading
import time
from datetime import datetime, timedelta, timezone

import httpx
from psycopg_pool import ConnectionPool

from app.core.store import TERMINAL

log = logging.getLogger(__name__)

EVERY_SEC = 2
BATCH = 20
MAX_TRIES = 12  # 30초부터 두 배씩, 30분을 넘지 않게 늦추면 마지막 시도는 처음 보낸 지 약 3시간 40분 뒤
FIRST_DELAY = timedelta(seconds=30)
MAX_DELAY = timedelta(minutes=30)
LOOKBACK = timedelta(days=2)  # 처음 켰을 때 이보다 오래된 장애는 알리지 않는다. 장애는 24시간 안에 끝난다
KEEP = timedelta(days=30)

ENQUEUE = """
INSERT INTO inf_web_notification (incident_id, event)
SELECT i.incident_id, e.event
FROM inf_incident_info i
CROSS JOIN LATERAL (VALUES (1, 'incident.created', true),
                           (2, 'incident.analyzed', i.analysis_status = ANY(%(terminal)s)),
                           (3, 'incident.resolved', i.alert_resolved_at IS NOT NULL),
                           (4, 'incident.metrics_final', i.incident_metrics IS NOT NULL)) AS e(n, event, due)
WHERE e.due AND i.created_at > now() - %(lookback)s
ORDER BY i.created_at, e.n
ON CONFLICT (incident_id, event) DO NOTHING"""

DUE = """
SELECT n.notification_id, n.incident_id, n.event, n.tries, n.created_at, i.display_id, i.alertname, i.app, i.namespace,
       i.severity, i.analysis_status, i.alert_started_at, i.alert_resolved_at
FROM inf_web_notification n JOIN inf_incident_info i USING (incident_id)
WHERE n.sent_at IS NULL AND n.tries < %(max)s AND n.next_at <= now()
ORDER BY n.notification_id LIMIT %(batch)s FOR UPDATE OF n SKIP LOCKED"""


def _time(t: datetime | None) -> str | None:
    return t.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z") if t else None


def body(row: dict) -> bytes:
    return json.dumps({
        "event_id": f"{row['incident_id']}:{row['event']}", "event": row["event"], "detected_at": _time(row["created_at"]),
        "incident_id": row["incident_id"], "display_id": row["display_id"], "alertname": row["alertname"],
        "app": row["app"], "namespace": row["namespace"], "severity": row["severity"], "status": row["analysis_status"],
        "alert_started_at": _time(row["alert_started_at"]), "alert_resolved_at": _time(row["alert_resolved_at"]),
    }, ensure_ascii=False, separators=(",", ":")).encode()


def signature(secret: str, timestamp: int, content: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), f"{timestamp}.".encode() + content, hashlib.sha256).hexdigest()


def delay(tries: int) -> timedelta:
    """tries 번째 실패 뒤 기다릴 시간."""
    return min(FIRST_DELAY * 2 ** (tries - 1), MAX_DELAY)


class WebNotifier:
    def __init__(self, pool: ConnectionPool, http: httpx.Client, url: str, secret: str, metrics):
        if url and not secret:
            raise ValueError("WEB_NOTIFY_URL 을 쓰려면 WEB_NOTIFY_SECRET 이 있어야 한다")
        self.pool, self.http, self.url, self.secret, self.metrics = pool, http, url, secret, metrics

    def send(self, row: dict) -> None:
        content, now = body(row), int(time.time())
        resp = self.http.post(self.url, content=content, headers={
            "Content-Type": "application/json", "X-Watchnyang-Event": row["event"],
            "X-Watchnyang-Event-Id": f"{row['incident_id']}:{row['event']}",
            "X-Watchnyang-Timestamp": str(now), "X-Watchnyang-Signature": signature(self.secret, now, content)})
        resp.raise_for_status()

    def notify(self) -> int:
        """새 알림을 만들고 보낼 때가 된 것을 보낸다. 처리한 알림 수."""
        done = 0
        with self.pool.connection() as conn, conn.transaction():
            conn.execute(ENQUEUE, {"terminal": sorted(TERMINAL), "lookback": LOOKBACK})
            conn.execute("DELETE FROM inf_web_notification WHERE created_at < now() - %s", (KEEP,))
            for row in conn.execute(DUE, {"max": MAX_TRIES, "batch": BATCH}).fetchall():
                done += 1
                try:
                    self.send(row)
                except (httpx.HTTPError, OSError) as e:
                    tries = row["tries"] + 1
                    conn.execute("""UPDATE inf_web_notification SET tries = %s, next_at = now() + %s, last_error = %s
                                    WHERE notification_id = %s""",
                                 (tries, delay(tries), f"{type(e).__name__}: {e}"[:500], row["notification_id"]))
                    outcome = "retry" if tries < MAX_TRIES else "dropped"
                    self.metrics.web_notified.labels(event=row["event"], outcome=outcome).inc()
                    if outcome == "dropped":
                        log.error("web notification dropped after %d tries: %s %s %s", tries, row["display_id"], row["event"], e)
                    break
                conn.execute("UPDATE inf_web_notification SET tries = tries + 1, sent_at = now() WHERE notification_id = %s",
                             (row["notification_id"],))
                self.metrics.web_notified.labels(event=row["event"], outcome="sent").inc()
        return done

    def run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                if self.notify() == BATCH:
                    continue
            except Exception as e:  # noqa: BLE001
                log.error("web notify failed: %s: %s", type(e).__name__, e)
            stop.wait(EVERY_SEC)
