"""장애 표시 번호(INF-YYYYMMDD-NN)와 클릭 기록."""
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from app.incident import Incident


def incident() -> Incident:
    return Incident(alertname="A", alert_fingerprint="af", app="api", namespace="maemusae", severity="critical",
                    message="m", occurred_at=datetime.now(timezone.utc))


def test_concurrent_incidents_get_distinct_consecutive_display_ids(container):
    with ThreadPoolExecutor(5) as pool:
        list(pool.map(lambda i: container.store.create(f"inc{i}", "fp", incident()), range(12)))
    with container.db.connection() as conn:
        ids = [r["display_id"] for r in conn.execute("SELECT display_id FROM inf_incident_info").fetchall()]
    assert all(re.fullmatch(r"INF-\d{8}-\d{2}", i) for i in ids)
    assert sorted(int(i[-2:]) for i in ids) == list(range(1, 13))


def test_click_on_an_unknown_incident_is_recorded(container):
    with container.db.connection() as conn:
        conn.execute("INSERT INTO inf_action_click (incident_id, action, discord_user_id, clicked_at, result)"
                     " VALUES ('missing', 'rollback_approve', '1', now(), 'unknown')")
        assert conn.execute("SELECT count(*) AS n FROM inf_action_click").fetchone()["n"] == 1
