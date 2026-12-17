"""장애 표시 번호(INF-YYYYMMDD-NNN)와 클릭 기록."""
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from app.incident import Incident


def incident() -> Incident:
    return Incident(alertname="A", alert_fingerprint="af", app="api", namespace="maemusae", severity="critical",
                    message="m", occurred_at=datetime.now(timezone.utc))


def test_concurrent_incidents_get_distinct_consecutive_display_ids(system):
    with ThreadPoolExecutor(5) as pool:
        list(pool.map(lambda i: system.api.store.create(f"inc{i}", "fp", incident()), range(12)))
    with system.db.connection() as conn:
        ids = [r["display_id"] for r in conn.execute("SELECT display_id FROM inf_incident_info").fetchall()]
    assert all(re.fullmatch(r"INF-\d{8}-\d{3}", i) for i in ids)
    assert sorted(int(i[-3:]) for i in ids) == list(range(1, 13))
    assert sorted(ids) == sorted(ids, key=lambda i: int(i[-3:]))  # 길이가 같아 문자열 정렬이 곧 순번 순서


def test_three_digit_numbers_continue_after_old_two_digit_ones_on_the_same_day(system):
    """세 자리로 바꾼 날, 그날 이미 두 자리 번호가 있어도 이어서 매긴다."""
    with system.db.connection() as conn:
        day = conn.execute("SELECT to_char(now() AT TIME ZONE 'Asia/Seoul', 'YYYYMMDD') AS d").fetchone()["d"]
        conn.execute("INSERT INTO inf_incident_info (incident_id, display_id, fingerprint, alertname, alert_fingerprint, app,"
                     " namespace, severity, message, alert_started_at, incident, analysis_status)"
                     " VALUES ('old', %s, 'fp', 'A', 'af', 'api', 'maemusae', 'critical', 'm', now(), '{}', 'queued')",
                     (f"INF-{day}-07",))
    system.api.store.create("new", "fp", incident())
    assert system.api.store.display_id("new") == f"INF-{day}-008"


def test_click_on_an_unknown_incident_is_recorded(system):
    with system.db.connection() as conn:
        conn.execute("INSERT INTO inf_action_click (incident_id, button_action, discord_user_id, clicked_at, click_result)"
                     " VALUES ('missing', 'rollback_approve', '1', now(), 'unknown')")
        assert conn.execute("SELECT count(*) AS n FROM inf_action_click").fetchone()["n"] == 1
