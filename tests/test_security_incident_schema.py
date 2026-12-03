"""보안 사건 테이블의 쓰기 정책. 각 테스트는 트랜잭션을 되돌린다."""
from uuid import uuid4

import psycopg
import pytest
from psycopg.errors import CheckViolation, ForeignKeyViolation, InsufficientPrivilege, UniqueViolation

from tests.conftest import SECURITY_DB

INC = "INC-20261130-01"
OTHER = "INC-20261130-02"
REQ = "REQ-20261130-03"


@pytest.fixture
def db(databases):
    with psycopg.connect(SECURITY_DB) as conn:
        for incident_id in (INC, OTHER):
            conn.execute(
                "INSERT INTO sec_incident_info (incident_id, title, rule_id, rule_name, severity, block_scope,"
                " response_level, owner_name, detected_at, notify_sla_minutes, detection_event_id)"
                " VALUES (%s, '평문 PII 외부 전송 차단', 'L-05', '전송 직전 재검사', 'P1', 'JOB', 'L5', '보안 담당', now(), 30, %s)",
                (incident_id, uuid4()))
        conn.execute("INSERT INTO sec_action_request (id, incident_id, action_type, tier, reversibility, target, reason,"
                     " requester_id) VALUES (%s, %s, 'unblock', 'T1', 'R1', '{}', '복구', 1)", (REQ, INC))
        yield conn
        conn.rollback()


def rejects(db, error, sql, params=()):
    with pytest.raises(error), db.transaction():
        db.execute(sql, params)


def report(db, entry_type, seq, supersedes=None, incident_id=INC):
    return db.execute(
        "INSERT INTO sec_incident_history (incident_id, occurred_at, filter_group, entry_type, badge_label, title,"
        " actor_label, report_seq, supersedes_history_id) VALUES (%s, now(), 'report', %s, '보고', '보고', '보안 담당', %s, %s)"
        " RETURNING id", (incident_id, entry_type, seq, supersedes)).fetchone()[0]


def audit(db, occurred_at="now", payload='{"category": "security", "event_name": "x"}'):
    db.execute("INSERT INTO audit.sec_audit_log (occurred_at, event_id, event_name, category, level, outcome, incident_id,"
               " payload, hash) VALUES (%s, %s, 'x', 'security', 'INFO', 'success', 'INC-없음', %s, repeat('0', 64))",
               (occurred_at, uuid4(), payload))


def test_incident_progress_is_updatable_but_detection_is_not(db):
    db.execute("UPDATE sec_incident_info SET status = 'contained', contained_at = now() WHERE incident_id = %s", (INC,))
    rejects(db, InsufficientPrivilege, "UPDATE sec_incident_info SET rule_id = 'L-06'")
    rejects(db, InsufficientPrivilege, "DELETE FROM sec_incident_info")


def test_rejected_final_review_can_be_redone_and_approved_one_cannot(db):
    review = "UPDATE sec_incident_info SET final_reviewed_by = %s, final_reviewed_at = now(), final_review_result = %s"
    rejects(db, CheckViolation, "UPDATE sec_incident_info SET final_review_result = 'approved'")
    db.execute(review, (2, "rejected"))
    db.execute(review, (3, "approved"))
    rejects(db, InsufficientPrivilege, review, (4, "approved"))


def test_history_is_append_only(db):
    report(db, "report_initial", 1)
    rejects(db, InsufficientPrivilege, "UPDATE sec_incident_history SET title = 'x'")
    rejects(db, InsufficientPrivilege, "DELETE FROM sec_incident_history")
    rejects(db, InsufficientPrivilege, "TRUNCATE sec_incident_history")


def test_correction_points_to_a_row_of_the_same_incident(db):
    first = report(db, "report_initial", 1)
    report(db, "report_correction", 1, first)
    for error, args in ((UniqueViolation, ("report_progress", 1)),
                        (CheckViolation, ("report_correction", 2)),
                        (ForeignKeyViolation, ("report_correction", 2, first, OTHER))):
        with pytest.raises(error), db.transaction():
            report(db, *args)


def test_action_needs_approval_by_someone_else(db):
    approve = "UPDATE sec_action_request SET decision = 'approved', decision_mode = 'human', decided_by = %s, decided_at = now()"
    rejects(db, CheckViolation, "UPDATE sec_action_request SET state = 'applied'")
    rejects(db, CheckViolation, approve, (1,))
    db.execute(approve, (2,))
    for second in (1, 2):
        rejects(db, CheckViolation, "UPDATE sec_action_request SET second_decided_by = %s", (second,))
    db.execute("UPDATE sec_action_request SET second_decided_by = 3, state = 'applied', executed_at = now()")
    rejects(db, InsufficientPrivilege, "UPDATE sec_action_request SET decision = 'rejected'")
    rejects(db, InsufficientPrivilege, "UPDATE sec_action_request SET decided_by = 4")
    rejects(db, InsufficientPrivilege, "UPDATE sec_action_request SET target = '{\"a\": 1}'")


def test_only_quarantined_resource_is_released_once(db):
    db.execute("INSERT INTO sec_incident_resource (incident_id, resource_type, resource_id, role)"
               " VALUES (%s, 'document', 1, 'quarantined'), (%s, 'user', 2, 'affected')", (INC, INC))
    rejects(db, CheckViolation, "UPDATE sec_incident_resource SET released_at = now() WHERE resource_id = 2")
    db.execute("UPDATE sec_incident_resource SET released_at = now() WHERE resource_id = 1")
    rejects(db, InsufficientPrivilege,
            "UPDATE sec_incident_resource SET released_at = now() + interval '1 day' WHERE resource_id = 1")


def test_audit_log_is_append_only_in_every_partition(db):
    partition = db.execute("SELECT audit.ensure_audit_partition('2031-03-15')").fetchone()[0]
    assert db.execute("SELECT audit.ensure_audit_partition('2031-03-01')").fetchone()[0] == partition
    audit(db, "2031-03-31 23:59:59+00")
    assert db.execute(f"SELECT count(*) FROM audit.{partition}").fetchone()[0] == 1
    rejects(db, InsufficientPrivilege, "UPDATE audit.sec_audit_log SET level = 'WARN'")
    rejects(db, InsufficientPrivilege, "DELETE FROM audit.sec_audit_log")
    for table in ("sec_audit_log", "sec_audit_log_default", partition):
        rejects(db, InsufficientPrivilege, f"TRUNCATE audit.{table}")
    with pytest.raises(CheckViolation), db.transaction():
        audit(db, payload='{"category": "audit", "event_name": "x"}')


def test_audit_chain_head_is_one_updatable_row(db):
    db.execute("UPDATE audit.sec_audit_chain_head SET last_seq = 1")
    rejects(db, CheckViolation, "INSERT INTO audit.sec_audit_chain_head (id) VALUES (2)")
    rejects(db, InsufficientPrivilege, "DELETE FROM audit.sec_audit_chain_head")
