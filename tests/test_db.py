"""DB 하나, 스키마 셋, 계정마다 다른 권한. 실제 계정으로 접속해서 본다."""
from concurrent.futures import ThreadPoolExecutor

import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.errors import InsufficientPrivilege

from app import db, wait
from tests.conftest import DATABASE, settings


def run(role: str, query: str) -> None:
    with psycopg.connect(make_conninfo(DATABASE, user=role, password="ops")) as conn:
        conn.execute(query)
        conn.rollback()


def denied(role: str, query: str) -> None:
    with pytest.raises(InsufficientPrivilege):
        run(role, query)


RECORDS = {"inf_incident_history": "history_id", "inf_action_click": "click_id", "llm_calls": "llm_call_id", "security_runs": "id",
           "inf_telemetry": "telemetry_id"}


def test_only_the_api_account_writes_and_records_are_append_only(database):
    run("ingest_app", "INSERT INTO llm_calls (subject, task, model) VALUES ('t', 'n', 'm')")
    run("ingest_app", "UPDATE inf_incident_info SET analysis_status = analysis_status")
    run("ingest_app", "DELETE FROM inf_document WHERE false")
    run("ingest_app", "UPDATE security_reports SET status = status")
    for table, pk in RECORDS.items():
        denied("ingest_app", f"UPDATE {table} SET {pk} = {pk}")
        denied("ingest_app", f"DELETE FROM {table}")
    denied("ingest_app", "TRUNCATE inf_incident_info")
    denied("ingest_app", "SELECT 1 FROM langgraph.checkpoints")


@pytest.mark.parametrize("role", ["worker_app", "web_app"])
def test_other_accounts_only_read(database, role):
    for schema in ("infra_incident", "security"):
        for table in db.TABLES[schema]:
            run(role, f"SELECT count(*) FROM {schema}.{table}")
            denied(role, f"INSERT INTO {schema}.{table} DEFAULT VALUES")
            denied(role, f"DELETE FROM {schema}.{table}")


def test_worker_keeps_its_own_checkpoints(database):
    run("worker_app", "UPDATE checkpoints SET thread_id = thread_id")
    denied("worker_app", "UPDATE checkpoint_migrations SET v = v")
    denied("web_app", "SELECT 1 FROM langgraph.checkpoints")


def test_migrating_again_changes_nothing(database):
    def snapshot():
        with db.connect(settings()) as conn:
            return (conn.execute("""SELECT relnamespace::regnamespace::text, relname, relacl::text FROM pg_class
                                    WHERE relnamespace::regnamespace::text IN ('infra_incident', 'security', 'langgraph') ORDER BY 1, 2""").fetchall(),
                    conn.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'").fetchall())
    before = snapshot()
    db.migrate_all(settings())
    assert snapshot() == before and before[1] == [], "public 에는 테이블을 만들지 않는다"


def test_a_table_missing_from_the_grant_list_fails_the_migration(database, monkeypatch):
    monkeypatch.delitem(db.TABLES["infra_incident"], "llm_calls")
    with pytest.raises(RuntimeError, match="llm_calls"):
        db.grant_all(settings())


def test_owner_needs_only_one_connection_to_migrate(database):
    """운영의 소유자 계정은 CONNECTION LIMIT 2 다. 배포가 겹쳐 migrate 둘이 떠도 들어간다."""
    with psycopg.connect(DATABASE, autocommit=True) as conn:
        conn.execute("DROP ROLE IF EXISTS one_connection")
        conn.execute("CREATE ROLE one_connection LOGIN PASSWORD 'ops' CONNECTION LIMIT 1")
        conn.execute(f"GRANT {conninfo_to_dict(DATABASE)['user']} TO one_connection")
        try:
            url = make_conninfo(DATABASE, user="one_connection", password="ops")
            db.migrate_all(settings().model_copy(update={"database_url": url}))
        finally:
            conn.execute("DROP ROLE one_connection")


def test_requests_over_the_pool_limit_wait_instead_of_failing(database):
    pool = db.make_pool(settings(db_pool_max=3))

    def query(_):
        with pool.connection() as conn:
            return conn.execute("SELECT pg_backend_pid() AS pid, pg_sleep(0.05)").fetchone()["pid"]

    with pool, ThreadPoolExecutor(20) as threads:
        pids = list(threads.map(query, range(20)))
    assert len(pids) == 20 and len(set(pids)) <= 3


def test_iam_auth_uses_a_fresh_token_for_every_connection(monkeypatch):
    seen = []

    class Rds:
        def generate_db_auth_token(self, host, port, user):
            return f"token-{len(seen)}-{user}@{host}:{port}"

    monkeypatch.setattr(db, "_rds_client", lambda region: Rds())
    monkeypatch.setattr(psycopg.Connection, "connect", classmethod(lambda cls, conninfo="", **kw: seen.append(kw)))
    s = settings(db_iam_auth=True).model_copy(update={"database_url": "postgresql://ingest_app@ops.example/watchnyang"})
    db.connect(s)
    db.connect(s)
    assert [k["password"] for k in seen] == ["token-0-ingest_app@ops.example:5432", "token-1-ingest_app@ops.example:5432"]
    assert all(k["sslmode"] == "require" for k in seen), "토큰을 암호화하지 않은 연결로 보내지 않는다"


def test_a_missing_schema_stops_the_migration_before_it_writes_to_public(database):
    with pytest.raises(RuntimeError, match="nope 스키마가 없다"):
        db.migrate(settings(), "nope")
    with db.connect(settings()) as conn:
        assert conn.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'").fetchall() == []


def test_pods_wait_until_every_schema_is_migrated(database, monkeypatch):
    monkeypatch.setattr(wait, "get_settings", settings)
    assert wait.ready(schema=True, redis=False) is None
