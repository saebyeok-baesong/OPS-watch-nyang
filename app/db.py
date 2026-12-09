"""PostgreSQL 연결과 스키마. incident DB와 security DB는 서로 다른 RDS라 마이그레이션도 따로 올린다.

실행: python -m app.db (두 DB 모두 최신으로, LangGraph 체크포인트 테이블 포함)
"""
from pathlib import Path

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS = {"incident": ROOT / "migrations" / "incident", "security": ROOT / "migrations" / "security"}
# checkpoint_migrations는 버전 기록이라 비우지 않는다
INCIDENT_TABLES = ("llm_calls", "inf_action_click", "inf_action", "inf_document", "inf_report", "inf_incident_info", "inf_operator",
                   "checkpoints", "checkpoint_blobs", "checkpoint_writes")
SECURITY_TABLES = ("security_reports", "security_scan_objects", "security_findings", "security_runs")
# 앱 계정(incident_app)이 incident DB 에서 쓸 수 있는 것. 소유자는 migrate Job 계정이다(INFRA ops-db-roles.sql)
# 기록 테이블은 SELECT, INSERT 만 준다. 런북 수집은 옛 조각을 지워서 inf_document 에만 DELETE 를 준다
INCIDENT_APP_GRANTS = {
    "inf_incident_info": "SELECT, INSERT, UPDATE",
    "inf_incident_summary": "SELECT, INSERT, UPDATE",
    "inf_action": "SELECT, INSERT, UPDATE",
    "inf_operator": "SELECT, INSERT, UPDATE",
    "inf_report": "SELECT, INSERT, UPDATE",
    "inf_report_incident": "SELECT, INSERT",
    "inf_incident_history": "SELECT, INSERT",
    "inf_action_click": "SELECT, INSERT",
    "llm_calls": "SELECT, INSERT",
    "inf_document": "SELECT, INSERT, UPDATE, DELETE",
    "checkpoints": "SELECT, INSERT, UPDATE",
    "checkpoint_blobs": "SELECT, INSERT, UPDATE",
    "checkpoint_writes": "SELECT, INSERT, UPDATE",
    "checkpoint_migrations": "SELECT",
    "alembic_version": "SELECT",
}


def sqlalchemy_url(url: str) -> str:
    return url.replace("postgresql://", "postgresql+psycopg://", 1)


def make_pool(url: str) -> ConnectionPool:
    return ConnectionPool(url, min_size=1, max_size=5, kwargs={"row_factory": dict_row, "autocommit": True}, open=True)


def checkpointer(pool: ConnectionPool):
    from langgraph.checkpoint.postgres import PostgresSaver

    return PostgresSaver(pool)


def migrate(name: str, url: str) -> None:
    from alembic import command
    from alembic.config import Config

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(MIGRATIONS[name]))
    cfg.attributes["database_url"] = url
    command.upgrade(cfg, "head")
    if name == "incident":
        with make_pool(url) as pool:
            checkpointer(pool).setup()


def grant_incident_app(url: str, role: str) -> None:
    """앱 계정의 테이블 권한을 INCIDENT_APP_GRANTS 와 같게 맞춘다. 앱 계정이 없거나 접속 계정과 같으면(로컬, 테스트) 건너뛴다."""
    import psycopg
    from psycopg import sql

    with psycopg.connect(url) as conn:
        if role == conn.info.user or not conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone():
            return
        tables = {r[0] for r in conn.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")}
        if missing := sorted(tables - INCIDENT_APP_GRANTS.keys()):
            raise RuntimeError(f"INCIDENT_APP_GRANTS 에 없는 테이블: {missing}")
        who = sql.Identifier(role)
        for table, privileges in INCIDENT_APP_GRANTS.items():
            conn.execute(sql.SQL("REVOKE ALL ON {} FROM {}").format(sql.Identifier(table), who))
            conn.execute(sql.SQL("GRANT {} ON {} TO {}").format(sql.SQL(privileges), sql.Identifier(table), who))
        conn.execute(sql.SQL("GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {}").format(who))


def migrate_all(incident_url: str, security_url: str, incident_app_role: str = "incident_app") -> None:
    migrate("incident", incident_url)
    grant_incident_app(incident_url, incident_app_role)
    migrate("security", security_url)


def ensure_database(url: str) -> None:
    """테스트용 데이터베이스가 없으면 만든다. 같은 서버의 postgres 데이터베이스로 접속해서 만든다."""
    import psycopg
    from psycopg.conninfo import conninfo_to_dict, make_conninfo

    name = conninfo_to_dict(url)["dbname"]
    with psycopg.connect(make_conninfo(url, dbname="postgres"), autocommit=True) as conn:
        if not conn.execute("SELECT 1 FROM pg_database WHERE datname = %s", (name,)).fetchone():
            conn.execute(f'CREATE DATABASE "{name}"')


def truncate(pool: ConnectionPool, tables: tuple[str, ...]) -> None:
    with pool.connection() as conn:
        conn.execute(f"TRUNCATE {', '.join(tables)} RESTART IDENTITY CASCADE")


if __name__ == "__main__":
    from app.config import get_settings

    s = get_settings()
    migrate_all(s.database_url, s.security_database_url, s.incident_app_role)
