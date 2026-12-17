"""PostgreSQL 연결, 스키마, 계정 권한. DB 하나(watchnyang)에 스키마 셋(infra_incident, security, langgraph)을 둔다.

실행: python -m app.db (모든 스키마를 최신으로, 계정 권한까지. 소유자 계정으로 접속한다)
"""
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING

from psycopg import Connection, sql
from psycopg.conninfo import conninfo_to_dict
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

if TYPE_CHECKING:
    from app.config import Settings

MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations"

# 앱 계정의 search_path 는 DB 에 정해져 있다(INFRA ops-db-roles.sql, 로컬 deploy/local/init.sql)
# 스키마마다 쓰는 계정은 하나다. 값은 그 계정이 테이블마다 갖는 권한이다.
# 기록 테이블(inf_incident_history, inf_action_click, llm_calls, security_runs)은 고치거나 지우지 못한다
WRITER = {"infra_incident": "ingest_app", "security": "ingest_app", "langgraph": "worker_app"}
TABLES = {
    "infra_incident": {
        # 큐에 넣지 못한 새 장애만 지운다. 히스토리가 있는 장애는 외래 키가 막는다
        "inf_incident_info": "SELECT, INSERT, UPDATE, DELETE",
        "inf_incident_summary": "SELECT, INSERT, UPDATE",
        "inf_action": "SELECT, INSERT, UPDATE",
        "inf_operator": "SELECT, INSERT, UPDATE",
        "inf_report": "SELECT, INSERT, UPDATE",
        "inf_report_incident": "SELECT, INSERT",
        "inf_incident_history": "SELECT, INSERT",
        "inf_action_click": "SELECT, INSERT",
        "llm_calls": "SELECT, INSERT",
        # 받은 이벤트 원본
        "inf_service_event": "SELECT, INSERT",
        # 런북을 고치면 옛 조각을 지운다
        "inf_document": "SELECT, INSERT, UPDATE, DELETE",
        "alembic_version": "SELECT",
    },
    "security": {
        "security_runs": "SELECT, INSERT",
        "security_findings": "SELECT, INSERT, UPDATE",
        "security_reports": "SELECT, INSERT, UPDATE",
        "security_scan_objects": "SELECT, INSERT, UPDATE",
        "sec_incident_info": "SELECT, INSERT, UPDATE",
        "sec_incident_summary": "SELECT, INSERT, UPDATE",
        "sec_incident_history": "SELECT, INSERT",
        # 받은 이벤트 원본
        "sec_event": "SELECT, INSERT",
        "alembic_version": "SELECT",
    },
    "langgraph": {
        "checkpoints": "SELECT, INSERT, UPDATE",
        "checkpoint_blobs": "SELECT, INSERT, UPDATE",
        "checkpoint_writes": "SELECT, INSERT, UPDATE",
        "checkpoint_migrations": "SELECT",
    },
}
# 읽기만 하는 계정
READERS = {"infra_incident": ("worker_app", "web_app"), "security": ("worker_app", "web_app"), "langgraph": ()}


@cache
def _rds_client(region: str):
    import boto3

    return boto3.client("rds", region_name=region)


def connection_class(s: "Settings") -> type[Connection]:
    """DB_IAM_AUTH 면 연결할 때마다 새 토큰을 비밀번호로 쓴다. 토큰은 15분 뒤 만료되지만 이미 맺은 연결은 끊기지 않는다."""
    if not s.db_iam_auth:
        return Connection

    class IamConnection(Connection):
        @classmethod
        def connect(cls, conninfo: str = "", **kwargs):
            p = {"port": 5432, "sslmode": "require", **conninfo_to_dict(conninfo)}
            p["password"] = _rds_client(s.aws_region).generate_db_auth_token(p["host"], int(p["port"]), p["user"])
            return super().connect(**{**p, **kwargs})

    return IamConnection


def connect(s: "Settings", **kwargs) -> Connection:
    return connection_class(s).connect(s.database_url, **kwargs)


def make_pool(s: "Settings") -> ConnectionPool:
    """프로세스마다 하나만 만든다. 최대치는 계정의 CONNECTION LIMIT 을 프로세스 수로 나눈 값이다. 넘친 요청은 기다린다."""
    return ConnectionPool(s.database_url, connection_class=connection_class(s), min_size=1, max_size=s.db_pool_max, open=True,
                          kwargs={"row_factory": dict_row, "autocommit": True})


def checkpointer(conn: ConnectionPool | Connection):
    from langgraph.checkpoint.postgres import PostgresSaver

    return PostgresSaver(conn)


def migrate(s: "Settings", schema: str) -> None:
    """연결은 한 번에 하나만 쓴다. 소유자 계정의 상한이 2 다."""
    options = f"-c search_path={schema},public"
    with connect(s) as conn:
        if not conn.execute("SELECT 1 FROM pg_namespace WHERE nspname = %s", (schema,)).fetchone():
            raise RuntimeError(f"{schema} 스키마가 없다. 없으면 public 에 테이블이 생긴다. INFRA terraform/sql/ops-db-roles.sql 을 먼저 실행한다")
    if schema == "langgraph":
        with connect(s, options=options, autocommit=True, row_factory=dict_row) as conn:
            checkpointer(conn).setup()
        return

    from alembic import command
    from alembic.config import Config

    cfg = Config(str(MIGRATIONS.parent / "alembic.ini"))
    cfg.set_main_option("script_location", str(MIGRATIONS / schema))
    cfg.attributes["connect"] = lambda: connect(s, options=options)
    command.upgrade(cfg, "head")


def grant_all(s: "Settings") -> None:
    """계정의 테이블 권한을 위 표와 같게 맞춘다. 표와 실제 테이블이 다르면 실패한다. 없는 계정(로컬, 테스트)은 건너뛴다."""
    with connect(s) as conn:
        roles = {r[0] for r in conn.execute("SELECT rolname FROM pg_roles")}
        for schema, tables in TABLES.items():
            actual = {r[0] for r in conn.execute("SELECT tablename FROM pg_tables WHERE schemaname = %s", (schema,))}
            if diff := sorted(actual ^ tables.keys()):
                raise RuntimeError(f"app/db.py TABLES 와 {schema} 스키마의 테이블이 다르다: {diff}")
            where = sql.Identifier(schema)
            for role in {WRITER[schema], *READERS[schema]} & roles:
                conn.execute(sql.SQL("REVOKE ALL ON ALL TABLES IN SCHEMA {} FROM {}").format(where, sql.Identifier(role)))
            for role in set(READERS[schema]) & roles:
                conn.execute(sql.SQL("GRANT SELECT ON ALL TABLES IN SCHEMA {} TO {}").format(where, sql.Identifier(role)))
            if WRITER[schema] in roles:
                who = sql.Identifier(WRITER[schema])
                for table, privileges in tables.items():
                    conn.execute(sql.SQL("GRANT {} ON {} TO {}").format(
                        sql.SQL(privileges), sql.Identifier(schema, table), who))
                conn.execute(sql.SQL("GRANT USAGE ON ALL SEQUENCES IN SCHEMA {} TO {}").format(where, who))


def migrate_all(s: "Settings") -> None:
    for schema in TABLES:
        migrate(s, schema)
    grant_all(s)


if __name__ == "__main__":
    from app.config import get_settings

    migrate_all(get_settings())
