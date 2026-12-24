"""PostgreSQL 연결, 스키마, 계정 권한. DB 하나(watchnyang)에 스키마 셋(infra_incident, security, langgraph)을 둔다.

실행: python -m app.db (모든 스키마를 최신으로, 계정 권한, inf_telemetry 파티션까지. 소유자 계정으로 접속한다)
      python -m app.db partitions (파티션만. 매일 도는 CronJob)
"""
import sys
from datetime import date, datetime, timedelta, timezone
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
        # OTLP 로 받은 기록. 지우는 것은 소유자가 파티션째 한다
        "inf_telemetry": "SELECT, INSERT",
        # Prometheus, Loki 로 넘길 원본. 넘기면 지운다
        "inf_telemetry_batch": "SELECT, INSERT, UPDATE, DELETE",
        # 와치냥 웹에 보낼 장애 알림. 30일 지난 것은 지운다
        "inf_web_notification": "SELECT, INSERT, UPDATE, DELETE",
        # 경보 이력. 해소되면 해소 시각을 채운다
        "inf_alert": "SELECT, INSERT, UPDATE",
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
            actual = {r[0] for r in conn.execute(
                """SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                   WHERE n.nspname = %s AND c.relkind IN ('r', 'p') AND NOT c.relispartition""", (schema,))}
            if diff := sorted(actual ^ tables.keys()):
                raise RuntimeError(f"app/db.py TABLES 와 {schema} 스키마의 테이블이 다르다: {diff}")
            # 표마다 준다. 파티션에는 주지 않아 부모 표를 거쳐서만 읽고 쓴다. 언제 만든 파티션이든 권한이 같다
            where = sql.Identifier(schema)
            names = sql.SQL(", ").join(sql.Identifier(schema, t) for t in sorted(tables))
            for role in {WRITER[schema], *READERS[schema]} & roles:
                conn.execute(sql.SQL("REVOKE ALL ON {} FROM {}").format(names, sql.Identifier(role)))
            for role in set(READERS[schema]) & roles:
                conn.execute(sql.SQL("GRANT SELECT ON {} TO {}").format(names, sql.Identifier(role)))
            if WRITER[schema] in roles:
                who = sql.Identifier(WRITER[schema])
                for table, privileges in tables.items():
                    conn.execute(sql.SQL("GRANT {} ON {} TO {}").format(
                        sql.SQL(privileges), sql.Identifier(schema, table), who))
                conn.execute(sql.SQL("GRANT USAGE ON ALL SEQUENCES IN SCHEMA {} TO {}").format(where, who))


TELEMETRY_KEEP_DAYS = 30
TELEMETRY_AHEAD_DAYS = 3


def maintain_partitions(s: "Settings", today: date | None = None) -> None:
    """inf_telemetry 를 받은 날(UTC)로 나눈 파티션을 오늘부터 3일 뒤까지 만들고, 30일 넘게 지난 것을 지운다.
    다시 실행해도 같은 상태가 된다. 하루 이틀 빠져도 앞의 3일이 있어 받기는 멈추지 않는다."""
    today = today or datetime.now(timezone.utc).date()
    with connect(s, options="-c search_path=infra_incident", autocommit=True) as conn:
        for day in (today + timedelta(days=n) for n in range(TELEMETRY_AHEAD_DAYS + 1)):
            conn.execute(sql.SQL("CREATE TABLE IF NOT EXISTS {} PARTITION OF inf_telemetry FOR VALUES FROM ({}) TO ({})").format(
                sql.Identifier(f"inf_telemetry_{day:%Y%m%d}"), sql.Literal(f"{day} 00:00+00"),
                sql.Literal(f"{day + timedelta(days=1)} 00:00+00")))
        oldest = today - timedelta(days=TELEMETRY_KEEP_DAYS)
        for (name,) in conn.execute(
                """SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
                   WHERE i.inhparent = 'inf_telemetry'::regclass""").fetchall():
            if datetime.strptime(name.removeprefix("inf_telemetry_"), "%Y%m%d").date() < oldest:
                conn.execute(sql.SQL("DROP TABLE {}").format(sql.Identifier(name)))


def migrate_all(s: "Settings") -> None:
    for schema in TABLES:
        migrate(s, schema)
    maintain_partitions(s)
    grant_all(s)


if __name__ == "__main__":
    from app.config import get_settings

    if sys.argv[1:] == ["partitions"]:
        maintain_partitions(get_settings())
    else:
        migrate_all(get_settings())
