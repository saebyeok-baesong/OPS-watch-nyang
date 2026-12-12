import psycopg
import pytest

from app.db import INCIDENT_APP_GRANTS, grant_incident_app
from tests.conftest import INCIDENT_DB

ROLE = "incident_app_test"


@pytest.fixture
def app_role(databases):
    with psycopg.connect(INCIDENT_DB, autocommit=True) as conn:
        conn.execute(f"CREATE ROLE {ROLE}")
    grant_incident_app(INCIDENT_DB, ROLE)
    yield
    with psycopg.connect(INCIDENT_DB, autocommit=True) as conn:
        conn.execute(f"DROP OWNED BY {ROLE}")
        conn.execute(f"DROP ROLE {ROLE}")


def as_app(sql: str, params=()):
    with psycopg.connect(INCIDENT_DB) as conn:
        conn.execute(f"SET ROLE {ROLE}")
        conn.execute(sql, params)
        conn.rollback()


def test_history_is_insert_only(app_role):
    as_app("INSERT INTO llm_calls (subject, task, model) VALUES ('t', 'n', 'm')")
    for table in ("inf_incident_history", "inf_action_click", "llm_calls"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            as_app(f"UPDATE {table} SET id = id")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            as_app(f"DELETE FROM {table}")


def test_app_cannot_change_schema(app_role):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        as_app("TRUNCATE inf_incident_info")
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        as_app("DELETE FROM inf_incident_info")
    as_app("UPDATE inf_incident_info SET status = status")
    as_app("DELETE FROM inf_document WHERE false")


def test_every_table_has_a_grant(databases):
    with psycopg.connect(INCIDENT_DB) as conn:
        tables = {r[0] for r in conn.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")}
    assert tables == INCIDENT_APP_GRANTS.keys()


def test_skips_when_role_is_missing_or_self(databases):
    grant_incident_app(INCIDENT_DB, "no_such_role")
    grant_incident_app(INCIDENT_DB, psycopg.conninfo.conninfo_to_dict(INCIDENT_DB)["user"])
