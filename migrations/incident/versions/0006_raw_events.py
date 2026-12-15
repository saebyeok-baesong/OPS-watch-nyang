"""통합 API 가 받은 이벤트 원본. category 가 security, audit 이면 sec_event, 나머지는 inf_service_event 에 둔다.

같은 event_id 는 한 행이다. 보관 기간 정리는 아직 없다.

Revision ID: 0006
Revises: 0005
"""
from alembic import op

revision = "0006"
down_revision = "0005"

TABLES = ("sec_event", "inf_service_event")


def upgrade() -> None:
    for table in TABLES:
        op.execute(f"""
CREATE TABLE {table} (
  event_id    uuid PRIMARY KEY,
  occurred_at timestamptz NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  service     text NOT NULL,
  event_name  text NOT NULL,
  level       text NOT NULL,
  incident_id text,
  payload     jsonb NOT NULL
);
CREATE INDEX idx_{table}_service ON {table} (service, occurred_at);
""")


def downgrade() -> None:
    op.execute(f"DROP TABLE {', '.join(TABLES)}")
