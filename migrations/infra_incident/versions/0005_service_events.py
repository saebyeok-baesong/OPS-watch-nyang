"""통합 API 가 받은 인프라 이벤트 원본. category 가 application, infrastructure 인 것.

같은 event_id 는 한 행이다. 보관 기간 정리는 아직 없다. security, audit 이벤트는 security 스키마의 sec_event 에 둔다.

Revision ID: 0005
Revises: 0004
"""
from alembic import op

revision = "0005"
down_revision = "0004"


def upgrade() -> None:
    op.execute("""
CREATE TABLE inf_service_event (
  event_id    uuid PRIMARY KEY,
  occurred_at timestamptz NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  service     text NOT NULL,
  event_name  text NOT NULL,
  level       text NOT NULL,
  incident_id text,
  payload     jsonb NOT NULL
);
CREATE INDEX idx_inf_service_event_service ON inf_service_event (service, occurred_at);
""")


def downgrade() -> None:
    op.execute("DROP TABLE inf_service_event")
