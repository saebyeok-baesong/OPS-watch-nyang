"""통합 API 가 받은 보안 이벤트 원본. category 가 security, audit 인 것.

같은 event_id 는 한 행이다. 보관 기간 정리는 아직 없다. 열은 infra_incident 스키마의 inf_service_event 와 같다.

Revision ID: s0004
Revises: s0003
"""
from alembic import op

revision = "s0004"
down_revision = "s0003"


def upgrade() -> None:
    op.execute("""
CREATE TABLE sec_event (
  event_id    uuid PRIMARY KEY,
  occurred_at timestamptz NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  service     text NOT NULL,
  event_name  text NOT NULL,
  level       text NOT NULL,
  incident_id text,
  payload     jsonb NOT NULL
);
CREATE INDEX idx_sec_event_service ON sec_event (service, occurred_at);
""")


def downgrade() -> None:
    op.execute("DROP TABLE sec_event")
