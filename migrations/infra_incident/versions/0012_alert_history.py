"""Alertmanager 가 Discord 로 보내는 모든 경보의 이력. 장애로 접수하지 않는 경보도 남긴다.

경보는 지문과 시작 시각이 같으면 한 건이다. 장애와는 inf_incident_info 의 alert_fingerprint, alert_started_at 으로 잇는다.

Revision ID: 0012
Revises: 0011
"""
from alembic import op

revision = "0012"
down_revision = "0011"


def upgrade() -> None:
    op.execute("""
CREATE TABLE inf_alert (
  alert_id          bigserial PRIMARY KEY,
  alert_fingerprint text NOT NULL,
  alert_fired_at    timestamptz NOT NULL,
  alert_name        text NOT NULL,
  alert_severity    text NOT NULL,
  alert_message     text NOT NULL,
  alert_resolved_at timestamptz,
  alert_payload     jsonb NOT NULL,
  alert_received_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (alert_fingerprint, alert_fired_at)
);
CREATE INDEX idx_inf_alert_fired ON inf_alert (alert_fired_at DESC, alert_id DESC);
""")


def downgrade() -> None:
    op.execute("DROP TABLE inf_alert")
