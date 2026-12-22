"""와치냥 웹에 보낼 장애 알림. app.web_notify 가 장애 상태에서 만들고 보낸다. 장애마다 알림 종류는 한 번씩이다.

Revision ID: 0009
Revises: 0008
"""
from alembic import op

revision = "0009"
down_revision = "0008"


def upgrade() -> None:
    op.execute("""
CREATE TABLE inf_web_notification (
  notification_id bigserial PRIMARY KEY,
  incident_id     text NOT NULL REFERENCES inf_incident_info (incident_id) ON DELETE CASCADE,
  event           text NOT NULL CHECK (event IN ('incident.created', 'incident.analyzed', 'incident.resolved', 'incident.metrics_final')),
  created_at      timestamptz NOT NULL DEFAULT now(),
  next_at         timestamptz NOT NULL DEFAULT now(),
  tries           int NOT NULL DEFAULT 0,
  sent_at         timestamptz,
  last_error      text,
  UNIQUE (incident_id, event)
);
CREATE INDEX idx_inf_web_notification_due ON inf_web_notification (next_at) WHERE sent_at IS NULL;
""")


def downgrade() -> None:
    op.execute("DROP TABLE inf_web_notification")
