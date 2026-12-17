"""장애 히스토리에 event_id. 같은 이벤트는 한 번만 들어간다.

Revision ID: 0003
Revises: 0002
"""
from alembic import op

revision = "0003"
down_revision = "0002"


def upgrade() -> None:
    op.execute("""
ALTER TABLE inf_incident_history ADD COLUMN event_id uuid;
UPDATE inf_incident_history SET event_id = (detail_body->>'event_id')::uuid;
ALTER TABLE inf_incident_history ADD CONSTRAINT inf_incident_history_event_id_key UNIQUE (event_id);
""")


def downgrade() -> None:
    op.execute("ALTER TABLE inf_incident_history DROP COLUMN event_id")
