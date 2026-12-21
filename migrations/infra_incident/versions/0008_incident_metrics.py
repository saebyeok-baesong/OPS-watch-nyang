"""끝난 장애의 5xx 통계(SPEC contracts/incident-metrics.md 의 본문). 아직 저장하지 않았으면 null.

Revision ID: 0008
Revises: 0007
"""
from alembic import op

revision = "0008"
down_revision = "0007"


def upgrade() -> None:
    op.execute("ALTER TABLE inf_incident_info ADD COLUMN incident_metrics jsonb")


def downgrade() -> None:
    op.execute("ALTER TABLE inf_incident_info DROP COLUMN incident_metrics")
