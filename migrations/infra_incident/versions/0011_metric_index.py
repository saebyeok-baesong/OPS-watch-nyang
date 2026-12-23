"""지표를 이름과 시간 구간으로 읽는 색인(GET /api/v1/metrics/summary).

Revision ID: 0011
Revises: 0010
"""
from alembic import op

revision = "0011"
down_revision = "0010"


def upgrade() -> None:
    op.execute("CREATE INDEX idx_inf_telemetry_metric ON inf_telemetry ((data->>'service'), (data->>'name'), time) WHERE type = 'metric'")


def downgrade() -> None:
    op.execute("DROP INDEX idx_inf_telemetry_metric")
