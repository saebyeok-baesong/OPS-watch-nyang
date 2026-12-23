"""로그 줄을 시간 구간으로 읽는 색인(GET /api/v1/logs). 로그는 지표와 span 보다 훨씬 적어 로그만 담는다.

Revision ID: 0010
Revises: 0009
"""
from alembic import op

revision = "0010"
down_revision = "0009"


def upgrade() -> None:
    op.execute("CREATE INDEX idx_inf_telemetry_log ON inf_telemetry ((data->>'service'), time, telemetry_id) WHERE type = 'log'")


def downgrade() -> None:
    op.execute("DROP INDEX idx_inf_telemetry_log")
