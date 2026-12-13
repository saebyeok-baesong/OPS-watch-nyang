"""저장 요청마다 ID. 응답을 받지 못해 같은 요청을 다시 보내도 한 번만 반영된다.

Revision ID: 0004
Revises: 0003
"""
from alembic import op

revision = "0004"
down_revision = "0003"


def upgrade() -> None:
    op.execute("""
ALTER TABLE llm_calls ADD COLUMN request_id uuid UNIQUE;
ALTER TABLE inf_action ADD COLUMN attempt_id uuid;
""")


def downgrade() -> None:
    op.execute("ALTER TABLE llm_calls DROP COLUMN request_id; ALTER TABLE inf_action DROP COLUMN attempt_id")
