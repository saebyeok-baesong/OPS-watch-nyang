"""인프라 테이블의 컬럼 이름을 표 사이에서 겹치지 않게 바꾼다(인프라 논리·물리 데이터 명세서).

뜻이 다른데 이름이 같던 컬럼에 엔티티 접두사를 붙이고, PK id 는 그 PK 를 가리키는 FK 와 같은 이름으로 바꾼다.
뜻이 같은 이름(FK, created_at, updated_at, 같은 값의 사본)은 그대로 둔다.

Revision ID: 0007
Revises: 0006
"""
from alembic import op

revision = "0007"
down_revision = "0006"

RENAMES = (
    ("inf_incident_info", "status", "analysis_status"),
    ("inf_incident_info", "category", "ai_category"),
    ("inf_incident_info", "result", "analysis_result"),
    ("inf_incident_info", "occurred_at", "alert_started_at"),
    ("inf_incident_info", "finished_at", "analysis_finished_at"),
    ("inf_incident_info", "title", "incident_title"),
    ("inf_incident_history", "id", "history_id"),
    ("inf_incident_history", "title", "entry_title"),
    ("inf_incident_history", "delivery_channel", "card_delivery_channel"),
    ("inf_incident_history", "delivered_at", "card_delivered_at"),
    ("inf_action", "id", "action_id"),
    ("inf_action", "action", "action_type"),
    ("inf_action", "status", "action_status"),
    ("inf_action", "detail", "action_detail"),
    ("inf_action", "approved_at", "action_approved_at"),
    ("inf_action", "finished_at", "action_finished_at"),
    ("inf_action_click", "id", "click_id"),
    ("inf_action_click", "action", "button_action"),
    ("inf_action_click", "result", "click_result"),
    ("inf_action_click", "detail", "click_detail"),
    ("inf_action_click", "team", "operator_team"),
    ("inf_action_click", "received_at", "click_received_at"),
    ("inf_operator", "id", "operator_id"),
    ("inf_report", "id", "report_id"),
    ("inf_report", "status", "report_status"),
    ("inf_report", "approved_at", "report_approved_at"),
    ("inf_report", "delivery_channel", "report_delivery_channel"),
    ("inf_report", "delivered_at", "report_delivered_at"),
    ("inf_document", "id", "chunk_id"),
    ("inf_document", "service", "doc_service"),
    ("inf_document", "category", "doc_category"),
    ("llm_calls", "id", "llm_call_id"),
)


def upgrade() -> None:
    op.execute("".join(f"ALTER TABLE {t} RENAME COLUMN {old} TO {new};\n" for t, old, new in RENAMES))


def downgrade() -> None:
    op.execute("".join(f"ALTER TABLE {t} RENAME COLUMN {new} TO {old};\n" for t, old, new in RENAMES))
