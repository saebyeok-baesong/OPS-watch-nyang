"""보안 사건(OPS #13). 보안팀 v3 의 sec_incident_info, summary, history 를 와치냥 DB 에 둔다.

SERVICE 의 같은 표와 열 이름이 같다. 다른 점은 아래와 같다.
- service 열을 더한다. 어느 서비스에서 난 사건인지.
- users, mms_projects 는 다른 DB 라 project_id 를 빼고 사람 열은 infra_incident 스키마의 inf_operator 를 가리킨다.
- 자동 차단을 하지 않으므로 sec_action_request, sec_incident_resource 는 두지 않는다.
- 같은 탐지 이벤트로는 사건이 하나만 생긴다(detection_event_id UNIQUE).

Revision ID: s0003
Revises: s0002
"""
from alembic import op

revision = "s0003"
down_revision = "s0002"

UP = """
CREATE TYPE sec_severity_t        AS ENUM ('P1','P2','P3','P4');
CREATE TYPE sec_incident_status_t AS ENUM ('detected','contained','assessed','recovered','closed');
CREATE TYPE sec_exposure_t        AS ENUM ('none','unknown','confirmed');
CREATE TYPE sec_decision_t        AS ENUM ('pending','approved','rejected');
CREATE TYPE sec_timeline_filter_t AS ENUM ('system','report','action');
CREATE TYPE sec_timeline_type_t   AS ENUM (
  'system_event',
  'detection',
  'report_initial',
  'report_progress',
  'report_correction',
  'report_final',
  'temp_action',
  'action_approval'
);

CREATE TABLE sec_incident_info (
  incident_id           text PRIMARY KEY CHECK (incident_id ~ '^INC-[0-9]{8}-[0-9]{3}$'),
  service               text NOT NULL,
  title                 text NOT NULL,
  rule_id               text NOT NULL,
  rule_name             text NOT NULL,
  severity              sec_severity_t NOT NULL,
  severity_changed_from sec_severity_t,
  status                sec_incident_status_t NOT NULL DEFAULT 'detected',
  block_scope           text NOT NULL,
  response_level        text NOT NULL,
  owner_id              int REFERENCES infra_incident.inf_operator,
  owner_name            text NOT NULL,
  shared_targets        text,
  detected_at           timestamptz NOT NULL,
  acknowledged_at       timestamptz,
  initial_notified_at   timestamptz,
  notify_sla_minutes    int NOT NULL,
  contained_at          timestamptz,
  assessed_at           timestamptz,
  recovered_at          timestamptz,
  closed_at             timestamptz,
  final_report_written  boolean NOT NULL DEFAULT false,
  final_reviewed_by     int REFERENCES infra_incident.inf_operator,
  final_reviewed_at     timestamptz,
  final_review_result   sec_decision_t,
  detection_event_id    uuid NOT NULL UNIQUE,
  created_at            timestamptz NOT NULL DEFAULT now(),
  updated_at            timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_sec_incident_info_active ON sec_incident_info (severity, status, detected_at DESC);
CREATE INDEX idx_sec_incident_info_rule ON sec_incident_info (rule_id, detected_at DESC);

CREATE TABLE sec_incident_summary (
  incident_id              text PRIMARY KEY REFERENCES sec_incident_info(incident_id),
  current_seq              int NOT NULL DEFAULT 0,
  based_on_at              timestamptz NOT NULL,
  status                   sec_incident_status_t NOT NULL DEFAULT 'detected',
  auto_action_summary      text NOT NULL,
  service_impact           text,
  data_exposure            sec_exposure_t NOT NULL DEFAULT 'unknown',
  data_exposure_detail     text,
  data_exposure_source_tag text,
  affected_subjects        int,
  investigation_scope      text,
  one_line_summary         text,
  auto_fields              text[] NOT NULL DEFAULT '{}',
  updated_by               int REFERENCES infra_incident.inf_operator,
  updated_at               timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sec_incident_history (
  id                    bigserial PRIMARY KEY,
  incident_id           text NOT NULL REFERENCES sec_incident_info(incident_id),
  occurred_at           timestamptz NOT NULL,
  filter_group          sec_timeline_filter_t NOT NULL,
  entry_type            sec_timeline_type_t NOT NULL,
  badge_label           text NOT NULL,
  title                 text NOT NULL,
  actor_id              int REFERENCES infra_incident.inf_operator,
  actor_label           text NOT NULL,
  summary_text          text,
  report_seq            int,
  supersedes_history_id bigint REFERENCES sec_incident_history(id),
  status_from           sec_incident_status_t,
  status_to             sec_incident_status_t,
  judgment_changed      boolean NOT NULL DEFAULT false,
  correction_reason     text,
  delivery_channel      text,
  delivered_at          timestamptz,
  prev_hash             char(64),
  hash                  char(64),
  audit_event_id        uuid,
  detail_body           jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at            timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_sec_incident_history_order ON sec_incident_history (incident_id, occurred_at ASC, id ASC);
CREATE INDEX idx_sec_incident_history_filter ON sec_incident_history (incident_id, filter_group, occurred_at ASC, id ASC);
"""

DOWN = """
DROP TABLE sec_incident_history, sec_incident_summary, sec_incident_info;
DROP TYPE sec_severity_t, sec_incident_status_t, sec_exposure_t, sec_decision_t, sec_timeline_filter_t, sec_timeline_type_t;
"""


def upgrade() -> None:
    op.execute(UP)


def downgrade() -> None:
    op.execute(DOWN)
