"""인프라 장애 스키마 v3. 기존 표 이름을 inf_로 바꾸고 화면용 표를 더한다.

인프라 설계 infra-incident-schema.sql을 옮겼다.
- llm_calls는 보안 일일 보고도 함께 쓰므로 이름을 바꾸지 않는다.
- 기존 장애에는 접수 시각(KST) 순서로 display_id를 채운다.
- GRANT는 없다. 계정 분리는 INFRA ops-db-roles.sql에서 한다.

Revision ID: 0002
Revises: 0001
"""
from alembic import op

revision = "0002"
down_revision = "0001"

RENAMES = """
ALTER TABLE incidents RENAME TO inf_incident_info;
ALTER TABLE inf_incident_info RENAME COLUMN id TO incident_id;
ALTER TABLE actions RENAME TO inf_action;
ALTER TABLE documents RENAME TO inf_document;
ALTER INDEX incidents_fingerprint_created_at_idx RENAME TO idx_inf_info_fingerprint;
ALTER INDEX incidents_alert_fingerprint_idx RENAME TO idx_inf_info_open_alert;
ALTER INDEX documents_embedding_idx RENAME TO idx_inf_document_embedding;
ALTER INDEX documents_content_idx RENAME TO idx_inf_document_trgm;
"""

NEW = """
CREATE TYPE inf_timeline_filter_t AS ENUM ('ai','alert','deploy','action');
CREATE TYPE inf_timeline_type_t   AS ENUM (
  'cluster',
  'deploy',
  'alert',
  'receive',
  'ai_step',
  'card',
  'action',
  'resolved',
  'note'
);
CREATE TYPE inf_click_result_t    AS ENUM ('success','failed','stale','rejected','not_allowed','already','unknown','no_proposal');
CREATE TYPE inf_report_kind_t     AS ENUM ('incident','rollup');
CREATE TYPE inf_report_status_t   AS ENUM ('draft','review','approved','sent');
CREATE TYPE inf_operator_role_t   AS ENUM ('approver','member','viewer');

CREATE TABLE inf_operator (
  id               serial PRIMARY KEY,
  discord_user_id  text UNIQUE NOT NULL,                     -- Discord user ID (버튼 interaction.user.id)
  login_id         text,                                     -- SERVICE users.login_id 느슨한 참조 (RDS가 달라 FK 없음)
  name             text NOT NULL,                            -- 표시명 (예: 인프라 담당)
  team             text NOT NULL,                            -- infra / fullstack / security
  role             inf_operator_role_t NOT NULL DEFAULT 'member', -- 표시용. 롤백 승인은 Discord 역할로만 판단한다
  active           boolean NOT NULL DEFAULT true,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE inf_incident_info
  ADD COLUMN display_id text,
  ADD COLUMN title text,
  ADD COLUMN assignee_id int REFERENCES inf_operator(id),
  ADD COLUMN assignee_name text,
  ADD COLUMN shared_targets text,
  ADD COLUMN fix_pr text,
  ADD COLUMN card_sla_minutes int NOT NULL DEFAULT 3,
  ADD COLUMN mttr_target_minutes int NOT NULL DEFAULT 15,
  ADD COLUMN card_posted_at timestamptz;
UPDATE inf_incident_info i SET display_id = format('INF-%s-%s', n.day, CASE WHEN n.seq < 10 THEN '0' ELSE '' END || n.seq)
FROM (SELECT incident_id, day, row_number() OVER (PARTITION BY day ORDER BY created_at, incident_id) AS seq
      FROM (SELECT incident_id, created_at, to_char(created_at AT TIME ZONE 'Asia/Seoul', 'YYYYMMDD') AS day FROM inf_incident_info) d) n
WHERE n.incident_id = i.incident_id;
ALTER TABLE inf_incident_info
  ALTER COLUMN display_id SET NOT NULL,
  ADD CONSTRAINT inf_incident_info_display_id_key UNIQUE (display_id),
  ADD CONSTRAINT inf_incident_info_display_id_check CHECK (display_id ~ '^INF-[0-9]{8}-[0-9]{2,}$');
CREATE INDEX idx_inf_info_recent ON inf_incident_info (occurred_at DESC);

ALTER TABLE inf_action
  ADD COLUMN approver_id int REFERENCES inf_operator(id),
  ADD COLUMN approver_name text;

CREATE TABLE inf_incident_summary (
  incident_id       text PRIMARY KEY REFERENCES inf_incident_info(incident_id),
  current_seq       int NOT NULL DEFAULT 0,                  -- 최신 경과 보고 차수
  based_on_at       timestamptz,                             -- 최신 경과 보고 시각
  cause             text,                                    -- 사람이 고친 원인 (NULL이면 result.root_cause 표시)
  user_impact       text,                                    -- 사용자 영향 [작성] (NULL이면 미확인)
  prevention        text,                                    -- 재발 방지 [작성]
  next_action       text,                                    -- 다음 할 일 [작성] (NULL이면 result.root_cause.next_steps 표시)
  category_ok       boolean,                                 -- AI 분류 검토 (NULL = 미검토)
  cause_ok          boolean,                                 -- AI 원인 검토
  action_ok         boolean,                                 -- AI 조치 제안 검토
  auto_fields       text[] NOT NULL DEFAULT '{}',            -- 자동 입력 키 목록 ([자동]/[AI]/[작성] 배지 구분)
  updated_by        int REFERENCES inf_operator(id),  -- NULL = 시스템
  updated_at        timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE inf_action_click (
  id               bigserial PRIMARY KEY,
  incident_id      text NOT NULL,                            -- 버튼 값 그대로. 없는 장애를 누른 클릭(unknown)도 남기려고 FK를 두지 않는다
  action           text NOT NULL,                            -- rollback_approve (ack, reject는 추후)
  discord_user_id  text NOT NULL,
  operator_id      int REFERENCES inf_operator(id),   -- 미등록이면 NULL (승인은 막지 않는다)
  operator_name    text,                                     -- 클릭 시점 표시명 스냅샷
  team             text,                                     -- 클릭 시점 팀 스냅샷
  clicked_at       timestamptz NOT NULL,                     -- Discord interaction.created_at (UTC)
  received_at      timestamptz NOT NULL DEFAULT now(),       -- 승인 봇이 받은 시각
  result           inf_click_result_t NOT NULL,
  detail           text,
  card_message_id  text,
  action_id        bigint REFERENCES inf_action(id)   -- 실행으로 이어진 클릭만
);
CREATE INDEX idx_inf_click_incident ON inf_action_click (incident_id, clicked_at);

CREATE TABLE inf_incident_history (
  id                bigserial PRIMARY KEY,
  incident_id       text NOT NULL REFERENCES inf_incident_info(incident_id),
  occurred_at       timestamptz NOT NULL,                    -- 시간순 정렬 핵심 키
  filter_group      inf_timeline_filter_t NOT NULL,
  entry_type        inf_timeline_type_t NOT NULL,
  badge_label       text NOT NULL,                           -- 배지 문구 (예: AI 분석, 감지, 조치)
  title             text NOT NULL,                           -- 행 제목 (예: 수정안 생성 2차)
  actor_id          int REFERENCES inf_operator(id),  -- 사람 행만
  actor_label       text NOT NULL,                           -- 작성자 표시 (예: AI 고성능 모델, 시스템, 인프라 담당)
  model             text,                                    -- LLM이 쓴 행의 모델 (화면 AI 표시)
  summary_text      text,                                    -- 1줄 본문
  report_seq        int,                                     -- 경과 보고 차수 (note 행만)
  ai_overridden     boolean NOT NULL DEFAULT false,          -- AI 판단을 사람이 고쳤는지 (AI 판단 수정 배지)
  delivery_channel  text,                                    -- 카드 발송 채널 (card 행)
  delivered_at      timestamptz,
  prev_hash         char(64),                                -- 경과 보고 해시 체인 (note 행)
  hash              char(64),
  action_id         bigint REFERENCES inf_action(id),
  llm_call_id       bigint REFERENCES llm_calls(id),
  detail_body       jsonb NOT NULL DEFAULT '{}'::jsonb,      -- 유형별 상세 (같이 뜬 알림, 거절 사유, diff 요약 등)
  created_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_inf_history_order ON inf_incident_history (incident_id, occurred_at ASC, id ASC);
CREATE INDEX idx_inf_history_filter ON inf_incident_history (incident_id, filter_group, occurred_at ASC, id ASC);

CREATE TABLE inf_report (
  id                bigserial PRIMARY KEY,
  kind              inf_report_kind_t NOT NULL,              -- incident = 장애 보고서(회고 포함), rollup = 기간 롤업
  status            inf_report_status_t NOT NULL DEFAULT 'draft',
  period            tstzrange,                               -- rollup만
  body_final        text,                                    -- 사람이 고친 최종본 (AI 원문은 inf_incident_info.report)
  due_at            timestamptz,                             -- 검토 예정 시각 (화면 "예정")
  created_by        int REFERENCES inf_operator(id),
  approved_by       int REFERENCES inf_operator(id),
  approved_at       timestamptz,
  delivery_channel  text,
  delivered_at      timestamptz,
  rag_indexed_at    timestamptz,                             -- inf_document에 넣은 시각 (NULL이면 다음 기동 때)
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  CHECK (approved_by IS NULL OR created_by IS NULL OR approved_by <> created_by)   -- 자기 승인 금지
);

CREATE TABLE inf_report_incident (
  report_id    bigint NOT NULL REFERENCES inf_report(id),
  incident_id  text   NOT NULL REFERENCES inf_incident_info(incident_id),
  PRIMARY KEY (report_id, incident_id)
);
"""

DOWN = """
DROP TABLE inf_report_incident, inf_report, inf_incident_history, inf_action_click, inf_incident_summary;
ALTER TABLE inf_action DROP COLUMN approver_id, DROP COLUMN approver_name;
DROP INDEX idx_inf_info_recent;
ALTER TABLE inf_incident_info
  DROP COLUMN display_id,
  DROP COLUMN title,
  DROP COLUMN assignee_id,
  DROP COLUMN assignee_name,
  DROP COLUMN shared_targets,
  DROP COLUMN fix_pr,
  DROP COLUMN card_sla_minutes,
  DROP COLUMN mttr_target_minutes,
  DROP COLUMN card_posted_at;
DROP TABLE inf_operator;
DROP TYPE inf_timeline_filter_t, inf_timeline_type_t, inf_click_result_t, inf_report_kind_t, inf_report_status_t, inf_operator_role_t;
ALTER INDEX idx_inf_info_fingerprint RENAME TO incidents_fingerprint_created_at_idx;
ALTER INDEX idx_inf_info_open_alert RENAME TO incidents_alert_fingerprint_idx;
ALTER INDEX idx_inf_document_embedding RENAME TO documents_embedding_idx;
ALTER INDEX idx_inf_document_trgm RENAME TO documents_content_idx;
ALTER TABLE inf_document RENAME TO documents;
ALTER TABLE inf_action RENAME TO actions;
ALTER TABLE inf_incident_info RENAME COLUMN incident_id TO id;
ALTER TABLE inf_incident_info RENAME TO incidents;
"""


def upgrade() -> None:
    op.execute(RENAMES)
    op.execute(NEW)


def downgrade() -> None:
    op.execute(DOWN)
