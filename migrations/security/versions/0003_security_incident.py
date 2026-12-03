"""보안 사건 스키마 v3. 보안팀 incident-schema.sql을 옮겼다.

설계와 다른 점은 다음과 같다.
- users, mms_projects를 가리키는 컬럼은 FK 없이 int로 둔다. 두 표는 service RDS에 있고 이 표들은 ops RDS의 security DB에 있다.
- app_rw, vault_svc GRANT와 REVOKE는 넣지 않았다. 두 역할이 아직 없고 역할은 INFRA ops-db-roles.sql에서 만든다.
  그동안 쓰기 정책은 트리거로 막는다. 표 소유자(security_app)는 트리거를 끌 수 있어서 앱 계정이 탈취되면 막지 못한다.
- 정정 보고는 같은 사건의 행만 가리킨다. 정정이 아닌 보고는 한 사건에서 차수가 겹치지 않는다.
- 승인되지 않은 조치는 applied, confirmed, rolled_back이 될 수 없다. 요청자는 2차 승인자도 될 수 없다.
- 감사 로그에 기본 파티션과 월 파티션을 만드는 함수를 더했다.

Revision ID: s0003
Revises: s0002
"""
from alembic import op

revision = "s0003"
down_revision = "s0002"

ENUMS = """
CREATE TYPE severity_t        AS ENUM ('P1', 'P2', 'P3', 'P4');
CREATE TYPE incident_status_t AS ENUM ('detected', 'contained', 'assessed', 'recovered', 'closed');
CREATE TYPE exposure_t        AS ENUM ('none', 'unknown', 'confirmed');
CREATE TYPE timeline_filter_t AS ENUM ('system', 'report', 'action');
CREATE TYPE timeline_type_t   AS ENUM ('system_event', 'detection', 'report_initial', 'report_progress',
                                       'report_correction', 'report_final', 'temp_action', 'action_approval');
CREATE TYPE tier_t            AS ENUM ('T1', 'T2');
CREATE TYPE reversibility_t   AS ENUM ('R1', 'R2');
CREATE TYPE action_state_t    AS ENUM ('requested', 'applied', 'confirmed', 'rolled_back', 'cancelled', 'expired');
CREATE TYPE decision_t        AS ENUM ('pending', 'approved', 'rejected');
CREATE TYPE decision_mode_t   AS ENUM ('human', 'auto_on_timeout', 'auto_policy', 'escalated');
CREATE TYPE resource_role_t   AS ENUM ('affected', 'evidence', 'quarantined');
CREATE TYPE log_category_t    AS ENUM ('security', 'audit', 'application', 'infrastructure');
CREATE TYPE log_level_t       AS ENUM ('DEBUG', 'INFO', 'WARN', 'ERROR', 'FATAL');
CREATE TYPE log_outcome_t     AS ENUM ('success', 'failure', 'unknown');
"""

TABLES = """
CREATE SCHEMA audit;
CREATE SCHEMA token_vault;

-- 사건 정보. 상태, 시각, 결재만 UPDATE
CREATE TABLE sec_incident_info (
  incident_id           text PRIMARY KEY,                        -- INC-YYYYMMDD-NN
  title                 text NOT NULL,
  rule_id               text NOT NULL,
  rule_name             text NOT NULL,
  severity              severity_t NOT NULL,
  severity_changed_from severity_t,                              -- NULL = 유지
  status                incident_status_t NOT NULL DEFAULT 'detected',
  block_scope           text NOT NULL,                           -- REQUEST / JOB / SESSION / ACCOUNT / IP / NONE
  response_level        text NOT NULL,                           -- L0 ~ L5
  project_id            int,                                     -- SERVICE mms_projects.id
  owner_id              int,                                     -- SERVICE users.id
  owner_name            text NOT NULL,
  shared_targets        text,
  detected_at           timestamptz NOT NULL,
  acknowledged_at       timestamptz,
  initial_notified_at   timestamptz,                             -- 디스코드 최초 알림
  notify_sla_minutes    int NOT NULL,
  contained_at          timestamptz,
  assessed_at           timestamptz,
  recovered_at          timestamptz,
  closed_at             timestamptz,
  final_report_written  boolean NOT NULL DEFAULT false,
  final_reviewed_by     int,                                     -- 자기 결재 금지는 서비스 계층이 검증한다
  final_reviewed_at     timestamptz,
  final_review_result   decision_t,
  detection_event_id    uuid NOT NULL,                           -- audit.sec_audit_log.event_id
  created_at            timestamptz NOT NULL DEFAULT now(),
  updated_at            timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT sec_incident_info_id_format CHECK (incident_id ~ '^INC-[0-9]{8}-[0-9]{2,}$'),
  CONSTRAINT sec_incident_info_review_complete CHECK (
    (coalesce(final_review_result, 'pending') <> 'pending') = (final_reviewed_by IS NOT NULL)
    AND (final_reviewed_by IS NULL) = (final_reviewed_at IS NULL))
);
CREATE INDEX idx_sec_incident_info_active  ON sec_incident_info (severity, status, detected_at DESC);
CREATE INDEX idx_sec_incident_info_project ON sec_incident_info (project_id, detected_at DESC);
CREATE INDEX idx_sec_incident_info_rule    ON sec_incident_info (rule_id, detected_at DESC);

-- 현재 요약. 사건과 1:1
CREATE TABLE sec_incident_summary (
  incident_id              text PRIMARY KEY REFERENCES sec_incident_info(incident_id),
  current_seq              int NOT NULL DEFAULT 0,
  based_on_at              timestamptz NOT NULL,
  status                   incident_status_t NOT NULL DEFAULT 'detected',
  auto_action_summary      text NOT NULL,
  service_impact           text,
  data_exposure            exposure_t NOT NULL DEFAULT 'unknown',
  data_exposure_detail     text,
  data_exposure_source_tag text,                                 -- 예: 2차-정정 반영
  affected_subjects        int,
  investigation_scope      text,
  one_line_summary         text,
  auto_fields              text[] NOT NULL DEFAULT '{}',         -- 화면에 [자동]으로 표시할 컬럼 이름
  updated_by               int,                                  -- NULL = 시스템
  updated_at               timestamptz NOT NULL DEFAULT now()
);

-- 조치 승인. 결정과 실행 컬럼만 UPDATE
CREATE TABLE sec_action_request (
  id                text PRIMARY KEY,                            -- REQ-YYYYMMDD-NN
  incident_id       text NOT NULL REFERENCES sec_incident_info(incident_id),
  action_type       text NOT NULL,                               -- 사전 등록 코드
  tier              tier_t NOT NULL,
  reversibility     reversibility_t NOT NULL,
  rollback_window_s int,
  target            jsonb NOT NULL,
  reason            text NOT NULL,
  requester_id      int,                                         -- NULL = 시스템 자동 조치
  reauth_at         timestamptz,
  requested_at      timestamptz NOT NULL DEFAULT now(),
  decision          decision_t NOT NULL DEFAULT 'pending',
  decision_mode     decision_mode_t,
  decided_by        int,
  decided_at        timestamptz,
  second_decided_by int,                                         -- 파기형 조치의 2인 승인
  second_decided_at timestamptz,
  appeal_at         timestamptz,
  appeal_by         int,
  appeal_body       text,
  before_state      jsonb,
  rollback_plan     jsonb,
  state             action_state_t NOT NULL DEFAULT 'requested',
  executed_at       timestamptz,
  rollback_deadline timestamptz,
  rolled_back_by    text REFERENCES sec_action_request(id),
  reason_code       text,
  CONSTRAINT sec_action_request_id_format CHECK (id ~ '^REQ-[0-9]{8}-[0-9]{2,}$'),
  CONSTRAINT sec_action_request_no_self_approval CHECK (requester_id <> decided_by),
  CONSTRAINT sec_action_request_second_differs CHECK (second_decided_by <> decided_by AND second_decided_by <> requester_id),
  CONSTRAINT sec_action_request_executed_needs_approval CHECK (
    state IN ('requested', 'cancelled', 'expired') OR decision = 'approved'),
  CONSTRAINT sec_action_request_appeal_complete CHECK ((appeal_at IS NULL) = (appeal_body IS NULL))
);
CREATE INDEX idx_sec_action_req_incident ON sec_action_request (incident_id, requested_at);
CREATE INDEX idx_sec_action_req_pending  ON sec_action_request (decision, requested_at) WHERE decision = 'pending';
CREATE INDEX idx_sec_action_req_rollback ON sec_action_request (state, rollback_deadline) WHERE state = 'applied';

-- 히스토리. INSERT만. occurred_at, id 순서로 읽는다
CREATE TABLE sec_incident_history (
  id                    bigserial PRIMARY KEY,
  incident_id           text NOT NULL REFERENCES sec_incident_info(incident_id),
  occurred_at           timestamptz NOT NULL,
  filter_group          timeline_filter_t NOT NULL,
  entry_type            timeline_type_t NOT NULL,
  badge_label           text NOT NULL,
  title                 text NOT NULL,
  actor_id              int,                                     -- NULL = 시스템
  actor_label           text NOT NULL,
  summary_text          text,
  report_seq            int,                                     -- 보고 행의 차수
  supersedes_history_id bigint,                                  -- 정정 대상 행
  status_from           incident_status_t,
  status_to             incident_status_t,
  judgment_changed      boolean NOT NULL DEFAULT false,
  correction_reason     text,
  delivery_channel      text,
  delivered_at          timestamptz,                             -- NULL = 미발송
  prev_hash             char(64),
  hash                  char(64),
  action_request_id     text REFERENCES sec_action_request(id),
  audit_event_id        uuid,                                    -- audit.sec_audit_log.event_id
  detail_body           jsonb NOT NULL DEFAULT '{}',
  created_at            timestamptz NOT NULL DEFAULT now(),
  UNIQUE (incident_id, id),
  FOREIGN KEY (incident_id, supersedes_history_id) REFERENCES sec_incident_history (incident_id, id),
  CONSTRAINT sec_incident_history_report_seq CHECK (
    (entry_type IN ('report_initial', 'report_progress', 'report_correction', 'report_final')) = (report_seq IS NOT NULL)),
  CONSTRAINT sec_incident_history_correction CHECK (
    (entry_type = 'report_correction') = (supersedes_history_id IS NOT NULL))
);
CREATE INDEX idx_sec_incident_history_order  ON sec_incident_history (incident_id, occurred_at, id);
CREATE INDEX idx_sec_incident_history_filter ON sec_incident_history (incident_id, filter_group, occurred_at, id);
CREATE UNIQUE INDEX idx_sec_incident_history_report_seq ON sec_incident_history (incident_id, report_seq)
  WHERE entry_type <> 'report_correction';

-- 영향 대상. 격리 해제 시각만 UPDATE
CREATE TABLE sec_incident_resource (
  incident_id   text NOT NULL REFERENCES sec_incident_info(incident_id),
  resource_type text NOT NULL,
  resource_id   int NOT NULL,                                    -- SERVICE DB의 ID
  role          resource_role_t NOT NULL,
  linked_at     timestamptz NOT NULL DEFAULT now(),
  released_at   timestamptz,
  PRIMARY KEY (incident_id, resource_type, resource_id),
  CONSTRAINT sec_incident_resource_type CHECK (resource_type IN ('document', 'source', 'user', 'project')),
  CONSTRAINT sec_incident_resource_release CHECK (released_at IS NULL OR (role = 'quarantined' AND released_at >= linked_at))
);
CREATE INDEX idx_sec_incident_resource_reverse ON sec_incident_resource (resource_type, resource_id);

-- 감사 원본. INSERT만. 월 파티션을 DROP할 수 있게 FK를 두지 않는다
CREATE TABLE audit.sec_audit_log (
  occurred_at   timestamptz NOT NULL,
  seq           bigserial NOT NULL,
  event_id      uuid NOT NULL,
  event_name    text NOT NULL,
  category      log_category_t NOT NULL,
  level         log_level_t NOT NULL,
  outcome       log_outcome_t NOT NULL,
  rule_id       text,
  incident_id   text,
  actor_ref     text,
  ip_ref        text,
  session_ref   text,
  resource_ref  text,
  resource_type text,
  asn           int,
  payload       jsonb NOT NULL,
  prev_hash     char(64),
  hash          char(64) NOT NULL,
  PRIMARY KEY (occurred_at, seq),
  UNIQUE (occurred_at, event_id),
  CONSTRAINT sec_audit_log_category_matches CHECK (payload->>'category' = category::text),
  CONSTRAINT sec_audit_log_event_name_matches CHECK (payload->>'event_name' = event_name)
) PARTITION BY RANGE (occurred_at);
CREATE INDEX idx_sec_audit_log_daily    ON audit.sec_audit_log (category, occurred_at DESC);
CREATE INDEX idx_sec_audit_log_ip       ON audit.sec_audit_log (ip_ref, event_name, occurred_at DESC);
CREATE INDEX idx_sec_audit_log_resource ON audit.sec_audit_log (resource_ref, occurred_at);
CREATE INDEX idx_sec_audit_log_actor    ON audit.sec_audit_log (actor_ref, occurred_at DESC);
CREATE INDEX idx_sec_audit_log_asn      ON audit.sec_audit_log (asn, occurred_at DESC) WHERE asn IS NOT NULL;
CREATE INDEX idx_sec_audit_log_rule     ON audit.sec_audit_log (rule_id, occurred_at DESC) WHERE rule_id IS NOT NULL;
CREATE INDEX idx_sec_audit_log_incident ON audit.sec_audit_log (incident_id, seq) WHERE incident_id IS NOT NULL;
CREATE TABLE audit.sec_audit_log_default PARTITION OF audit.sec_audit_log DEFAULT;

-- 감사 해시 체인의 끝. 앱이 이 한 행을 잠그고 이어 쓴다
CREATE TABLE audit.sec_audit_chain_head (
  id         smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  last_seq   bigint NOT NULL DEFAULT 0,
  last_hash  char(64) NOT NULL DEFAULT repeat('0', 64),
  updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO audit.sec_audit_chain_head DEFAULT VALUES;

-- 로그 토큰과 원문의 대응표
CREATE TABLE token_vault.sec_value_map (
  token            text PRIMARY KEY,
  value_type       text NOT NULL,
  lookup_hmac      bytea NOT NULL,
  ciphertext       bytea NOT NULL,                               -- [키 버전 1B][nonce 12B][AES-256-GCM 암호문 + 태그 16B]
  hmac_key_version int NOT NULL,
  tenant_id        text NOT NULL,
  first_seen_at    timestamptz NOT NULL DEFAULT now(),
  last_seen_at     timestamptz NOT NULL DEFAULT now(),
  purged_at        timestamptz,
  UNIQUE (tenant_id, value_type, lookup_hmac, hmac_key_version),
  CONSTRAINT sec_value_map_type CHECK (value_type IN ('ip', 'user', 'session', 'resource', 'location'))
);
CREATE INDEX idx_sec_token_vault_key_ver ON token_vault.sec_value_map (get_byte(ciphertext, 0));
CREATE INDEX idx_sec_token_vault_seen    ON token_vault.sec_value_map (value_type, last_seen_at);
CREATE INDEX idx_sec_token_vault_purged  ON token_vault.sec_value_map (purged_at) WHERE purged_at IS NOT NULL;
"""

GUARDS = """
CREATE FUNCTION reject_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% does not allow %', TG_TABLE_NAME, TG_OP USING ERRCODE = 'insufficient_privilege';
END $$;

-- 트리거 인자로 준 컬럼만 바꿀 수 있다
CREATE FUNCTION allow_only_columns() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (to_jsonb(NEW) - TG_ARGV) IS DISTINCT FROM (to_jsonb(OLD) - TG_ARGV) THEN
    RAISE EXCEPTION '% allows updates only to %', TG_TABLE_NAME, TG_ARGV USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END $$;

-- 트리거 인자로 준 컬럼은 값이 들어간 뒤 바꿀 수 없다
CREATE FUNCTION freeze_once_set() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE col text;
BEGIN
  FOREACH col IN ARRAY TG_ARGV LOOP
    IF to_jsonb(OLD)->col <> 'null' AND (to_jsonb(NEW)->col) IS DISTINCT FROM (to_jsonb(OLD)->col) THEN
      RAISE EXCEPTION '%.% is already set', TG_TABLE_NAME, col USING ERRCODE = 'insufficient_privilege';
    END IF;
  END LOOP;
  RETURN NEW;
END $$;

CREATE FUNCTION touch_updated_at() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END $$;

-- 월 파티션 만들기. 다시 불러도 된다. 경계는 UTC다. 예: SELECT audit.ensure_audit_partition('2026-12-01');
CREATE FUNCTION audit.ensure_audit_partition(month date) RETURNS text LANGUAGE plpgsql SET timezone = 'UTC' AS $$
DECLARE
  start_at date := date_trunc('month', month)::date;
  name text := format('sec_audit_log_%s', to_char(start_at, 'YYYY_MM'));
BEGIN
  EXECUTE format('CREATE TABLE IF NOT EXISTS audit.%I PARTITION OF audit.sec_audit_log FOR VALUES FROM (%L) TO (%L)',
                 name, start_at, (start_at + interval '1 month')::date);
  -- TRUNCATE 트리거는 파티션에 복제되지 않는다
  EXECUTE format('CREATE OR REPLACE TRIGGER no_truncate BEFORE TRUNCATE ON audit.%I FOR EACH STATEMENT EXECUTE FUNCTION public.reject_change()', name);
  RETURN name;
END $$;

CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON sec_incident_history
  FOR EACH ROW EXECUTE FUNCTION reject_change();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON sec_incident_history
  FOR EACH STATEMENT EXECUTE FUNCTION reject_change();
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON audit.sec_audit_log
  FOR EACH ROW EXECUTE FUNCTION reject_change();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON audit.sec_audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION reject_change();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON audit.sec_audit_log_default
  FOR EACH STATEMENT EXECUTE FUNCTION reject_change();

CREATE TRIGGER no_delete BEFORE DELETE ON sec_incident_info FOR EACH ROW EXECUTE FUNCTION reject_change();
CREATE TRIGGER no_delete BEFORE DELETE ON sec_incident_summary FOR EACH ROW EXECUTE FUNCTION reject_change();
CREATE TRIGGER no_delete BEFORE DELETE ON sec_incident_resource FOR EACH ROW EXECUTE FUNCTION reject_change();
CREATE TRIGGER no_delete BEFORE DELETE ON sec_action_request FOR EACH ROW EXECUTE FUNCTION reject_change();
CREATE TRIGGER no_delete BEFORE DELETE ON audit.sec_audit_chain_head FOR EACH ROW EXECUTE FUNCTION reject_change();

CREATE TRIGGER allowed_columns BEFORE UPDATE ON sec_incident_info
  FOR EACH ROW EXECUTE FUNCTION allow_only_columns(
    'severity', 'severity_changed_from', 'status', 'owner_id', 'owner_name', 'shared_targets', 'notify_sla_minutes',
    'acknowledged_at', 'initial_notified_at', 'contained_at', 'assessed_at', 'recovered_at', 'closed_at',
    'final_report_written', 'final_reviewed_by', 'final_reviewed_at', 'final_review_result', 'updated_at');
-- 반려된 보고서는 다시 결재할 수 있고 승인된 결재는 바꿀 수 없다
CREATE TRIGGER approved_review_frozen BEFORE UPDATE ON sec_incident_info
  FOR EACH ROW WHEN (OLD.final_review_result = 'approved')
  EXECUTE FUNCTION freeze_once_set('final_reviewed_by', 'final_reviewed_at', 'final_review_result');
CREATE TRIGGER touch BEFORE UPDATE ON sec_incident_info FOR EACH ROW EXECUTE FUNCTION touch_updated_at();
CREATE TRIGGER touch BEFORE UPDATE ON sec_incident_summary FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

CREATE TRIGGER allowed_columns BEFORE UPDATE ON sec_incident_resource
  FOR EACH ROW EXECUTE FUNCTION allow_only_columns('released_at');
CREATE TRIGGER set_once BEFORE UPDATE ON sec_incident_resource
  FOR EACH ROW EXECUTE FUNCTION freeze_once_set('released_at');

CREATE TRIGGER allowed_columns BEFORE UPDATE ON sec_action_request
  FOR EACH ROW EXECUTE FUNCTION allow_only_columns(
    'reauth_at', 'decision', 'decision_mode', 'decided_by', 'decided_at', 'second_decided_by', 'second_decided_at',
    'appeal_at', 'appeal_by', 'appeal_body', 'before_state', 'state', 'executed_at', 'rollback_deadline',
    'rolled_back_by', 'reason_code');
CREATE TRIGGER set_once BEFORE UPDATE ON sec_action_request
  FOR EACH ROW EXECUTE FUNCTION freeze_once_set(
    'decision_mode', 'decided_by', 'decided_at', 'second_decided_by', 'second_decided_at',
    'appeal_at', 'appeal_by', 'appeal_body', 'executed_at');
CREATE TRIGGER decision_frozen BEFORE UPDATE ON sec_action_request
  FOR EACH ROW WHEN (OLD.decision <> 'pending') EXECUTE FUNCTION freeze_once_set('decision');

SELECT audit.ensure_audit_partition(now()::date);
SELECT audit.ensure_audit_partition((now() + interval '1 month')::date);
"""


def upgrade() -> None:
    op.execute(ENUMS)
    op.execute(TABLES)
    op.execute(GUARDS)


def downgrade() -> None:
    op.execute("""
DROP SCHEMA audit, token_vault CASCADE;
DROP TABLE sec_incident_history, sec_incident_resource, sec_action_request, sec_incident_summary, sec_incident_info;
DROP FUNCTION reject_change(), allow_only_columns(), freeze_once_set(), touch_updated_at();
DROP TYPE severity_t, incident_status_t, exposure_t, timeline_filter_t, timeline_type_t, tier_t, reversibility_t,
          action_state_t, decision_t, decision_mode_t, resource_role_t, log_category_t, log_level_t, log_outcome_t;
""")
