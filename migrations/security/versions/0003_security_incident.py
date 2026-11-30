"""보안 사건 스키마. 사건(incident), 보고 차수(incident_report), 조치 승인(action_request), 감사 이벤트(audit_log), IP, 사용자 같은 원문 값을 암호화해 두는 표(token_vault).

설계 문서 "보안 사건 스키마 1/2, 2/2"를 옮겼다. 문서와 다른 점은 다음과 같다.
- project_id, owner_id, author_id, requester_id, decided_by, second_decided_by는 FK 없이 bigint로 둔다.
  project와 app_user는 SERVICE DB(mms_projects, users)에 있고 이 표들은 OPS security DB에 있어서 DB를 넘는 FK를 걸 수 없다.
- audit_log는 월 파티션이라 PostgreSQL 규칙상 PK와 UNIQUE에 파티션 키(occurred_at)가 들어가야 한다.
  그래서 PK는 (seq, occurred_at), event_id UNIQUE는 (event_id, occurred_at)다. event_id는 uuid라 실제로 겹치지 않는다.
  incident.detection_event_id는 같은 이유로 audit_log에 FK를 걸지 않는다(문서도 "연결"이다).
- token_vault는 앱과 다른 DB 역할만 읽게 하려고 vault 스키마에 둔다. 지금은 앱 역할(security_app)이 마이그레이션을 돌려
  vault의 소유자가 되므로 권한이 실제로 나뉘지 않는다. 소유자를 전용 역할로 옮기는 일은 INFRA ops-db-roles.sql에서 한다.
- 문서에 값이 없던 enum 값은 아래 ENUMS에 정했다. 바꿀 때는 새 마이그레이션에서 ALTER TYPE ... ADD VALUE로 늘린다.
- "INSERT 만", "상태만 UPDATE", "결정 컬럼만 UPDATE"는 트리거로 강제한다. 앱 버그가 기록을 고치지 못하게 하려는 것이다.
  승인자와 승인, 실행 시각은 한 번 들어가면 바꾸지 못한다. 표 소유자는 트리거를 끌 수 있어서 앱이 탈취되면 막지 못한다.

Revision ID: s0003
Revises: s0002
"""
from alembic import op

revision = "s0003"
down_revision = "s0002"

ENUMS = """
CREATE TYPE severity_t        AS ENUM ('low', 'medium', 'high', 'critical');
CREATE TYPE incident_status_t AS ENUM ('detected', 'acknowledged', 'contained', 'recovered', 'closed');
CREATE TYPE exposure_t        AS ENUM ('unknown', 'none', 'suspected', 'confirmed');
CREATE TYPE report_kind_t     AS ENUM ('initial', 'progress', 'final', 'correction');
CREATE TYPE tier_t            AS ENUM ('T1', 'T2', 'T3');
CREATE TYPE reversibility_t   AS ENUM ('R1', 'R2', 'R3');
CREATE TYPE decision_t        AS ENUM ('pending', 'approved', 'rejected', 'expired');
CREATE TYPE decision_mode_t   AS ENUM ('human', 'auto_on_timeout', 'auto_policy');
CREATE TYPE action_state_t    AS ENUM ('requested', 'approved', 'rejected', 'applied', 'failed', 'rolled_back');
CREATE TYPE log_category_t    AS ENUM ('security', 'auth', 'access', 'system', 'application');
CREATE TYPE log_level_t       AS ENUM ('debug', 'info', 'warn', 'error', 'critical');
CREATE TYPE log_outcome_t     AS ENUM ('success', 'failure', 'unknown');
"""

TABLES = """
-- 사건 1건. 탐지 사실(누가 어떤 룰로 언제 무엇을 탐지했나)은 고치지 않고 상태와 경과만 UPDATE 한다
CREATE TABLE incident (
  id                 text PRIMARY KEY,                           -- INC-YYYYMMDD-NN
  rule_id            text NOT NULL,                              -- 차단 정책 룰 ID
  severity           severity_t NOT NULL,
  status             incident_status_t NOT NULL DEFAULT 'detected',
  project_id         bigint,                                     -- SERVICE mms_projects.id (DB가 달라 FK 없음)
  owner_id           bigint,                                     -- 담당자. SERVICE users.id
  detected_at        timestamptz NOT NULL,
  acknowledged_at    timestamptz,                                -- 담당자 인지
  contained_at       timestamptz,                                -- 격리 완료
  recovered_at       timestamptz,
  closed_at          timestamptz,
  detection_event_id uuid NOT NULL,                              -- audit_log.event_id 연결
  detection_meta     jsonb NOT NULL DEFAULT '{}',                -- 룰별 탐지값
  summary            text,                                       -- 사람이 쓴 한 줄 요약
  service_impact     text,
  data_exposure      exposure_t NOT NULL DEFAULT 'unknown',
  affected_subjects  int,                                        -- 영향 대상자 수
  notify_required    boolean,                                    -- NULL = 검토 중
  current_seq        int NOT NULL DEFAULT 0,                     -- 최신 보고 차수
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT incident_id_format CHECK (id ~ '^INC-[0-9]{8}-[0-9]{2,}$')
);
CREATE INDEX ON incident (status) WHERE status <> 'closed';
CREATE INDEX ON incident (detected_at);

-- 보고 차수. 최초, 경과, 최종, 정정 보고를 고치지 않고 쌓는다. hash, prev_hash로 차수끼리 체인을 만든다
CREATE TABLE incident_report (
  id                  bigserial PRIMARY KEY,
  incident_id         text NOT NULL REFERENCES incident(id),
  seq                 int NOT NULL,                              -- 1, 2, 3 ...
  kind                report_kind_t NOT NULL,
  supersedes_seq      int,                                       -- 정정 대상 차수
  status_at_time      incident_status_t NOT NULL,                -- 작성 시점 상태
  body                jsonb NOT NULL,                            -- 사람이 쓴 내용
  auto_fields         jsonb NOT NULL DEFAULT '{}',               -- 자동 수집값 스냅샷
  author_id           bigint NOT NULL,                           -- SERVICE users.id
  created_at          timestamptz NOT NULL DEFAULT now(),
  delivered_at        timestamptz,
  delivery_channel    text,                                      -- slack / email
  recipient_group_ref text,                                      -- 참조 토큰
  prev_hash           char(64),                                  -- 직전 차수 해시
  hash                char(64) NOT NULL,
  UNIQUE (incident_id, seq),
  FOREIGN KEY (incident_id, supersedes_seq) REFERENCES incident_report (incident_id, seq),
  CONSTRAINT incident_report_correction CHECK ((kind = 'correction') = (supersedes_seq IS NOT NULL)),
  CONSTRAINT incident_report_supersedes_earlier CHECK (supersedes_seq IS NULL OR supersedes_seq < seq)
);

-- 조치 승인. 요청 내용은 고치지 않고 결정과 실행 컬럼만 UPDATE 한다
CREATE TABLE action_request (
  id                 text PRIMARY KEY,                           -- REQ-YYYYMMDD-NN
  incident_id        text NOT NULL REFERENCES incident(id),
  action_type        text NOT NULL,                              -- 사전 등록 코드만
  tier               tier_t NOT NULL,                            -- T1 / T2 / T3
  reversibility      reversibility_t NOT NULL,                   -- R1 / R2 / R3
  rollback_window_s  int,                                        -- 실행 후 되돌릴 수 있는 기간
  hold_window_s      int,                                        -- 실행 전 유예(T3)
  target             jsonb NOT NULL,                             -- 조치 대상
  reason             text NOT NULL,
  checklist          jsonb,                                      -- T3 체크리스트 결과
  requester_id       bigint,                                     -- NULL = 시스템 자동 조치
  reauth_at          timestamptz,                                -- 재인증 시각
  requested_at       timestamptz NOT NULL DEFAULT now(),
  decision           decision_t NOT NULL DEFAULT 'pending',
  decision_mode      decision_mode_t,                            -- human / auto_on_timeout / auto_policy
  decided_by         bigint,
  decided_at         timestamptz,
  second_decided_by  bigint,                                     -- T3 2인 승인
  second_decided_at  timestamptz,
  before_state       jsonb,                                      -- 변경형 조치의 이전 값
  rollback_plan      jsonb,                                      -- 되돌리는 순서
  state              action_state_t NOT NULL DEFAULT 'requested',
  executed_at        timestamptz,
  rollback_deadline  timestamptz,
  rolled_back_by     text REFERENCES action_request(id),         -- 이 조치를 되돌린 조치
  reason_code        text,
  CONSTRAINT action_request_id_format CHECK (id ~ '^REQ-[0-9]{8}-[0-9]{2,}$'),
  CONSTRAINT action_request_no_self_approval CHECK (requester_id <> decided_by),
  CONSTRAINT action_request_second_differs CHECK (second_decided_by <> decided_by AND second_decided_by <> requester_id),
  CONSTRAINT action_request_executed_needs_approval CHECK (state IN ('requested', 'approved', 'rejected') OR decision = 'approved'),
  CONSTRAINT action_request_t3_two_approvers CHECK (tier <> 'T3' OR state IN ('requested', 'approved', 'rejected') OR second_decided_by IS NOT NULL)
);
CREATE INDEX ON action_request (incident_id);
CREATE INDEX ON action_request (decision) WHERE decision = 'pending';

-- 감사 이벤트. INSERT 만. occurred_at 기준 월 파티션
CREATE TABLE audit_log (
  seq           bigserial,                                       -- 해시 체인 순서
  event_id      uuid NOT NULL,
  occurred_at   timestamptz NOT NULL,                            -- 파티션 키
  event_name    text NOT NULL,
  category      log_category_t NOT NULL,                         -- 사건 5종은 전부 security
  level         log_level_t NOT NULL,
  outcome       log_outcome_t NOT NULL,
  rule_id       text,                                            -- 탐지 이벤트일 때
  incident_id   text REFERENCES incident(id),
  actor_ref     text,                                            -- payload에서 끌어올린 조회용 참조 토큰
  ip_ref        text,
  session_ref   text,
  resource_ref  text,
  resource_type text,
  asn           int,                                             -- 평문. 개인정보 아님
  payload       jsonb NOT NULL,                                  -- 로그 스키마 전체
  prev_hash     char(64),
  hash          char(64) NOT NULL,
  PRIMARY KEY (seq, occurred_at),
  UNIQUE (event_id, occurred_at),
  CONSTRAINT audit_log_category_matches CHECK (payload->>'category' = category::text),
  CONSTRAINT audit_log_event_name_matches CHECK (payload->>'event_name' = event_name)
) PARTITION BY RANGE (occurred_at);
CREATE INDEX ON audit_log (event_id);
CREATE INDEX ON audit_log (incident_id) WHERE incident_id IS NOT NULL;
CREATE INDEX ON audit_log (rule_id, occurred_at) WHERE rule_id IS NOT NULL;
-- 파티션이 없는 달의 이벤트도 잃지 않도록 기본 파티션을 둔다. 월 파티션은 audit_log_ensure_partition으로 미리 만든다
CREATE TABLE audit_log_default PARTITION OF audit_log DEFAULT;

-- 로그에 남기는 토큰(ip_tok_… 등)과 원문 값의 대응표. 전용 DB 역할만 읽는다. 원문은 AES-256-GCM 암호문으로만, 조회는 HMAC 지문으로만 한다
CREATE SCHEMA vault;
CREATE TABLE vault.token_vault (
  token        text PRIMARY KEY,                                 -- ip_tok_… 난수 43자
  value_type   text NOT NULL,                                    -- ip / user / session / resource / location
  lookup_hmac  bytea NOT NULL,                                   -- 원문 조회용 지문
  ciphertext   bytea NOT NULL,                                   -- AES-256-GCM
  key_version  int NOT NULL,                                     -- 키 회전 병행용
  tenant_id    text NOT NULL,
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at  timestamptz NOT NULL DEFAULT now(),
  purged_at    timestamptz,                                      -- 2단계 파기 1단계
  UNIQUE (tenant_id, value_type, lookup_hmac, key_version),
  CONSTRAINT token_vault_value_type CHECK (value_type IN ('ip', 'user', 'session', 'resource', 'location'))
);
REVOKE ALL ON SCHEMA vault FROM PUBLIC;
"""

GUARDS = """
-- 월 파티션 만들기. 다시 불러도 된다. 예: SELECT audit_log_ensure_partition(date '2026-12-01');
CREATE FUNCTION audit_log_ensure_partition(month date) RETURNS text LANGUAGE plpgsql AS $$
DECLARE
  start_at date := date_trunc('month', month)::date;
  name text := format('audit_log_%s', to_char(start_at, 'YYYY_MM'));
BEGIN
  EXECUTE format('CREATE TABLE IF NOT EXISTS %I PARTITION OF audit_log FOR VALUES FROM (%L) TO (%L)',
                 name, start_at, (start_at + interval '1 month')::date);
  -- 문장 트리거는 파티션에 복제되지 않는다. 파티션을 직접 TRUNCATE 하지 못하게 파티션마다 건다
  EXECUTE format('CREATE OR REPLACE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON %I FOR EACH STATEMENT EXECUTE FUNCTION reject_change()', name);
  RETURN name;
END $$;

-- INSERT 만 허용하는 표(incident_report, audit_log)
CREATE FUNCTION reject_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% is append-only (% rejected)', TG_TABLE_NAME, TG_OP USING ERRCODE = 'insufficient_privilege';
END $$;

-- 트리거 인자로 준 컬럼만 바뀌었는지 본다. 나머지 컬럼이 하나라도 바뀌면 막는다. DELETE도 막는다
CREATE FUNCTION allow_only_columns() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION '% rows cannot be deleted', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF (to_jsonb(NEW) - TG_ARGV) IS DISTINCT FROM (to_jsonb(OLD) - TG_ARGV) THEN
    RAISE EXCEPTION '% allows updates only to %', TG_TABLE_NAME, TG_ARGV USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END $$;

-- 트리거 인자로 준 컬럼은 한 번 값이 들어가면 바꾸지 못한다. 누가 언제 승인했는지를 덮어쓰지 못하게 한다
CREATE FUNCTION freeze_once_set() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE col text;
BEGIN
  FOREACH col IN ARRAY TG_ARGV LOOP
    IF to_jsonb(OLD)->col <> 'null' AND (to_jsonb(NEW)->col) IS DISTINCT FROM (to_jsonb(OLD)->col) THEN
      RAISE EXCEPTION '%.% is already set', TG_TABLE_NAME, col USING ERRCODE = 'insufficient_privilege';
    END IF;
  END LOOP;
  IF TG_TABLE_NAME = 'action_request' AND OLD.decision <> 'pending' AND NEW.decision IS DISTINCT FROM OLD.decision THEN
    RAISE EXCEPTION 'action_request.decision is already %', OLD.decision USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END $$;

CREATE FUNCTION touch_updated_at() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END $$;

CREATE TRIGGER incident_report_append_only BEFORE UPDATE OR DELETE ON incident_report
  FOR EACH ROW EXECUTE FUNCTION reject_change();
CREATE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION reject_change();
-- TRUNCATE는 행 트리거로 막히지 않는다. 문장 트리거로 막는다
CREATE TRIGGER incident_report_no_truncate BEFORE TRUNCATE ON incident_report
  FOR EACH STATEMENT EXECUTE FUNCTION reject_change();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION reject_change();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log_default
  FOR EACH STATEMENT EXECUTE FUNCTION reject_change();

-- incident: 탐지 사실(id, rule_id, project_id, detected_at, detection_event_id, detection_meta, created_at)은 고정
CREATE TRIGGER incident_status_only BEFORE UPDATE OR DELETE ON incident
  FOR EACH ROW EXECUTE FUNCTION allow_only_columns(
    'severity', 'status', 'owner_id', 'acknowledged_at', 'contained_at', 'recovered_at', 'closed_at',
    'summary', 'service_impact', 'data_exposure', 'affected_subjects', 'notify_required', 'current_seq', 'updated_at');
CREATE TRIGGER incident_touch BEFORE UPDATE ON incident
  FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- action_request: 요청 내용(대상, 사유, 티어, 되돌리기 계획, 요청자)은 고정
CREATE TRIGGER action_request_decision_only BEFORE UPDATE OR DELETE ON action_request
  FOR EACH ROW EXECUTE FUNCTION allow_only_columns(
    'reauth_at', 'decision', 'decision_mode', 'decided_by', 'decided_at', 'second_decided_by', 'second_decided_at',
    'before_state', 'state', 'executed_at', 'rollback_deadline', 'rolled_back_by', 'reason_code');
CREATE TRIGGER action_request_set_once BEFORE UPDATE ON action_request
  FOR EACH ROW EXECUTE FUNCTION freeze_once_set(
    'decision_mode', 'decided_by', 'decided_at', 'second_decided_by', 'second_decided_at', 'executed_at');

SELECT audit_log_ensure_partition(date_trunc('month', now())::date);
SELECT audit_log_ensure_partition((date_trunc('month', now()) + interval '1 month')::date);
"""


def upgrade() -> None:
    op.execute(ENUMS)
    op.execute(TABLES)
    op.execute(GUARDS)


def downgrade() -> None:
    op.execute("""
DROP SCHEMA vault CASCADE;
DROP TABLE audit_log, action_request, incident_report, incident CASCADE;
DROP FUNCTION audit_log_ensure_partition(date), reject_change(), allow_only_columns(), freeze_once_set(), touch_updated_at();
DROP TYPE severity_t, incident_status_t, exposure_t, report_kind_t, tier_t, reversibility_t, decision_t,
          decision_mode_t, action_state_t, log_category_t, log_level_t, log_outcome_t;
""")
