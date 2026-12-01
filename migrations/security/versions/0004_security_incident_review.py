"""보안 사건 스키마 추가분. 연루 자원(incident_resource), 종결보 결재(incident_report), 조치 소명(action_request).

설계 문서 "보안 사건 스키마 추가분"을 옮겼다.
- incident_resource: 사건에 연루된 문서, 원본, 계정, 프로젝트 목록. 영향(affected), 증거(evidence), 격리(quarantined)를 구분한다.
  resource_id는 SERVICE DB의 실제 ID라 FK가 없다(s0003과 같은 이유).
- incident_report: 종결보 결재 컬럼 세 개와 자기 결재 금지 CHECK.
  s0003에서는 보고 차수를 INSERT만 허용했는데, 결재는 보고를 쓴 뒤에 하므로 결재 컬럼 세 개만 UPDATE를 허용한다.
  결재 컬럼은 hash 계산에 넣지 않는다. 결재는 한 번만 한다(s0003의 freeze_once_set).
- action_request: 임시 조치를 받은 사용자의 소명 컬럼 세 개. 소명은 한 번만 받는다.

문서에 없던 것으로 더한 제약은 다음과 같다.
- 결재는 종결보(kind = 'final')에만 하고, 결과는 approved 또는 rejected만, 세 컬럼은 함께 채운다
- 소명은 appeal_at과 appeal_body를 함께 채운다
- 격리 해제 시각은 격리(quarantined) 자원에만, 연결 시각 뒤로만 둔다. 해제 시각도 한 번만 넣는다
- incident_resource는 released_at만 UPDATE하고 DELETE하지 않는다

Revision ID: s0004
Revises: s0003
"""
from alembic import op

revision = "s0004"
down_revision = "s0003"

ACTION_REQUEST_MUTABLE = """
    'reauth_at', 'decision', 'decision_mode', 'decided_by', 'decided_at', 'second_decided_by', 'second_decided_at',
    'before_state', 'state', 'executed_at', 'rollback_deadline', 'rolled_back_by', 'reason_code'"""
ACTION_REQUEST_ONCE = """
    'decision_mode', 'decided_by', 'decided_at', 'second_decided_by', 'second_decided_at', 'executed_at'"""
APPEAL = "'appeal_at', 'appeal_by', 'appeal_body'"


def action_request_triggers(mutable: str, once: str) -> str:
    return f"""
DROP TRIGGER action_request_decision_only ON action_request;
DROP TRIGGER action_request_set_once ON action_request;
CREATE TRIGGER action_request_decision_only BEFORE UPDATE OR DELETE ON action_request
  FOR EACH ROW EXECUTE FUNCTION allow_only_columns({mutable});
CREATE TRIGGER action_request_set_once BEFORE UPDATE ON action_request
  FOR EACH ROW EXECUTE FUNCTION freeze_once_set({once});
"""


UPGRADE = """
-- s0003의 freeze_once_set은 OLD.decision을 직접 읽어서 decision 컬럼이 없는 표에 걸면
-- 'record "old" has no field "decision"'로 실패한다. jsonb로 읽게 바꾼다. action_request 동작은 같다
CREATE OR REPLACE FUNCTION freeze_once_set() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE col text;
BEGIN
  FOREACH col IN ARRAY TG_ARGV LOOP
    IF to_jsonb(OLD)->col <> 'null' AND (to_jsonb(NEW)->col) IS DISTINCT FROM (to_jsonb(OLD)->col) THEN
      RAISE EXCEPTION '%.% is already set', TG_TABLE_NAME, col USING ERRCODE = 'insufficient_privilege';
    END IF;
  END LOOP;
  IF TG_TABLE_NAME = 'action_request' AND to_jsonb(OLD)->>'decision' <> 'pending'
     AND (to_jsonb(NEW)->>'decision') IS DISTINCT FROM (to_jsonb(OLD)->>'decision') THEN
    RAISE EXCEPTION 'action_request.decision is already %', to_jsonb(OLD)->>'decision' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END $$;

CREATE TYPE resource_role_t AS ENUM ('affected', 'evidence', 'quarantined');

-- 사건에 연루된 자원. 한 자원이 한 사건에서 갖는 역할은 하나다
CREATE TABLE incident_resource (
  incident_id   text NOT NULL REFERENCES incident(id),
  resource_type text NOT NULL,                                   -- document / source / user / project
  resource_id   bigint NOT NULL,                                 -- 업무 DB(SERVICE)의 실제 ID
  role          resource_role_t NOT NULL,                        -- affected / evidence / quarantined
  linked_at     timestamptz NOT NULL DEFAULT now(),
  released_at   timestamptz,                                     -- 격리 해제 시각
  PRIMARY KEY (incident_id, resource_type, resource_id),
  CONSTRAINT incident_resource_type CHECK (resource_type IN ('document', 'source', 'user', 'project')),
  CONSTRAINT incident_resource_release_quarantine CHECK (released_at IS NULL OR role = 'quarantined'),
  CONSTRAINT incident_resource_release_after_link CHECK (released_at IS NULL OR released_at >= linked_at)
);
-- 지금 격리 중인 자원 찾기(자원 쪽에서 "이 문서가 격리됐나")
CREATE INDEX ON incident_resource (resource_type, resource_id) WHERE role = 'quarantined' AND released_at IS NULL;

CREATE TRIGGER incident_resource_release_only BEFORE UPDATE OR DELETE ON incident_resource
  FOR EACH ROW EXECUTE FUNCTION allow_only_columns('released_at');
CREATE TRIGGER incident_resource_set_once BEFORE UPDATE ON incident_resource
  FOR EACH ROW EXECUTE FUNCTION freeze_once_set('released_at');

-- 종결보 결재
ALTER TABLE incident_report
  ADD COLUMN reviewed_by   bigint,                               -- 종결보 결재자. SERVICE users.id
  ADD COLUMN reviewed_at   timestamptz,
  ADD COLUMN review_result decision_t,                           -- approved / rejected
  ADD CONSTRAINT incident_report_no_self_review CHECK (reviewed_by <> author_id),
  ADD CONSTRAINT incident_report_review_final_only CHECK (reviewed_by IS NULL OR kind = 'final'),
  ADD CONSTRAINT incident_report_review_result CHECK (review_result IS NULL OR review_result IN ('approved', 'rejected')),
  ADD CONSTRAINT incident_report_review_complete CHECK (
    (reviewed_by IS NULL AND reviewed_at IS NULL AND review_result IS NULL)
    OR (reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL AND review_result IS NOT NULL));

-- incident_report: INSERT만에서 결재 컬럼만 UPDATE로 바꾼다. DELETE, TRUNCATE는 그대로 막는다
DROP TRIGGER incident_report_append_only ON incident_report;
CREATE TRIGGER incident_report_review_only BEFORE UPDATE OR DELETE ON incident_report
  FOR EACH ROW EXECUTE FUNCTION allow_only_columns('reviewed_by', 'reviewed_at', 'review_result');
CREATE TRIGGER incident_report_set_once BEFORE UPDATE ON incident_report
  FOR EACH ROW EXECUTE FUNCTION freeze_once_set('reviewed_by', 'reviewed_at', 'review_result');

-- 조치 소명
ALTER TABLE action_request
  ADD COLUMN appeal_at   timestamptz,                            -- 사용자 소명 접수
  ADD COLUMN appeal_by   bigint,                                 -- SERVICE users.id
  ADD COLUMN appeal_body text,
  ADD CONSTRAINT action_request_appeal_complete CHECK ((appeal_at IS NULL) = (appeal_body IS NULL));
""" + action_request_triggers(f"{ACTION_REQUEST_MUTABLE},\n    {APPEAL}", f"{ACTION_REQUEST_ONCE},\n    {APPEAL}")

DOWNGRADE = action_request_triggers(ACTION_REQUEST_MUTABLE, ACTION_REQUEST_ONCE) + """
ALTER TABLE action_request
  DROP CONSTRAINT action_request_appeal_complete,
  DROP COLUMN appeal_at, DROP COLUMN appeal_by, DROP COLUMN appeal_body;

DROP TRIGGER incident_report_set_once ON incident_report;
DROP TRIGGER incident_report_review_only ON incident_report;
CREATE TRIGGER incident_report_append_only BEFORE UPDATE OR DELETE ON incident_report
  FOR EACH ROW EXECUTE FUNCTION reject_change();

ALTER TABLE incident_report
  DROP CONSTRAINT incident_report_no_self_review,
  DROP CONSTRAINT incident_report_review_final_only,
  DROP CONSTRAINT incident_report_review_result,
  DROP CONSTRAINT incident_report_review_complete,
  DROP COLUMN reviewed_by, DROP COLUMN reviewed_at, DROP COLUMN review_result;

DROP TABLE incident_resource;
DROP TYPE resource_role_t;
"""


def upgrade() -> None:
    op.execute(UPGRADE)


def downgrade() -> None:
    op.execute(DOWNGRADE)
