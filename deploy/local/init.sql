-- 로컬과 테스트용. 운영의 INFRA terraform/sql/ops-db-roles.sql 과 같은 계정, 스키마, search_path 를 만든다
-- 다른 점: IAM 토큰 대신 비밀번호(ops)를 쓰고, 마이그레이션은 이 파일을 실행한 계정이 한다. 다시 실행해도 같다
DO $$
DECLARE r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['ingest_app', 'worker_app', 'web_app'] LOOP
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I LOGIN PASSWORD ''ops''', r);
    END IF;
  END LOOP;
  EXECUTE format('ALTER DATABASE %I SET search_path = incident, security, langgraph, public', current_database());
END $$;

CREATE SCHEMA IF NOT EXISTS incident;
CREATE SCHEMA IF NOT EXISTS security;
CREATE SCHEMA IF NOT EXISTS langgraph;
GRANT USAGE ON SCHEMA incident, security TO ingest_app, worker_app, web_app;
GRANT USAGE ON SCHEMA langgraph TO worker_app;
