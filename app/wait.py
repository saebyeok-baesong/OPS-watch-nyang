"""Pod 시작 전 의존성 대기(init container). 앱이 DB보다 먼저 뜨면 커넥션 풀이 재시도 간격을 늘리며
한동안 회복하지 못한다. 그래서 접속이 실제로 되는 것을 확인한 뒤에 앱을 띄운다.

  python -m app.wait             PostgreSQL 접속
  python -m app.wait --schema    위에 더해 마이그레이션과 권한 주기 완료
  python -m app.wait --redis     위에 더해 Redis 접속. worker 만 쓴다. api 는 Redis 없이도 이벤트를 저장한다
"""
import sys
import time

from redis import Redis

from app.config import get_settings
from app.db import TABLES, connect

# 권한은 모든 스키마를 올린 뒤 한 트랜잭션으로 준다(app.db.migrate_all). 앱 계정이 읽을 수 있으면 끝난 것이다
SCHEMA_READY = "SELECT 1 FROM " + ", ".join(f"{schema}.alembic_version" for schema, tables in TABLES.items() if "alembic_version" in tables)


def ready(schema: bool, redis: bool) -> str | None:
    s = get_settings()
    try:
        if redis:
            Redis.from_url(s.redis_url, socket_timeout=3).ping()
        with connect(s, connect_timeout=3) as conn:
            if schema:
                conn.execute(SCHEMA_READY)
    except Exception as e:  # noqa: BLE001 - 준비되기 전에는 어떤 오류든 다시 기다린다
        return type(e).__name__
    return None


def main(timeout_sec: int = 300) -> None:
    schema, redis = "--schema" in sys.argv, "--redis" in sys.argv
    deadline = time.monotonic() + timeout_sec
    while (reason := ready(schema, redis)) and time.monotonic() < deadline:
        print(f"waiting: {reason}", flush=True)
        time.sleep(2)
    if reason:
        sys.exit(f"dependencies not ready after {timeout_sec}s: {reason}")
    print("ready", flush=True)


if __name__ == "__main__":
    main()
