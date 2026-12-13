"""Alembic 실행 환경. 연결은 app.db.migrate 가 attributes 로 넘긴다. 이 스키마가 search_path 의 처음이다."""
from alembic import context
from sqlalchemy import create_engine
from sqlalchemy.pool import NullPool

# NullPool: 끝난 연결을 남기지 않는다. 소유자 계정의 연결 상한이 2 다
with create_engine("postgresql+psycopg://", creator=context.config.attributes["connect"], poolclass=NullPool).connect() as conn:
    context.configure(connection=conn)
    with context.begin_transaction():
        context.run_migrations()
