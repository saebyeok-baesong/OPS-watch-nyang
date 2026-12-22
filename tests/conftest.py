"""테스트는 로컬 PostgreSQL(docker compose up -d postgres)만 쓴다. Redis, LLM, GitHub, Discord는 가짜다."""
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psycopg
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator
from psycopg.conninfo import conninfo_to_dict, make_conninfo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

from app.config import Settings  # noqa: E402
from app.api_client import OpsApi  # noqa: E402
from app.container import ApiContainer, ApprovalsContainer, WorkerContainer  # noqa: E402
from app.db import TABLES, connect, make_pool, migrate_all  # noqa: E402
from app.llm.fake import demo_responder, fake_model_factory  # noqa: E402
from app.main import create_app  # noqa: E402
from tests.fakes import FakeDiscord, FakeGitHub, image, images_yaml  # noqa: E402

DATABASE = os.environ.get("TEST_DATABASE_URL", "postgresql://ops:ops@localhost:55432/ops_test")
TOKEN = {"Authorization": "Bearer am-token"}
SECURITY_TOKEN = {"Authorization": "Bearer sec-token"}
WORKER_TOKEN = {"Authorization": "Bearer worker-token"}
APPROVALS_TOKEN = {"Authorization": "Bearer approvals-token"}
FULLSTACK_TOKEN = {"Authorization": "Bearer fullstack-token"}
MAEMUSAE_TOKEN = {"Authorization": "Bearer maemusae-token"}
EXTERNAL_TOKEN = {"Authorization": "Bearer external-token"}
INFRA_ROLE = "R-INFRA"
FIXTURE = ROOT / "tests" / "fixtures" / "alertmanager-webhook.json"
# 픽스처 알림(api 예외)이 05:12:30에 시작됐다. api는 그 4분 전에 배포됐다
DEPLOYED_AT = datetime(2026, 11, 24, 5, 8, tzinfo=timezone.utc)


COMMON_EVENT = Draft202012Validator(json.loads((ROOT / "app/common-event-1.0.schema.json").read_text()))


def format_errors(payload: dict) -> list[str]:
    return [f"{'.'.join(map(str, e.absolute_path))}: {e.message}" for e in COMMON_EVENT.iter_errors(payload)]


def settings(**overrides) -> Settings:
    return Settings(
        _env_file=None, alertmanager_token="am-token", security_report_token="sec-token", worker_token="worker-token", approvals_token="approvals-token",
        fullstack_token="fullstack-token",
        maemusae_token="maemusae-token",
        external_token="external-token",
        redis_url="fakeredis://", database_url=DATABASE,
        embedding_provider="hash", light_model="fake:light", heavy_model="fake:heavy",
        model_prices={"fake:light": [1.0, 2.0], "fake:heavy": [10.0, 30.0]},
        discord_incident_channel_id="C-INC", discord_security_channel_id="C-SEC", discord_approver_role_ids=[INFRA_ROLE],
        **overrides,
    )


@pytest.fixture(scope="session")
def database() -> None:
    name = conninfo_to_dict(DATABASE)["dbname"]
    with psycopg.connect(make_conninfo(DATABASE, dbname="postgres"), autocommit=True) as conn:
        if not conn.execute("SELECT 1 FROM pg_database WHERE datname = %s", (name,)).fetchone():
            conn.execute(f'CREATE DATABASE "{name}"')
    with psycopg.connect(DATABASE) as conn:
        conn.execute((ROOT / "deploy/local/init.sql").read_text())
    migrate_all(settings())


def truncate() -> None:
    """버전 기록을 뺀 모든 테이블을 비운다."""
    tables = [f"{schema}.{t}" for schema, names in TABLES.items() for t in names
              if t not in ("alembic_version", "checkpoint_migrations")]
    with connect(settings()) as conn:
        conn.execute(f"TRUNCATE {', '.join(tables)} RESTART IDENTITY CASCADE")


@pytest.fixture(scope="session")
def private_key() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


@pytest.fixture
def llm_calls() -> list:
    return []


@pytest.fixture
def github() -> FakeGitHub:
    """main의 images.yaml 이력: 어제 web, api 첫 배포 -> 픽스처 장애 4분 전에 api 새 이미지."""
    gh = FakeGitHub()
    yesterday = DEPLOYED_AT - timedelta(days=1)
    gh.commit("main", images_yaml(web=image("web", "w1"), api=image("api", "a1")), "chore: 첫 배포", yesterday)
    gh.commit("main", images_yaml(web=image("web", "w1"), api=image("api", "a2")), "deploy(api): a2 (#7)", DEPLOYED_AT)
    return gh


class System:
    """통합 API, worker, 승인 봇. 운영과 같은 DB 계정과 토큰을 쓰고 셋 사이는 HTTP 로만 오간다.
    Redis, Discord, GitHub 은 셋이 같은 가짜를 쓴다. db 는 테스트가 결과를 볼 때 쓰는 소유자 연결이다."""

    def __init__(self, model_factory):
        self.settings = settings()
        self.api, self.worker, self.approvals = ApiContainer(self.settings), WorkerContainer(self.settings, model_factory), \
            ApprovalsContainer(self.settings)
        self.db = make_pool(self.settings)
        for c, role in ((self.api, "ingest_app"), (self.worker, "worker_app")):
            c.__dict__["db"] = make_pool(self.settings.model_copy(
                update={"database_url": make_conninfo(DATABASE, user=role, password="ops")}))
        self._clients = []
        for c, headers in ((self.worker, WORKER_TOKEN), (self.approvals, APPROVALS_TOKEN)):
            http = TestClient(create_app(self.api), headers=headers, raise_server_exceptions=False)
            self._clients.append(http.__enter__())
            c.__dict__["api"] = OpsApi(http, sleep=lambda _sec: None)
        self.use(redis=self.api.redis)

    def use(self, **parts) -> None:
        """셋 모두의 구성 요소를 바꾼다."""
        for c in (self.api, self.worker, self.approvals):
            c.__dict__.update(parts)
        self.__dict__.update(parts)

    def reset(self, *names: str) -> None:
        """설정을 바꾼 뒤 worker 의 구성 요소를 다시 만들게 한다."""
        for name in names:
            self.worker.__dict__.pop(name, None)

    def close(self) -> None:
        for http in self._clients:
            http.__exit__()
        for pool in (self.db, self.api.db, self.worker.db):
            pool.close()


@pytest.fixture
def system(database, llm_calls, github, private_key) -> System:
    truncate()
    c = System(fake_model_factory(demo_responder, llm_calls))
    c.use(discord=FakeDiscord(), infra=github.repo(private_key), loki=None)
    yield c
    with c.db.connection() as conn:
        rows = conn.execute("SELECT detail_body FROM inf_incident_history").fetchall()
    c.close()
    assert [e for r in rows for e in format_errors(r["detail_body"])] == [], "히스토리의 모든 이벤트가 공통 형식이다"


@pytest.fixture
def webhook() -> dict:
    return json.loads(FIXTURE.read_text())
