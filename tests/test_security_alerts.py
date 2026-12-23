"""실시간 보안 사건 룰 확장(v3) · Discord 카드 · 워커 알림 발송 단위 테스트."""
import copy
import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.discord import cards
from app.infra import make_redis
from app.main import create_app
from app.security.alerts import SecurityIncidentNotifier
from app.security.incidents import detect

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_SEC = json.loads((ROOT / "tests/fixtures/security-event.json").read_text())


def _event(event_name: str = "auth.login_failed", *, rule_id: str | None = "A-01", **sec_overrides) -> dict:
    e = copy.deepcopy(SAMPLE_SEC)
    e["event_name"] = event_name
    e["service"] = "external"
    e["security"].update({"rule_id": rule_id, **sec_overrides})
    return e


def test_detect_preserves_existing_rules_and_supports_v3_rules():
    # 기존 A-01 / A-03 동작 보존
    assert detect(_event("auth.login_failed", rule_id="A-01", failed_count=5, lock_threshold=5)).severity == "P4"
    assert detect(_event("auth.login_failed", rule_id="A-01", failed_count=3, lock_threshold=5)) is None
    assert detect(_event("auth.login_failed", rule_id=None, failed_count=5, lock_threshold=5)) is None
    assert detect(_event("auth.refresh_reused", rule_id="A-03", failed_count=None, lock_threshold=None, revoked_count=3)).severity == "P2"

    # 신규 WatchNyang v3 룰셋 매칭 및 심각도
    expected = {
        "AUTH-01": ("auth.login_failed", "P2"),
        "ACC-01": ("access.role_changed", "P1"),
        "ACC-02": ("access.role_changed", "P2"),
        "ACC-03": ("access.after_hours_detected", "P2"),
        "ACC-04": ("access.after_hours_detected", "P3"),
        "ACC-05": ("access.denied", "P4"),
        "LLM-01": ("llm.injection_detected", "P2"),
        "LLM-02": ("llm.injection_detected", "P3"),
        "LLM-03": ("llm.output_blocked", "P1"),
        "LLM-04": ("llm.pii_detected", "P3"),
        "LLM-05": ("llm.dos_detected", "P3"),
        "RPT-01": ("report.delivery_blocked", "P1"),
        "RPT-02": ("report.delivery_blocked", "P2"),
    }
    for rule_id, (ev_name, severity) in expected.items():
        matched = detect(_event(ev_name, rule_id=rule_id, failed_count=None, lock_threshold=None))
        assert matched is not None and matched.rule_id == rule_id and matched.severity == severity


def test_security_incident_card_respects_discord_limits_and_colors():
    huge = "가" * 5000
    inc = {
        "incident_id": "SEC-20261222-001",
        "service": "external",
        "title": f"비인가 권한 상승 성공 {huge}",
        "rule_id": "ACC-01",
        "rule_name": "비인가 권한 상승 성공",
        "severity": "P1",
        "block_scope": "ACCOUNT",
        "response_level": "L5",
        "detected_at": datetime(2026, 12, 22, 2, 0, tzinfo=timezone.utc),
        "notify_sla_minutes": 30,
        "auto_action_summary": huge,
        "detail_body": {"event": _event("access.role_changed", rule_id="ACC-01")},
    }
    msg = cards.security_incident_card(inc)
    [embed] = msg["embeds"]
    assert embed["color"] == 0xE74C3C
    assert msg["allowed_mentions"] == {"parse": []}
    assert len(msg["content"]) <= 200
    assert len(embed["title"]) <= 256
    assert len(embed["description"]) <= 4096
    assert all(len(f["value"]) <= 1024 and len(f["name"]) <= 256 for f in embed["fields"])
    assert sum(len(f["value"]) + len(f["name"]) for f in embed["fields"]) + len(embed["title"]) + len(embed["description"]) <= 6000


class _MemorySecStore:
    def __init__(self, rows: list[dict]):
        self.rows = rows
        self.notified: dict[str, datetime] = {}

    def unnotified(self, severities=("P1", "P2"), limit: int = 20) -> list[dict]:
        return [r for r in self.rows if r["incident_id"] not in self.notified and r["severity"] in severities][:limit]

    def mark_notified(self, incident_id: str, notified_at: datetime | None = None) -> bool:
        if not any(r["incident_id"] == incident_id for r in self.rows):
            return False
        self.notified.setdefault(incident_id, notified_at or datetime.now(timezone.utc))
        return True


def _redis():
    return make_redis("fakeredis://")


class _StubDiscord:
    def __init__(self, *, enabled: bool = True, fail: bool = False):
        self.enabled = enabled
        self.fail = fail
        self.posts: list[tuple[str, dict]] = []

    def post(self, channel_id: str, message: dict, reply_to: str | None = None) -> str:
        if not self.enabled or self.fail:
            return ""
        self.posts.append((channel_id, message))
        return f"msg-{len(self.posts)}"


def test_notifier_posts_p1_p2_once_and_retries_when_discord_fails():
    now = datetime(2026, 12, 22, 3, 0, tzinfo=timezone.utc)
    store = _MemorySecStore([
        {"incident_id": "SEC-20261222-001", "service": "external", "title": "권한 상승", "rule_id": "ACC-01",
         "severity": "P1", "block_scope": "ACCOUNT", "response_level": "L5", "detected_at": now,
         "notify_sla_minutes": 30, "auto_action_summary": "세션 폐기", "detail_body": {}},
        {"incident_id": "SEC-20261222-002", "service": "external", "title": "인젝션 차단", "rule_id": "LLM-02",
         "severity": "P3", "block_scope": "JOB", "response_level": "L3", "detected_at": now,
         "notify_sla_minutes": 1440, "auto_action_summary": "차단 유지", "detail_body": {}},
    ])
    discord = _StubDiscord(enabled=True, fail=True)
    notifier = SecurityIncidentNotifier(store, discord, _redis(), "C-SEC", ("P1", "P2"))

    # 1) Discord 실패 시 mark_notified 하지 않아 다음 tick 에서 재시도 가능
    assert notifier.tick(now) == []
    assert store.notified == {}

    # 2) 복구 후 P1 만 1회 발송(P3 제외)
    discord.fail = False
    assert notifier.tick(now) == ["SEC-20261222-001"]
    assert len(discord.posts) == 1 and discord.posts[0][0] == "C-SEC"
    assert "ACC-01" in discord.posts[0][1]["embeds"][0]["title"]

    # 3) 재호출 시 중복 발송 없음
    assert notifier.tick(now) == []
    assert len(discord.posts) == 1


def test_notifier_marks_notified_when_discord_disabled():
    now = datetime(2026, 12, 22, 3, 0, tzinfo=timezone.utc)
    store = _MemorySecStore([
        {"incident_id": "SEC-20261222-001", "service": "external", "title": "해시 위변조", "rule_id": "RPT-01",
         "severity": "P1", "block_scope": "JOB", "response_level": "L5", "detected_at": now,
         "notify_sla_minutes": 30, "auto_action_summary": "차단", "detail_body": {}},
    ])
    notifier = SecurityIncidentNotifier(store, _StubDiscord(enabled=False), _redis(), "C-SEC", ("P1", "P2"))
    assert notifier.tick(now) == ["SEC-20261222-001"]
    assert notifier.tick(now) == []


def test_mark_notified_endpoint_allows_only_worker_token():
    now = datetime(2026, 12, 22, 3, 0, tzinfo=timezone.utc)
    store = _MemorySecStore([
        {"incident_id": "SEC-20261222-001", "service": "external", "title": "유출 차단", "rule_id": "LLM-03",
         "severity": "P1", "block_scope": "JOB", "response_level": "L5", "detected_at": now,
         "notify_sla_minutes": 30, "auto_action_summary": "차단", "detail_body": {}},
    ])
    cfg = Settings(
        _env_file=None,
        worker_token="w-tok",
        approvals_token="a-tok",
        maemusae_token="m-tok",
        external_token="e-tok",
        fullstack_token="f-tok",
    )
    fake_container = SimpleNamespace(
        settings=cfg,
        sec_incidents=store,
        forwards=lambda _sig: False,
    )
    client = TestClient(create_app(fake_container))

    for bad_token in ("", "a-tok", "m-tok", "e-tok", "f-tok"):
        headers = {"Authorization": f"Bearer {bad_token}"} if bad_token else {}
        resp = client.put("/api/v1/security/incidents/SEC-20261222-001/notified", headers=headers)
        assert resp.status_code == 401

    ok = client.put(
        "/api/v1/security/incidents/SEC-20261222-001/notified",
        headers={"Authorization": "Bearer w-tok"},
        json={"notified_at": now.isoformat()},
    )
    assert ok.status_code == 200
    assert "SEC-20261222-001" in store.notified

    missing = client.put(
        "/api/v1/security/incidents/SEC-20261222-999/notified",
        headers={"Authorization": "Bearer w-tok"},
    )
    assert missing.status_code == 404


def _p1(incident_id: str = "SEC-20261222-001") -> dict:
    return {"incident_id": incident_id, "service": "external", "title": "권한 상승", "rule_id": "ACC-01",
            "severity": "P1", "block_scope": "ACCOUNT", "response_level": "L5",
            "detected_at": datetime(2026, 12, 22, 3, 0, tzinfo=timezone.utc),
            "notify_sla_minutes": 30, "auto_action_summary": "세션 폐기", "detail_body": {}}


class _StaleSecStore(_MemorySecStore):
    """다른 worker 가 완료 기록을 남기기 전에 읽은 것처럼, 기록과 상관없이 계속 같은 사건을 돌려준다."""

    def unnotified(self, severities=("P1", "P2"), limit: int = 20) -> list[dict]:
        return [r for r in self.rows if r["severity"] in severities][:limit]


def test_two_workers_post_each_incident_once():
    now = datetime(2026, 12, 22, 3, 0, tzinfo=timezone.utc)
    store, discord, redis = _StaleSecStore([_p1()]), _StubDiscord(), _redis()
    first = SecurityIncidentNotifier(store, discord, redis, "C-SEC")
    second = SecurityIncidentNotifier(store, discord, redis, "C-SEC")

    assert first.tick(now) == ["SEC-20261222-001"]
    assert second.tick(now) == []
    assert first.tick(now) == []
    assert len(discord.posts) == 1


class _MarkFailsStore(_StaleSecStore):
    def mark_notified(self, incident_id: str, notified_at: datetime | None = None) -> bool:
        raise RuntimeError("ops-api down")


def test_posted_but_unmarked_incident_is_not_reposted_and_others_continue():
    now = datetime(2026, 12, 22, 3, 0, tzinfo=timezone.utc)
    store, discord = _MarkFailsStore([_p1("SEC-20261222-001"), _p1("SEC-20261222-002")]), _StubDiscord()
    notifier = SecurityIncidentNotifier(store, discord, _redis(), "C-SEC")

    assert notifier.tick(now) == []
    assert notifier.tick(now) == []
    assert len(discord.posts) == 2


def test_failed_post_releases_claim_for_other_worker():
    now = datetime(2026, 12, 22, 3, 0, tzinfo=timezone.utc)
    store, redis = _MemorySecStore([_p1()]), _redis()
    failing = SecurityIncidentNotifier(store, _StubDiscord(fail=True), redis, "C-SEC")
    healthy_discord = _StubDiscord()
    healthy = SecurityIncidentNotifier(store, healthy_discord, redis, "C-SEC")

    assert failing.tick(now) == []
    assert healthy.tick(now) == ["SEC-20261222-001"]
    assert len(healthy_discord.posts) == 1
