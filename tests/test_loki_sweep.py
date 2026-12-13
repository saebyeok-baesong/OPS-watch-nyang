"""저장하지 못한 이벤트를 Loki 에서 다시 읽어 넣는다."""
import json
import threading
from datetime import datetime, timedelta, timezone

import pytest

from app.loki_sweep import CHUNK, OVERLAP, RETENTION, LokiSweep
from app.sources.loki import LokiError, to_ns
from tests import fakes
from tests.test_events import lines
from tests.test_ingest import event, history  # noqa: F401 - event 는 fixture
from tests.test_pipeline import drain, evidence, post as post_alert  # noqa: F401 - evidence 는 fixture
from tests.test_records import flaky

NOW = datetime(2026, 12, 13, 12, tzinfo=timezone.utc)


class Clock:
    def __init__(self, now: datetime):
        self.now = now

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def store():
    return fakes.LokiLog()


@pytest.fixture
def clock():
    return Clock(NOW)


@pytest.fixture
def sweep(system, store, clock) -> LokiSweep:
    return LokiSweep(store.client, system.worker.api, system.redis, clock)


def ago(**kwargs) -> int:
    return to_ns(NOW - timedelta(**kwargs))


def test_outage_of_the_api_leaves_the_same_timeline_after_a_sweep(evidence, webhook, capsys, store):  # noqa: F811
    post_alert(evidence, webhook, 0)
    line = flaky(evidence.worker)
    line.refuse = lambda m, p: p == "/api/v1/events"
    drain(evidence)
    line.refuse = lambda m, p: False
    assert len(history(evidence)) == 3, "api 가 남긴 것만 있다"

    logged = lines(capsys)
    for ev in logged:
        store.add(to_ns(datetime.now(timezone.utc)), ev["service"].removeprefix("watchnyang-ops-"), json.dumps(ev))
    assert LokiSweep(store.client, evidence.worker.api, evidence.redis).sweep() == 6
    assert [r["detail_body"] for r in history(evidence)] == sorted(logged, key=lambda e: e["timestamp"])


def test_two_workers_and_repeated_sweeps_store_once(system, sweep, store, clock, event):  # noqa: F811
    store.add(ago(minutes=5), "worker", json.dumps(event()))
    other = LokiSweep(store.client, system.worker.api, system.redis, clock)
    assert (sweep.sweep(), other.sweep(), sweep.sweep()) == (1, 0, 0)


def test_first_sweep_reads_the_retention_then_only_the_overlap(sweep, store, clock):
    sweep.sweep()
    assert store.ranges[0][0] == to_ns(NOW - RETENTION) and len(store.ranges) == RETENTION / CHUNK
    store.ranges.clear()
    clock.now += timedelta(minutes=1)
    sweep.sweep()
    assert store.ranges == [(to_ns(NOW - OVERLAP), to_ns(clock.now))]


@pytest.mark.parametrize("broken", ["loki", "api"])
def test_after_a_failure_the_next_sweep_starts_from_the_last_success(system, sweep, store, clock, event, broken):  # noqa: F811
    sweep.sweep()
    line = flaky(system.worker)
    store.add(ago(minutes=-10), "worker", json.dumps(event()))
    store.fail, line.refuse = broken == "loki", lambda m, p: broken == "api"
    for _ in range(3):
        clock.now += timedelta(hours=2)
        with pytest.raises(Exception, match="storage|500|refused|ConnectError"):
            sweep.sweep()
    assert history(system) == []

    store.fail, line.refuse = False, lambda m, p: False
    assert sweep.sweep() == 1


def test_a_failed_lookup_is_not_an_empty_one(store):
    store.fail = True
    for call in (lambda: list(store.client.pages("{}", NOW - CHUNK, NOW)), lambda: store.client.count("{}", NOW, NOW),
                 lambda: store.client.pod_tail("ns", "pod", NOW, NOW)):
        with pytest.raises(LokiError):
            call()


def test_more_lines_than_one_page_are_all_read(store, monkeypatch):
    monkeypatch.setattr("app.sources.loki.PAGE", 3)
    for i in range(10):
        store.add(ago(minutes=30) + i // 2, "worker", f"line{i}")  # 두 줄씩 같은 시각
    read = [line.text for page in store.client.pages("{}", NOW - CHUNK, NOW) for line in page]
    assert set(read) == {f"line{i}" for i in range(10)}


def test_a_full_page_at_one_instant_does_not_loop(store, monkeypatch):
    monkeypatch.setattr("app.sources.loki.PAGE", 2)
    for i in range(2):
        store.add(ago(minutes=30), "worker", f"line{i}")
    store.add(ago(minutes=20), "worker", "last")
    read = [line.text for page in store.client.pages("{}", NOW - CHUNK, NOW) for line in page]
    assert "last" in read


def test_bad_lines_do_not_block_the_good_ones(system, sweep, store, event):  # noqa: F811
    good, wrong, forged = event(), event(level="LOUD"), event(service="watchnyang-ops-api")
    for i, text in enumerate([json.dumps(wrong), "not json", "[1]", json.dumps(good), json.dumps(forged)]):
        store.add(ago(minutes=5) + i, "worker", text)
    assert sweep.sweep() == 1
    assert [r["detail_body"]["event_id"] for r in history(system)] == [good["event_id"]]
    assert 'reason="service: origin",service="watchnyang-ops-worker"} 1.0' in system.api.metrics.render().decode()


def test_age_is_reported_by_the_api(system, sweep, store, clock):
    def age() -> float | None:
        found = [x for x in system.api.metrics.render().decode().splitlines() if x.startswith("loki_sweep_age_seconds ")]
        return float(found[0].split()[1]) if found else None

    assert age() is None
    clock.now = datetime.now(timezone.utc) - timedelta(minutes=6)
    sweep.sweep()
    assert 360 <= age() < 370
    store.fail = True
    with pytest.raises(LokiError):
        sweep.sweep()
    assert age() >= 360, "실패하면 줄지 않는다"


def test_the_thread_survives_failures(sweep, store, monkeypatch):
    monkeypatch.setattr("app.loki_sweep.EVERY_SEC", 0.01)
    store.fail, stop = True, threading.Event()
    t = threading.Thread(target=sweep.run, args=(stop,))
    t.start()
    store.fail = False
    while sweep.swept_until is None and t.is_alive():
        stop.wait(0.01)
    stop.set()
    t.join(5)
    assert sweep.swept_until == NOW
