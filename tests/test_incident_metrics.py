"""장애의 5xx 통계. 응답은 SPEC contracts/incident-metrics.md 의 스키마를 지킨다."""
import json
import re
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator

from app import incident_metrics
from app.incident import Incident
from app.incident_metrics import MetricsSaver, save_finished
from app.main import create_app
from app.sources.prometheus import PrometheusClient
from tests.conftest import FULLSTACK_TOKEN, ROOT, TOKEN, WORKER_TOKEN

SCHEMA = Draft202012Validator(json.loads((ROOT / "tests/fixtures/incident-metrics.schema.json").read_text()))
ALERT = datetime(2026, 12, 17, 5, 10, 0, 123456, tzinfo=timezone.utc)
START = datetime(2026, 12, 17, 5, 5, tzinfo=timezone.utc)
RESOLVED = START + timedelta(minutes=17)
MINUTE = timedelta(minutes=1)


class FakePrometheus:
    """Pod 마다 1분에 한 번 찍힌 누적 카운터 (시각, 요청 수, 5xx 수). 요청한 범위의 원본 표본을 돌려준다."""

    def __init__(self):
        self.pods: list[list[tuple[datetime, int, int]]] = []
        self.down = False

    def pod(self, first: datetime, each_minute: list[tuple[int, int]], base: tuple[int, int] = (0, 0)) -> None:
        requests, errors = base
        samples = []
        for i, (r, e) in enumerate(each_minute):
            requests, errors = requests + r, errors + e
            samples.append((first + MINUTE * i, requests, errors))
        self.pods.append(samples)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            return httpx.Response(503)
        query, end = request.url.params["query"], datetime.fromtimestamp(float(request.url.params["time"]), timezone.utc)
        assert 'service="maemusae-api"' in query
        start = end - timedelta(seconds=int(re.search(r"\[(\d+)s\]", query)[1]))
        result = [{"metric": {"__name__": name}, "values": values}
                  for samples in self.pods
                  for i, name in enumerate(("service_http_requests_total", "service_http_server_errors_total"), 1)
                  if (values := [[s[0].timestamp(), str(s[i])] for s in samples if start < s[0] <= end])]
        return httpx.Response(200, json={"status": "success", "data": {"resultType": "matrix", "result": result}})


@pytest.fixture
def prometheus(system) -> FakePrometheus:
    """장애 2시간 전부터 분당 10건에 오류 없음, 장애 17분은 분당 10건 중 2건 오류. 전날은 클러스터가 꺼져 있었다."""
    fake = FakePrometheus()
    fake.pod(START - MINUTE * 119, [(10, 0)] * 120 + [(10, 2)] * 17, base=(5000, 7))
    system.api.__dict__["prometheus"] = PrometheusClient("http://prometheus", httpx.MockTransport(fake))
    return fake


def create(system, incident_id="inc1", app="api", started=ALERT, resolved=RESOLVED) -> str:
    system.api.store.create(incident_id, "fp", Incident(
        alertname="MaemusaeHighErrorRate", alert_fingerprint=incident_id, app=app, namespace="maemusae", severity="warning",
        message="m", occurred_at=started))
    if resolved:
        system.api.store.resolve_alert(incident_id, resolved)
    return incident_id


def read(system, incident_id="inc1") -> dict:
    res = TestClient(create_app(system.api), headers=FULLSTACK_TOKEN).get(f"/api/v1/incidents/{incident_id}/metrics")
    assert res.status_code == 200, res.text
    body = res.json()
    assert [e.message for e in SCHEMA.iter_errors(body)] == []
    return body


def counts(window: dict) -> tuple:
    return window["requests"], window["server_errors"], window["error_rate"]


def test_incident_is_compared_with_the_hour_before_and_the_day_before(system, prometheus):
    create(system)
    http = read(system)["http"]
    assert (http["incident"]["start"], http["incident"]["end"]) == ("2026-12-17T05:05:00.000Z", "2026-12-17T05:22:00.000Z")
    assert (http["before"]["start"], http["before"]["end"]) == ("2026-12-17T04:05:00.000Z", "2026-12-17T05:05:00.000Z")
    assert (http["previous_day"]["start"], http["previous_day"]["end"]) == ("2026-12-16T05:05:00.000Z", "2026-12-16T05:22:00.000Z")
    assert counts(http["incident"]) == (170, 34, 0.2)
    assert counts(http["before"]) == (600, 0, 0.0)
    assert counts(http["previous_day"]) == (None, None, None), "데이터 없음은 0% 가 아니다"


def test_series_runs_without_gaps_and_the_last_step_is_short(system, prometheus):
    create(system)
    series = read(system)["http"]["series"]
    assert series[0]["start"] == "2026-12-17T04:05:00.000Z" and series[-1]["end"] == "2026-12-17T05:22:00.000Z"
    assert all(a["end"] == b["start"] for a, b in zip(series, series[1:]))
    assert [counts(w) for w in series] == [(50, 0, 0.0)] * 12 + [(50, 10, 0.2)] * 3 + [(20, 4, 0.2)]


def test_no_requests_differs_from_no_data(system, prometheus):
    prometheus.pods = []
    prometheus.pod(START, [(0, 0)] * 18, base=(300, 5))
    create(system)
    http = read(system)["http"]
    assert counts(http["incident"]) == (0, 0, None)
    assert counts(http["series"][0]) == (None, None, None)


def test_a_burst_is_counted_once_wherever_it_falls(system, prometheus):
    """5분 칸의 경계 어디에 걸려도 빠지거나 부풀지 않는다."""
    create(system)
    for minute in range(1, 18):
        prometheus.pods = []
        prometheus.pod(START - MINUTE * 70, [(13, 4) if i == 70 + minute else (0, 0) for i in range(88)])
        http = read(system)["http"]
        assert counts(http["incident"])[:2] == (13, 4), minute
        assert sum(w["requests"] or 0 for w in http["series"]) == 13, minute


def test_api_restart_during_the_incident_keeps_counting(system, prometheus):
    """새 Pod 의 카운터는 0 부터 세고, 같은 카운터가 줄면 다시 0 부터 센 것이다."""
    prometheus.pods = []
    prometheus.pod(START - MINUTE * 70, [(1, 0)] * 76, base=(900, 0))
    prometheus.pod(START + MINUTE * 7, [(4, 1), (2, 0)])
    prometheus.pods.append([(START - MINUTE * 70, 50, 0), (START, 50, 0), (START + MINUTE * 3, 6, 2)])
    create(system)
    assert counts(read(system)["http"]["incident"]) == (5 + 6 + 6, 3, round(3 / 17, 4))


def test_errors_never_exceed_requests(system, prometheus):
    prometheus.pods = [[(START, 10, 0), (START + MINUTE, 10, 1)]]
    create(system)
    assert counts(read(system)["http"]["incident"]) == (0, 0, None)


def test_open_incident_ends_now_and_stops_at_24_hours(system, prometheus):
    now = datetime.now(timezone.utc)
    create(system, "recent", started=now - timedelta(minutes=30), resolved=None)
    create(system, "stuck", started=ALERT, resolved=None)
    recent = read(system, "recent")["http"]["incident"]
    assert timedelta(0) <= datetime.fromisoformat(recent["end"]) - now.replace(microsecond=0) < timedelta(seconds=30)
    assert read(system, "stuck")["http"]["incident"]["end"] == "2026-12-18T05:05:00.000Z"


def test_app_without_request_counts_has_no_http(system, prometheus):
    prometheus.down = True
    create(system, app="web")
    assert read(system)["http"] is None


def test_finished_incident_is_saved_and_outlives_prometheus(system, prometheus):
    create(system)
    before = read(system)
    assert before["status"] == "in_progress"

    MetricsSaver(system.worker.api).tick(datetime.now(timezone.utc))
    prometheus.pods = []
    saved = read(system)
    assert (saved["status"], saved["http"]) == ("final", before["http"])

    save_finished(system.api.store, system.api.prometheus, datetime.now(timezone.utc))
    assert read(system) == saved, "처음 저장한 결과가 남는다"


@pytest.mark.parametrize("resolved, end", [(RESOLVED, RESOLVED), (None, START + timedelta(hours=24))])
def test_saved_only_two_minutes_after_the_end(system, prometheus, resolved, end):
    create(system, resolved=resolved)
    wait = timedelta(minutes=2)
    assert save_finished(system.api.store, system.api.prometheus, end + wait - timedelta(seconds=1)) == 0
    assert save_finished(system.api.store, system.api.prometheus, end + wait + timedelta(seconds=1)) == 1


def test_prometheus_outage_is_503_and_saved_later(system, prometheus):
    create(system)
    prometheus.down = True
    client = TestClient(create_app(system.api), headers=FULLSTACK_TOKEN)
    assert client.get("/api/v1/incidents/inc1/metrics").status_code == 503
    saver, now = MetricsSaver(system.worker.api), datetime.now(timezone.utc)
    saver.tick(now)
    prometheus.down = False
    assert read(system)["status"] == "in_progress"
    saver.tick(now + timedelta(seconds=30))
    assert read(system)["status"] == "in_progress", "1분이 지나야 다시 한다"
    saver.tick(now + incident_metrics.SAVE_EVERY)
    assert read(system)["status"] == "final"


def test_without_a_prometheus_url_it_is_503(system):
    create(system)
    assert TestClient(create_app(system.api), headers=FULLSTACK_TOKEN).get("/api/v1/incidents/inc1/metrics").status_code == 503


def test_unknown_incident_and_other_tokens(system, prometheus):
    create(system)
    assert TestClient(create_app(system.api), headers=FULLSTACK_TOKEN).get("/api/v1/incidents/nope/metrics").status_code == 404
    for headers in (TOKEN, WORKER_TOKEN, {}):
        assert TestClient(create_app(system.api), headers=headers).get("/api/v1/incidents/inc1/metrics").status_code == 401
