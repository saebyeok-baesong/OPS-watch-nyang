"""HTTP 지표 요약을 와치냥 웹이 읽는다. 응답은 SPEC contracts/metrics-summary.md 의 스키마를 지킨다."""
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator
from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import ExportMetricsServiceRequest
from opentelemetry.proto.metrics.v1.metrics_pb2 import HistogramDataPoint, Metric

from app.main import create_app
from tests.conftest import FULLSTACK_TOKEN, MAEMUSAE_TOKEN, ROOT, TOKEN
from tests.test_otlp import PROTOBUF, kv, resource

SCHEMA = Draft202012Validator(json.loads((ROOT / "tests/fixtures/metrics-summary.schema.json").read_text()))
BOUNDS = [0.005, 0.01, 0.025, 0.05, 0.1]
H = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0) - timedelta(hours=6)
LOGIN = ("POST", "/api/auth/login")


def at(minutes: float) -> datetime:
    return H + timedelta(minutes=minutes)


def ns(t: datetime) -> int:
    return int(t.timestamp() * 10**9)


class Pod:
    """매무새 Pod 하나. 계열마다 누적값을 들고 있다가 표본을 보낸다."""

    def __init__(self, client: TestClient, name: str = "api-7c9d4b-x2k8q"):
        self.client, self.name, self.series = client, name, {}

    def serve(self, born: datetime, method: str, route: str | None, status_code: int, n: int, bucket: int = 1) -> None:
        start, count, buckets = self.series.get((method, route, status_code), (born, 0, [0] * (len(BOUNDS) + 1)))
        buckets[bucket] += n
        self.series[(method, route, status_code)] = (start, count + n, buckets)

    def send(self, t: datetime) -> None:
        req = ExportMetricsServiceRequest()
        g = req.resource_metrics.add()
        g.resource.attributes.extend(resource(**{"service.instance.id": self.name, "k8s.pod.name": self.name}))
        m = Metric(name="http.server.request.duration", unit="s")
        for (method, route, status_code), (start, count, buckets) in self.series.items():
            attrs = {"http.request.method": method, "http.response.status_code": status_code, **({"http.route": route} if route else {})}
            m.histogram.data_points.append(HistogramDataPoint(
                start_time_unix_nano=ns(start), time_unix_nano=ns(t), count=count, sum=0.01 * count,
                bucket_counts=list(buckets), explicit_bounds=BOUNDS, attributes=kv(**attrs)))
        g.scope_metrics.add().metrics.append(m)
        res = self.client.post("/otlp/v1/metrics", content=req.SerializeToString(), headers={**MAEMUSAE_TOKEN, **PROTOBUF})
        assert res.status_code == 200, res.text


@pytest.fixture
def api(system):
    return TestClient(create_app(system.api))


@pytest.fixture
def read(api):
    def _read(start: datetime, end: datetime, status: int = 200, headers=FULLSTACK_TOKEN, **params) -> dict:
        res = api.get("/api/v1/metrics/summary", params={"start": start.isoformat(), "end": end.isoformat(), **params},
                      headers=headers)
        assert res.status_code == status, res.text
        if status == 200:
            errors = [e.message for e in SCHEMA.iter_errors(res.json())]
            assert not errors, errors
        return res.json()
    return _read


def counts(stats: list[dict]) -> list[tuple]:
    return [(s["requests"], s["server_errors"]) for s in stats]


def test_each_cell_counts_the_growth_of_the_cumulative_samples(api, read):
    pod = Pod(api)
    pod.serve(at(-30), "GET", "/api/orders/{id}", 200, 100)  # 구간 전에 쌓인 100건은 세지 않는다
    pod.send(at(-0.25))
    pod.serve(at(-30), "GET", "/api/orders/{id}", 200, 30)
    pod.serve(at(1), "GET", "/api/orders/{id}", 500, 3, bucket=4)
    pod.serve(at(1), *LOGIN, 401, 5)
    pod.send(at(5))
    pod.serve(at(-30), "GET", "/api/orders/{id}", 200, 12)
    pod.send(at(65))
    pod.send(at(130))  # 늘지 않은 표본: 요청 0건
    body = read(at(0), at(180), step=3600)
    assert counts(body["series"]) == [(38, 3), (12, 0), (0, 0)]
    assert body["total"] | {"p50_ms": None, "p95_ms": None} == {
        "start": body["start"], "end": body["end"], "requests": 50, "server_errors": 3, "error_rate": 0.06, "p50_ms": None, "p95_ms": None}
    assert [(r["method"], r["route"], r["status_code"], r["requests"]) for r in body["routes"]] == [
        ("GET", "/api/orders/{id}", 200, 42), ("POST", "/api/auth/login", 401, 5), ("GET", "/api/orders/{id}", 500, 3)]
    assert body["series"][2]["error_rate"] is None and body["series"][2]["p95_ms"] is None


def test_cells_without_any_sample_are_no_data_not_zero(api, read):
    pod = Pod(api)
    pod.serve(at(1), "GET", "/", 200, 4)
    pod.send(at(10))
    body = read(at(0), at(120), step=3600)
    assert counts(body["series"]) == [(4, 0), (None, None)]
    empty = read(at(-600), at(-540), step=60)
    assert empty["total"]["requests"] is None and {s["requests"] for s in empty["series"]} == {None}


def test_a_series_born_inside_the_window_counts_from_zero_and_one_born_before_only_sets_the_baseline(api, read):
    pod = Pod(api)
    pod.serve(at(-10), "GET", "/old", 200, 50)  # 앞 표본 없이 구간에 처음 보인다: 기준으로만 쓴다
    pod.serve(at(2), "GET", "/new", 200, 7)
    pod.send(at(3))
    pod.serve(at(-10), "GET", "/old", 200, 1)
    pod.send(at(4))
    body = read(at(0), at(60), step=3600)
    assert {r["route"]: r["requests"] for r in body["routes"]} == {"/new": 7, "/old": 1}


def test_a_restarted_pod_is_a_new_series(api, read):
    old, new = Pod(api, "api-old"), Pod(api, "api-new")
    old.serve(at(-5), "GET", "/", 200, 10)
    old.send(at(-0.5))
    old.serve(at(-5), "GET", "/", 200, 3)
    old.send(at(1))
    new.serve(at(2), "GET", "/", 200, 2)
    new.send(at(3))
    assert read(at(0), at(60), step=3600)["total"]["requests"] == 5


def test_adjacent_windows_add_up_to_the_whole(api, read):
    pod = Pod(api)
    for minute in range(0, 120, 7):
        pod.serve(at(-1), "GET", "/", 200 if minute % 3 else 503, minute % 5 + 1)
        pod.send(at(minute))
    whole = read(at(0), at(120), step=3600)["total"]
    halves = [read(at(0), at(60), step=3600)["total"], read(at(60), at(120), step=3600)["total"]]
    assert (whole["requests"], whole["server_errors"]) == (sum(h["requests"] for h in halves), sum(h["server_errors"] for h in halves))


def test_quantiles_interpolate_inside_the_buckets(api, read):
    pod = Pod(api)
    pod.serve(at(0.5), "GET", "/", 200, 50, bucket=0)  # 0~5ms
    pod.serve(at(0.5), "GET", "/", 200, 50, bucket=2)  # 10~25ms
    pod.send(at(1))
    total = read(at(0), at(60), step=3600)["total"]
    assert (total["p50_ms"], total["p95_ms"]) == (5.0, 23.5)


def test_a_kst_day_in_one_cell(api, read):
    pod = Pod(api)
    pod.serve(at(0.5), "GET", "/", 200, 9)
    pod.send(at(1))
    kst = timezone(timedelta(hours=9))
    body = read(H.astimezone(kst), (H + timedelta(days=1)).astimezone(kst), step=86400)
    assert body["start"] == H.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    assert len(body["series"]) == 1 and body["total"]["requests"] == 9


@pytest.mark.parametrize("span, params, status", [
    (timedelta(hours=1), {"step": 900}, 422),
    (timedelta(days=32), {"step": 86400}, 422),
    (timedelta(days=2), {"step": 60}, 422),
    (timedelta(hours=1), {"service": "maemusae-web"}, 404),
])
def test_bad_requests(read, span, params, status):
    read(at(0), at(0) + span, status=status, **params)


def test_start_must_be_before_end_and_have_a_zone(api, read):
    read(at(60), at(0), status=422)
    res = api.get("/api/v1/metrics/summary", params={"start": "2026-12-22T00:00:00", "end": "2026-12-23T00:00:00"},
                  headers=FULLSTACK_TOKEN)
    assert res.status_code == 422


def test_only_the_fullstack_token_reads(read):
    read(at(0), at(60), status=401, headers=TOKEN)
    read(at(0), at(60), status=401, headers=MAEMUSAE_TOKEN)
