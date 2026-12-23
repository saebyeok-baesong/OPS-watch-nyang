"""매무새가 OTLP 로 보낸 HTTP 지표를 구간별로 요약해 와치냥 웹에 준다. 응답은 SPEC contracts/metrics-summary.md 의 스키마를 지킨다."""
from collections import defaultdict
from datetime import datetime, timedelta
from typing import NamedTuple

from psycopg_pool import ConnectionPool
from pydantic import BaseModel

from app.event_reads import InvalidRead, Window
from app.traces import KEEP, Ms

METRICS_MAX = timedelta(days=31)
CELLS_MAX = 1440
ROUTES_MAX = 200
LOOKBACK = timedelta(hours=1)  # 구간 직전 표본을 찾는 범위. 매무새는 15초마다 보내고, 잠깐 끊겨도 이 안에 있다
DURATION = "http.server.request.duration"
STEPS = (60, 300, 3600, 86400)

Route = tuple[str | None, str | None, int | None]  # method, route, status_code


class Sample(NamedTuple):
    """계열 하나의 누적 표본과 같은 계열 바로 앞 표본의 값. 계열은 Pod, 메서드, 경로, 응답 코드, 시작 시각으로 가른다."""

    time: datetime
    route: Route
    series_start: datetime
    count: int
    buckets: tuple[int, ...]
    bounds: tuple[float, ...]
    prev_count: int | None
    prev_buckets: tuple[int, ...] | None


class Stat(BaseModel):
    start: Ms
    end: Ms
    requests: int | None
    server_errors: int | None
    error_rate: float | None
    p50_ms: float | None
    p95_ms: float | None


class RouteCount(BaseModel):
    method: str | None
    route: str | None
    status_code: int | None
    requests: int


class MetricsSummary(BaseModel):
    service: str
    start: Ms
    end: Ms
    step_sec: int
    expired: bool
    computed_at: Ms
    total: Stat
    series: list[Stat]
    routes: list[RouteCount]


class Cell:
    """칸 하나에 더한 증가분. 표본이 하나라도 있었는지(seen)로 "데이터 없음" 과 "요청 0건" 을 가른다."""

    def __init__(self):
        self.seen = False
        self.requests = 0
        self.server_errors = 0
        self.buckets: dict[tuple[float, ...], list[int]] = {}

    def add(self, route: Route, count: int, buckets: list[int], bounds: tuple[float, ...]) -> None:
        self.requests += count
        if route[2] is not None and route[2] >= 500:
            self.server_errors += count
        acc = self.buckets.setdefault(bounds, [0] * len(buckets))
        for i, n in enumerate(buckets):
            acc[i] += n

    def merge(self, other: "Cell") -> None:
        self.seen |= other.seen
        self.requests += other.requests
        self.server_errors += other.server_errors
        for bounds, buckets in other.buckets.items():
            acc = self.buckets.setdefault(bounds, [0] * len(buckets))
            for i, n in enumerate(buckets):
                acc[i] += n

    def stat(self, start: datetime, end: datetime) -> Stat:
        if not self.seen:
            return Stat(start=start, end=end, requests=None, server_errors=None, error_rate=None, p50_ms=None, p95_ms=None)
        if self.requests == 0:
            return Stat(start=start, end=end, requests=0, server_errors=0, error_rate=None, p50_ms=None, p95_ms=None)
        errors = min(self.server_errors, self.requests)
        return Stat(start=start, end=end, requests=self.requests, server_errors=errors, error_rate=round(errors / self.requests, 4),
                    p50_ms=self.quantile(0.5), p95_ms=self.quantile(0.95))

    def quantile(self, q: float) -> float | None:
        """구간 개수로 어림한 백분위수(ms). 구간 경계가 다른 표본이 섞이면 어림할 수 없어 null 이다."""
        if len(self.buckets) != 1:
            return None
        (bounds, buckets), = self.buckets.items()
        total = sum(buckets)
        if total == 0 or not bounds:
            return None
        rank, below = q * total, 0
        for i, n in enumerate(buckets):
            if n and below + n >= rank:
                if i == len(bounds):
                    return round(bounds[-1] * 1000, 3)
                lower = bounds[i - 1] if i else 0.0
                return round((lower + (bounds[i] - lower) * (rank - below) / n) * 1000, 3)
            below += n
        return round(bounds[-1] * 1000, 3)


def summarize(samples: list[Sample], seen: set[int], window: Window, step: int) -> tuple[Cell, list[Cell], dict[Route, int]]:
    """칸마다 표본과 바로 앞 표본의 차이를 더한다. 차이는 뒤 표본 시각의 칸에 넣는다. seen 은 표본이 하나라도 있던 칸이다."""
    cells = [Cell() for _ in range(_cells(window, step))]
    for i in seen:
        cells[i].seen = True
    routes: dict[Route, int] = defaultdict(int)
    for s in samples:
        if s.prev_count is None:
            if s.series_start < window.start:  # 구간 전에 생긴 계열인데 앞 표본이 없다. 이 표본은 기준으로만 쓴다
                continue
            count, buckets = s.count, list(s.buckets)
        elif s.count < s.prev_count or len(s.buckets) != len(s.prev_buckets):  # 누적이 다시 시작했다
            count, buckets = s.count, list(s.buckets)
        else:
            count, buckets = s.count - s.prev_count, [a - b for a, b in zip(s.buckets, s.prev_buckets)]
        if count:
            cells[int((s.time - window.start).total_seconds()) // step].add(s.route, count, buckets, s.bounds)
            routes[s.route] += count
    total = Cell()
    for c in cells:
        total.merge(c)
    return total, cells, routes


def _cells(window: Window, step: int) -> int:
    return -(-int((window.end - window.start).total_seconds()) // step)


def window_of(start: datetime, end: datetime, step: int) -> Window:
    if step not in STEPS:
        raise InvalidRead(f"step must be one of {STEPS}")
    window = Window.of(start, end, METRICS_MAX)
    if _cells(window, step) > CELLS_MAX:
        raise InvalidRead(f"at most {CELLS_MAX} cells: use a longer step")
    return window


# 값이 그대로인 표본(대부분)은 DB 에서 걸러 옮기지 않는다. 받은 시각 조건은 오래된 파티션을 건너뛰게 한다
MATCH = """type = 'metric' AND data->>'service' = %(service)s AND data->>'name' = %(name)s AND time < %(end)s
           AND received_at >= %(from)s - interval '1 hour'"""


class MetricReader:
    def __init__(self, pool: ConnectionPool):
        self.pool = pool

    def summary(self, window: Window, step: int, service: str, now: datetime) -> MetricsSummary:
        q = {"service": service, "name": DURATION, "from": window.start - LOOKBACK, "start": window.start, "end": window.end,
             "step": step}
        with self.pool.connection() as conn:
            rows = conn.execute(f"""
                SELECT * FROM (
                  SELECT time, data->>'start' AS series_start, data->'attrs' AS attrs, (data->>'count')::bigint AS count,
                         data->'buckets' AS buckets, data->'bounds' AS bounds,
                         lag((data->>'count')::bigint) OVER w AS prev_count, lag(data->'buckets') OVER w AS prev_buckets
                  FROM inf_telemetry WHERE {MATCH} AND time >= %(from)s
                  WINDOW w AS (PARTITION BY data->>'instance', data->>'start', data->'attrs' ORDER BY time)) s
                WHERE time >= %(start)s AND count IS DISTINCT FROM prev_count""", q).fetchall()
            seen = {r["cell"] for r in conn.execute(
                f"""SELECT DISTINCT floor(extract(epoch FROM time - %(start)s) / %(step)s)::int AS cell
                    FROM inf_telemetry WHERE {MATCH} AND time >= %(start)s""", q)}
        samples = [Sample(time=r["time"], series_start=datetime.fromisoformat(r["series_start"]),
                          route=(r["attrs"].get("http.request.method"), r["attrs"].get("http.route"),
                                 _int(r["attrs"].get("http.response.status_code"))),
                          count=r["count"], buckets=tuple(r["buckets"] or ()), bounds=tuple(r["bounds"] or ()),
                          prev_count=r["prev_count"], prev_buckets=None if r["prev_buckets"] is None else tuple(r["prev_buckets"]))
                   for r in rows]
        total, cells, routes = summarize(samples, seen, window, step)
        edges = [min(window.start + timedelta(seconds=step * i), window.end) for i in range(len(cells) + 1)]
        ranked = sorted(routes.items(), key=lambda kv: (-kv[1], kv[0][0] is None, kv[0][0] or "", kv[0][1] is None,
                                                        kv[0][1] or "", kv[0][2] or 0))
        return MetricsSummary(
            service=service, start=window.start, end=window.end, step_sec=step, expired=window.start < now - KEEP, computed_at=now,
            total=total.stat(window.start, window.end), series=[c.stat(edges[i], edges[i + 1]) for i, c in enumerate(cells)],
            routes=[RouteCount(method=m, route=r, status_code=sc, requests=n) for (m, r, sc), n in ranked[:ROUTES_MAX]])


def _int(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None
