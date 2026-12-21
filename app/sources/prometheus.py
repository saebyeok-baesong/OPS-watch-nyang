"""Prometheus에서 서비스의 요청 수와 5xx 수를 꺼낸다. 1분 요약으로 올린 카운터(app/metrics.py)를 읽는다.

increase() 를 쓰지 않는다. 표본이 1분에 하나라 5분 구간이면 값을 1.25배까지 부풀리고, 구간 경계의 증가분은 빠뜨린다.
"""
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import httpx

REQUESTS, SERVER_ERRORS = "service_http_requests_total", "service_http_server_errors_total"
LOOKBACK = timedelta(minutes=5)  # 구간 첫 표본의 증가분을 알려면 그 앞 표본이 있어야 한다


class PrometheusError(Exception):
    """조회하지 못했다. 데이터가 없는 것과 다르다."""


@dataclass
class HttpCount:
    requests: int = 0
    server_errors: int = 0


class HttpCounts:
    """표본 시각마다 앞 표본보다 늘어난 수."""

    def __init__(self, at: dict[datetime, HttpCount]):
        self.at = at

    def between(self, start: datetime, end: datetime) -> HttpCount | None:
        """start 뒤부터 end 까지. 표본이 없으면 None. 두 카운터의 표본 사이에 요약이 오면 5xx 만 먼저 보일 수 있어 요청 수로 막는다."""
        found = [c for t, c in self.at.items() if start < t <= end]
        if not found:
            return None
        requests = sum(c.requests for c in found)
        return HttpCount(requests, min(sum(c.server_errors for c in found), requests))


class PrometheusClient:
    def __init__(self, base_url: str, transport: httpx.BaseTransport | None = None):
        self.http = httpx.Client(base_url=base_url, timeout=5, transport=transport)

    def http_counts(self, service: str, start: datetime, end: datetime) -> HttpCounts:
        since = start - LOOKBACK
        query = f'{{__name__=~"{REQUESTS}|{SERVER_ERRORS}",service="{service}"}}[{int((end - since).total_seconds())}s]'
        at: dict[datetime, HttpCount] = defaultdict(HttpCount)
        try:
            resp = self.http.get("/api/v1/query", params={"query": query, "time": end.timestamp()})
            resp.raise_for_status()
            for series in resp.json()["data"]["result"]:
                field = {REQUESTS: "requests", SERVER_ERRORS: "server_errors"}[series["metric"]["__name__"]]
                samples = [(datetime.fromtimestamp(float(t), timezone.utc), int(float(v))) for t, v in series["values"]]
                # 구간 안에서 처음 나타난 카운터(새 Pod)는 0 부터 센 값이다. 그 전부터 있던 카운터의 첫 표본은 기준일 뿐이다
                previous = 0 if samples[0][0] > start else samples[0][1]
                for t, value in samples:
                    grown = value - previous if value >= previous else value  # 줄었으면 0 부터 다시 센 것이다
                    setattr(at[t], field, getattr(at[t], field) + grown)
                    previous = value
        except (httpx.HTTPError, KeyError, TypeError, ValueError, IndexError) as e:
            raise PrometheusError(f"{type(e).__name__}: {e}") from e
        return HttpCounts(at)
