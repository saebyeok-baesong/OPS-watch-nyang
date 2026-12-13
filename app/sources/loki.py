"""Loki에서 장애 근거를 꺼낸다. WatchNyang api의 JSON 로그(backend/app/core/logging.py)를 그대로 쓴다.

처리하지 못한 예외는 logger=app.error 줄에 exc_info와 request_id가 실린다. Pod 알림은 그 Pod의 마지막 로그 줄을 쓴다.
"""
import json
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import httpx

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
LOOKBACK = timedelta(minutes=5)
EVENT_LOOKBACK = timedelta(hours=1)  # Pod 알림은 15분 이어진 뒤에 온다. 처음 실패한 이벤트까지 본다
EVENT_LINES = 1000
COUNT_MAX = timedelta(hours=1)  # 오래 열린 알림이라도 세는 범위는 최근 1시간
PAGE = 5000  # Loki 기본 max_entries_limit_per_query


def to_ns(at: datetime) -> int:
    """float 를 거치면 마이크로초 아래가 틀어진다."""
    return (at - EPOCH) // timedelta(microseconds=1) * 1000


@dataclass(frozen=True)
class LoggedException:
    stacktrace: str
    request_id: str | None


class LokiError(Exception):
    """조회하지 못했다. 0건과 다르다."""


@dataclass(frozen=True)
class LogLine:
    at_ns: int
    labels: dict[str, str]
    text: str


class LokiClient:
    def __init__(self, base_url: str, transport: httpx.BaseTransport | None = None):
        self.http = httpx.Client(base_url=base_url, timeout=5, transport=transport)

    def _query(self, path: str, **params) -> list[dict]:
        try:
            resp = self.http.get(f"/loki/api/v1/{path}", params=params)
            resp.raise_for_status()
            return resp.json()["data"]["result"]
        except (httpx.HTTPError, KeyError, TypeError, ValueError) as e:
            raise LokiError(f"{params['query']}: {type(e).__name__}: {e}") from e

    def _range(self, query: str, start_ns: int, end_ns: int, limit: int, direction: str) -> list[LogLine]:
        streams = self._query("query_range", query=query, start=start_ns, end=end_ns, limit=limit, direction=direction)
        lines = [LogLine(int(v[0]), s["stream"], v[1]) for s in streams for v in s["values"]]
        return sorted(lines, key=lambda line: line.at_ns, reverse=direction == "backward")

    def _lines(self, query: str, since: datetime, until: datetime, limit: int) -> list[str]:
        """최신 줄부터."""
        return [line.text for line in self._range(query, to_ns(since - LOOKBACK), to_ns(until), limit, "backward")]

    def pages(self, query: str, start: datetime, end: datetime) -> Iterator[list[LogLine]]:
        """오래된 줄부터 [start, end) 를 끝까지. 한 번에 받는 줄 수의 한도를 넘으면 나눠 읽는다.
        나뉜 곳과 시각이 같은 줄은 두 번 나올 수 있다."""
        at, end_ns = to_ns(start), to_ns(end)
        while at < end_ns:
            page = self._range(query, at, end_ns, PAGE, "forward")
            if page:
                yield page
            if len(page) < PAGE:
                return
            # 마지막 시각의 줄이 잘렸을 수 있어 그 시각부터 다시 읽는다. 한 시각이 한도를 채우면 넘어가야 끝난다
            at = page[-1].at_ns if page[-1].at_ns > at else at + 1

    def count(self, query: str, since: datetime, until: datetime) -> int:
        """조회 범위 안의 줄 수."""
        seconds = int(min(until - (since - LOOKBACK), COUNT_MAX).total_seconds()) or 1
        result = self._query("query", query=f"sum(count_over_time({query} [{seconds}s]))", time=to_ns(until))
        return int(float(result[0]["value"][1])) if result else 0

    def latest_exception(self, namespace: str, container: str, since: datetime, until: datetime) -> LoggedException | None:
        query = f'{{namespace="{namespace}", container="{container}"}} | json | logger="app.error"'
        for line in self._lines(query, since, until, 5):
            try:
                data = json.loads(line)
            except ValueError:
                continue
            if exc := data.get("exc_info"):
                rid = data.get("request_id")
                return LoggedException(exc, rid if rid and rid != "-" else None)
        return None

    def pod_events(self, namespace: str, pod: str, since: datetime, until: datetime, limit: int = 10) -> list[str]:
        """최근 이벤트를 시간순으로 `사유: 메시지` 한 줄씩. 같은 이벤트가 되풀이되면 Alloy가 그때마다 한 줄을 남겨서 마지막 것만 센다."""
        query = f'{{namespace="{namespace}", job="kube-events"}} | json | name="{pod}"'
        newest: dict[str, None] = {}
        for line in self._range(query, to_ns(since - EVENT_LOOKBACK), to_ns(until), EVENT_LINES, "backward"):
            event = json.loads(line.text)
            newest.setdefault(f"{event.get('reason', '?')}: {event.get('msg', '').strip()}"[:300])
        return list(newest)[:limit][::-1]

    def pod_tail(self, namespace: str, pod: str, since: datetime, until: datetime, limit: int = 40) -> str | None:
        """CrashLoop, OOMKilled 알림은 문구가 한 줄뿐이다. 죽기 직전 로그가 분류 근거가 된다."""
        lines = self._lines(f'{{namespace="{namespace}", pod="{pod}"}}', since, until, limit)
        return "".join(line if line.endswith("\n") else line + "\n" for line in reversed(lines)) if lines else None
