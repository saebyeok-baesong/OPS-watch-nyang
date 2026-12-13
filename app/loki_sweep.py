"""통합 API 에 바로 저장하지 못한 이벤트를 Loki 에서 읽어 다시 보낸다.

1분마다 마지막으로 성공한 시점보다 30분 앞부터 읽는다. 같은 event_id 는 한 번만 저장되어 겹쳐 읽어도, worker 둘이 함께 읽어도 된다.
읽은 위치는 저장하지 않는다. 시작할 때 Loki 보관 기간만큼 하루씩 읽는다.
"""
import json
import logging
import threading
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from redis import Redis

from app.api_client import OpsApi
from app.ingest import MAX_EVENTS
from app.sources.loki import LogLine, LokiClient

log = logging.getLogger(__name__)

QUERY = '{namespace="watchnyang"} |= `"schema_version"` |= `"event_name": "inf.`'
EVERY_SEC = 60
OVERLAP = timedelta(minutes=30)
RETENTION = timedelta(days=14)
CHUNK = timedelta(days=1)
SWEPT_KEY = "ops:loki-sweep:swept-until"  # 지표 loki_sweep_age_seconds 가 읽는다


def to_item(line: LogLine) -> dict | None:
    try:
        event = json.loads(line.text)
    except ValueError:
        return None
    if not isinstance(event, dict):
        return None
    return {"event": event, "origin": {k: line.labels.get(k, "") for k in ("namespace", "container")}}


class LokiSweep:
    def __init__(self, loki: LokiClient, api: OpsApi, redis: Redis,
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self.loki, self.api, self.redis, self.clock = loki, api, redis, clock
        self.swept_until: datetime | None = None

    def run(self, stop: threading.Event) -> None:
        """분석과 다른 스레드에서 돈다. 무엇이 실패해도 다음 차례에 같은 구간부터 다시 한다."""
        while not stop.is_set():
            try:
                if stored := self.sweep():
                    log.info("Loki 에서 이벤트 %d건을 되살렸다", stored)
            except Exception as e:  # noqa: BLE001
                log.error("Loki 겹쳐 읽기 실패: %s: %s", type(e).__name__, e)
            stop.wait(EVERY_SEC)

    def sweep(self) -> int:
        """새로 저장된 수."""
        now = self.clock()
        oldest = now - RETENTION
        start = max(oldest, self.swept_until - OVERLAP) if self.swept_until else oldest
        stored = 0
        while start < now:
            end = min(start + CHUNK, now)
            for page in self.loki.pages(QUERY, start, end):
                items = [item for line in page if (item := to_item(line))]
                for i in range(0, len(items), MAX_EVENTS):
                    stored += self._send(items[i:i + MAX_EVENTS])
            self.swept_until = start = end
        self.redis.set(SWEPT_KEY, now.timestamp())
        return stored

    def _send(self, items: list[dict]) -> int:
        """틀린 이벤트만 빼고 나머지를 저장한다. 거절 수는 통합 API 가 센다."""
        resp = self.api.send("POST", "/events", json={"events": items})
        if resp.status_code == 400:
            rejected = {r["index"]: r["reason"] for r in resp.json()["detail"]["rejected"]}
            log.warning("이벤트 %d건이 거절됐다: %s", len(rejected), sorted(set(rejected.values())))
            items = [item for i, item in enumerate(items) if i not in rejected]
            if not items:
                return 0
            resp = self.api.send("POST", "/events", json={"events": items})
        return resp.raise_for_status().json()["stored"]
