"""장애 하나의 5xx 통계. 모양과 규칙은 SPEC contracts/incident-metrics.md 다.

장애 구간이 끝나면 worker 가 1분마다 통합 API 를 불러 결과를 DB 에 저장한다. Prometheus 는 7일치만 보관한다.
"""
import logging
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal

from pydantic import BaseModel, PlainSerializer

from app.api_client import ApiUnavailable, OpsApi
from app.core.store import IncidentRecord, IncidentStore
from app.sources.prometheus import HttpCount, HttpCounts, PrometheusClient, PrometheusError

log = logging.getLogger(__name__)

LEAD = timedelta(minutes=5)  # 5xx 경보는 지난 5분의 비율을 본다. 오류는 경보보다 먼저 시작한다
MAX_LENGTH = timedelta(hours=24)  # 해소 알림을 받지 못한 장애가 끝없이 길어지지 않게 한다
SETTLE = timedelta(minutes=2)  # 마지막 지표가 Prometheus 에 쌓일 시간
BEFORE = timedelta(hours=1)
DAY = timedelta(days=1)
STEP = timedelta(minutes=5)
SAVE_BATCH = 5
SAVE_EVERY = timedelta(minutes=1)

# 1분 요약을 보내는 앱. (namespace, app) -> 요약의 service
HTTP_SERVICES = {("maemusae", "api"): "maemusae-api"}

Time = Annotated[datetime, PlainSerializer(lambda t: t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"), when_used="json")]


class Window(BaseModel):
    """셋 다 null 이면 데이터 없음, error_rate 만 null 이면 요청 0건."""

    start: Time
    end: Time
    requests: int | None
    server_errors: int | None
    error_rate: float | None

    @classmethod
    def of(cls, start: datetime, end: datetime, count: HttpCount | None) -> "Window":
        if count is None:
            return cls(start=start, end=end, requests=None, server_errors=None, error_rate=None)
        rate = round(count.server_errors / count.requests, 4) if count.requests else None
        return cls(start=start, end=end, requests=count.requests, server_errors=count.server_errors, error_rate=rate)


class HttpMetrics(BaseModel):
    service: str
    incident: Window
    before: Window
    previous_day: Window
    step_sec: int
    series: list[Window]


class IncidentMetrics(BaseModel):
    incident_id: str
    status: Literal["in_progress", "final"]
    computed_at: Time
    http: HttpMetrics | None


def incident_span(started_at: datetime, resolved_at: datetime | None, now: datetime) -> tuple[datetime, datetime]:
    """초 아래는 버린다."""
    start = started_at.replace(microsecond=0) - LEAD
    return start, min((resolved_at or now).replace(microsecond=0), start + MAX_LENGTH)


def http_metrics(prometheus: PrometheusClient, service: str, start: datetime, end: datetime) -> HttpMetrics:
    first = start - BEFORE
    counts = prometheus.http_counts(service, first, end)
    day_before = prometheus.http_counts(service, start - DAY, end - DAY)

    def window(a: datetime, b: datetime, source: HttpCounts = counts) -> Window:
        return Window.of(a, b, source.between(a, b))

    steps = -((first - end) // STEP)
    return HttpMetrics(service=service, incident=window(start, end), before=window(first, start),
                       previous_day=window(start - DAY, end - DAY, day_before), step_sec=int(STEP.total_seconds()),
                       series=[window(first + STEP * i, min(first + STEP * (i + 1), end)) for i in range(steps)])


def compute(prometheus: PrometheusClient | None, record: IncidentRecord, now: datetime,
            status: Literal["in_progress", "final"]) -> IncidentMetrics:
    http = None
    if service := HTTP_SERVICES.get((record.incident.namespace, record.incident.app)):
        if prometheus is None:
            raise PrometheusError("PROMETHEUS_URL 이 비어 있다")
        http = http_metrics(prometheus, service, *incident_span(record.incident.occurred_at, record.alert_resolved_at, now))
    return IncidentMetrics(incident_id=record.incident_id, status=status, computed_at=now, http=http)


def save_finished(store: IncidentStore, prometheus: PrometheusClient | None, now: datetime) -> int:
    """끝난 장애의 결과를 저장한다. 저장한 수. 여러 번 불러도 처음 저장한 결과가 남는다."""
    due = store.without_metrics(ended_before=now - SETTLE, started_before=now - SETTLE - MAX_LENGTH + LEAD, limit=SAVE_BATCH)
    for record in due:
        store.save_metrics(record.incident_id, compute(prometheus, record, now, "final").model_dump(mode="json"))
    return len(due)


class MetricsSaver:
    """worker 쪽. 실패하면 다음 차례에 다시 한다."""

    def __init__(self, api: OpsApi):
        self.api = api
        self.next_at: datetime | None = None

    def tick(self, now: datetime) -> None:
        if self.next_at and now < self.next_at:
            return
        self.next_at = now + SAVE_EVERY
        try:
            resp = self.api.send("POST", "/incidents/metrics/save-finished", attempts=1, timeout=60)
        except ApiUnavailable as e:
            log.warning("장애 통계를 저장하지 못했다. %s", e)
            return
        if resp.is_error:
            log.error("장애 통계를 저장하지 못했다. HTTP %d", resp.status_code)
