"""api `/metrics`. 장애 결과와 LLM 비용 같은 이력은 PostgreSQL에서 직접 읽는다."""
import logging
import time

import psycopg
from prometheus_client import CollectorRegistry, Counter, Gauge, generate_latest
from prometheus_client.core import GaugeMetricFamily
from psycopg_pool import ConnectionPool
from redis import Redis
from redis.exceptions import RedisError

from app.core.queue import IncidentQueue
from app.loki_sweep import SWEPT_KEY

log = logging.getLogger(__name__)

QUEUE_GAUGES = {
    "waiting": "접수됐지만 워커가 아직 가져가지 않은 장애 수",
    "in_progress": "워커가 가져가 처리 중인(ack 전) 장애 수",
    "dead_letters": "처리에 실패해 DLQ로 간 누적 장애 수",
}


class QueueCollector:
    """큐 길이는 수집할 때 Redis에서 읽는다. api와 워커가 따로 세면 재시작 때 값이 어긋난다."""

    def __init__(self, queue: IncidentQueue):
        self.queue = queue

    def collect(self):
        up = GaugeMetricFamily("dependency_up", "의존하는 저장소에 닿으면 1", labels=["name"])
        try:
            depth = self.queue.depth()
        except RedisError:
            up.add_metric(["redis"], 0)
            yield up
            return
        up.add_metric(["redis"], 1)
        yield up
        for key, doc in QUEUE_GAUGES.items():
            yield GaugeMetricFamily(f"ops_queue_{key}", doc, value=depth[key])


class SweepCollector:
    """worker 는 지표를 내는 포트가 없다. 마지막으로 성공한 시각을 Redis 로 받아 여기서 낸다."""

    def __init__(self, redis: Redis):
        self.redis = redis

    def collect(self):
        try:
            swept = self.redis.get(SWEPT_KEY)
        except RedisError:
            return
        if swept is not None:
            yield GaugeMetricFamily("loki_sweep_age_seconds", "worker 가 Loki 를 끝까지 읽은 뒤 지난 시간",
                                    value=max(0, time.time() - float(swept)))


class SecIncidentCollector:
    """닫히지 않은 보안 사건 수는 수집할 때 DB 에서 센다. 재시작해도 맞다. DB 에 닿지 않으면 이 지표만 빠진다."""

    def __init__(self, pool: ConnectionPool):
        self.pool = pool

    def collect(self):
        try:
            with self.pool.connection(timeout=2) as conn:
                rows = conn.execute("""SELECT service, severity::text, count(*) AS n FROM sec_incident_info
                                       WHERE status <> 'closed' GROUP BY 1, 2""").fetchall()
        except psycopg.Error as e:
            log.warning("security_incidents_open: %s", e)
            return
        open_ = GaugeMetricFamily("security_incidents_open", "닫히지 않은 보안 사건 수", labels=["service", "severity"])
        for r in rows:
            open_.add_metric([r["service"], r["severity"]], r["n"])
        yield open_


class Metrics:
    def __init__(self, queue: IncidentQueue, redis: Redis, db: ConnectionPool):
        self.registry = CollectorRegistry()
        self.received = Counter("ops_incidents_received", "장애 접수 수", ["deduplicated"],
                                registry=self.registry)
        self.http_requests = Counter("service_http_requests", "서비스가 1분 요약으로 알린 HTTP 요청 수", ["service"],
                                     registry=self.registry)
        self.http_server_errors = Counter("service_http_server_errors", "서비스가 1분 요약으로 알린 5xx 응답 수", ["service"],
                                          registry=self.registry)
        self.http_summary_received = Gauge("service_http_summary_received_timestamp_seconds",
                                           "서비스의 1분 요약을 마지막으로 받은 시각. 요청이 0건이어도 오른다", ["service"],
                                           registry=self.registry)
        self.rejected = Counter("ingest_rejected", "형식이 틀려 저장하지 않은 이벤트 수", ["service", "reason"], registry=self.registry)
        self.telemetry = Counter("ingest_telemetry_records", "OTLP 로 받아 저장한 로그, span, 지표 데이터 포인트 수", ["service", "signal"],
                                 registry=self.registry)
        self.forwarded = Counter("ingest_telemetry_forwarded", "OTLP 원본 묶음을 넘긴 결과. sent, retry, rejected, dropped", ["signal", "outcome"],
                                 registry=self.registry)
        self.guardrail_failures = Counter("ingest_guardrail_failures", "가드레일이 가리지 못한 수. unavailable(요청), fallback(글자)",
                                          ["reason"], registry=self.registry)
        self.web_notified = Counter("ops_web_notifications", "와치냥 웹에 보낸 장애 알림 결과. sent, retry, dropped", ["event", "outcome"],
                                    registry=self.registry)
        self.events = Counter("ingest_events", "검사를 지나 처음 저장한 이벤트 수", ["service", "category", "event_name"],
                              registry=self.registry)
        self.registry.register(QueueCollector(queue))
        self.registry.register(SweepCollector(redis))
        self.registry.register(SecIncidentCollector(db))

    def render(self) -> bytes:
        return generate_latest(self.registry)
