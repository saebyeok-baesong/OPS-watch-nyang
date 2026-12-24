"""의존성 조립. 프로그램마다 하나씩이다. 테스트는 속성을 바꿔 끼운다.

ApiContainer        통합 API. infra_incident, security 스키마에 쓰는 것은 이것뿐이다
WorkerContainer     분석과 보고. DB 는 읽기만 하고(체크포인트 제외) 저장은 통합 API 로 보낸다
ApprovalsContainer  Discord 승인 봇. DB 에 접속하지 않는다
"""
from collections.abc import Callable
from functools import cached_property
from typing import Any

import httpx

from app.alert_history import AlertHistory
from app.api_client import ApprovalIncidents, OpsApi, WorkerIncidents, WorkerSecIncidents, WorkerSecurity
from app.config import Settings, get_settings
from app.core.queue import IncidentQueue
from app.core.store import IncidentStore
from app.db import checkpointer, make_pool
from app.discord.client import DiscordClient
from app.event_reads import EventReader
from app.metric_reads import MetricReader
from app.events import EventLog
from app.guardrail import Guardrail
from app.incident_metrics import MetricsSaver
from app.infra import make_redis
from app.ingest import EventStore, check
from app.llm.cost import CostTracker
from app.llm.router import LLMRouter, default_model_factory
from app.loki_sweep import LokiSweep
from app.metrics import Metrics
from app.otlp import TelemetryStore
from app.traces import TraceReader
from app.web_notify import WebNotifier
from app.otlp_forward import Forwarder
from app.rag.embedder import CachedEmbedder, build_embedder
from app.rag.ingest import IncrementalIngestor
from app.rag.retriever import Retriever
from app.security.incidents import Detection, SecIncidentStore, detect
from app.security.scans import ScanSync
from app.security.store import SecurityStore
from app.sources.loki import LokiClient
from app.sources.prometheus import PrometheusClient


class Container:
    service: str  # 공통 이벤트의 service

    def __init__(self, settings: Settings | None = None):
        self.settings = settings or get_settings()

    @cached_property
    def redis(self):
        return make_redis(self.settings.redis_url)

    @cached_property
    def queue(self) -> IncidentQueue:
        s = self.settings
        return IncidentQueue(self.redis, s.queue_stream, s.queue_group, s.queue_dlq_stream)

    @cached_property
    def db(self):
        return make_pool(self.settings)

    @cached_property
    def events(self) -> EventLog:
        s = self.settings
        return EventLog(self.save_event, self.store.display_id, service=self.service, environment=s.environment,
                        actor_hmac_key=s.actor_hmac_key)

    @cached_property
    def loki(self) -> LokiClient | None:
        return LokiClient(self.settings.loki_url) if self.settings.loki_url else None

    @cached_property
    def infra(self):
        """INFRA 레포. 공개 저장소라 롤백 App 키 없이도 배포 이력을 읽는다. 쓰기는 키를 가진 승인 봇만 한다."""
        if self.settings.infra_repo_backend == "local-git":
            from app.sources.local_git import make_local_infra_repo

            return make_local_infra_repo(self.settings)
        from app.sources.github import make_infra_repo

        return make_infra_repo(self.settings)

    @cached_property
    def discord(self) -> DiscordClient:
        return DiscordClient(self.settings.discord_bot_token)

    def _client(self, token: str) -> OpsApi:
        return OpsApi(httpx.Client(base_url=self.settings.ops_api_url, timeout=10, headers={"Authorization": f"Bearer {token}"}))


class ApiContainer(Container):
    service = "watchnyang-ops-api"

    @cached_property
    def metrics(self) -> Metrics:
        return Metrics(self.queue, self.redis, self.db)

    @cached_property
    def store(self) -> IncidentStore:
        return IncidentStore(self.db)

    @cached_property
    def alert_history(self) -> AlertHistory:
        return AlertHistory(self.db)

    @cached_property
    def prometheus(self) -> PrometheusClient | None:
        return PrometheusClient(self.settings.prometheus_url) if self.settings.prometheus_url else None

    @cached_property
    def security(self) -> SecurityStore:
        return SecurityStore(self.db)

    @cached_property
    def event_store(self) -> EventStore:
        return EventStore(self.db)

    @cached_property
    def telemetry(self) -> TelemetryStore:
        return TelemetryStore(self.db)

    @cached_property
    def guardrail(self) -> Guardrail | None:
        s = self.settings
        return Guardrail(httpx.Client(base_url=s.guardrail_url), s.guardrail_mode, s.guardrail_timeout_sec,
                         self.metrics.guardrail_failures) if s.guardrail_url else None

    @cached_property
    def traces(self) -> TraceReader:
        return TraceReader(self.db)

    @cached_property
    def event_reads(self) -> EventReader:
        return EventReader(self.db)

    @cached_property
    def metric_reads(self) -> MetricReader:
        return MetricReader(self.db)

    def forwards(self, signal: str) -> bool:
        """받은 신호를 Prometheus, Loki 로 넘기는지. 트레이스는 Tempo 를 두기 전까지 DB 에만 둔다."""
        s = self.settings
        return {"metrics": bool(s.prometheus_url), "logs": bool(s.loki_url) and s.otlp_logs_to_loki}.get(signal, False)

    @cached_property
    def forwarder(self) -> Forwarder:
        s = self.settings
        return Forwarder(self.db, httpx.Client(timeout=5), s.prometheus_url, s.loki_url, self.metrics)

    @cached_property
    def web_notifier(self) -> WebNotifier:
        s = self.settings
        return WebNotifier(self.db, httpx.Client(timeout=5), s.web_notify_url, s.web_notify_secret, self.metrics)

    @cached_property
    def sec_incidents(self) -> SecIncidentStore:
        return SecIncidentStore(self.db)

    def open_security_incidents(self, events: list[dict]) -> list[str]:
        """검사를 지난 이벤트 중 보안 규칙에 맞는 것의 새 사건 번호."""
        return [i for e in events if (rule := detect(e)) and (i := self.sec_incidents.open(Detection(rule, e)))]

    def ingest(self, events: list[dict]) -> tuple[int, list[str]]:
        """검사를 지난 이벤트를 저장하고 처음 받은 것만 센다. (히스토리에 새로 넣은 행 수, 새 보안 사건 번호)"""
        saved = self.event_store.save(events)
        for e in saved.new:
            self.metrics.events.labels(service=e["service"], category=e["category"], event_name=e["event_name"]).inc()
        return saved.history, self.open_security_incidents(events)

    def save_event(self, event: dict) -> None:
        check(event, self.service)
        self.ingest([event])


class WorkerContainer(Container):
    service = "watchnyang-ops-worker"

    def __init__(self, settings: Settings | None = None, model_factory: Callable[[str], Any] | None = None):
        super().__init__(settings)
        self.model_factory = model_factory or default_model_factory

    @cached_property
    def api(self) -> OpsApi:
        return self._client(self.settings.worker_token)

    def save_event(self, event: dict) -> None:
        self.api.send_event(event)

    @cached_property
    def store(self) -> WorkerIncidents:
        return WorkerIncidents(self.db, self.api)

    @cached_property
    def security(self) -> WorkerSecurity:
        return WorkerSecurity(self.db, self.api)

    @cached_property
    def embedder(self) -> CachedEmbedder:
        return build_embedder(self.settings.embedding_provider, self.settings.embedding_model, self.redis)

    @cached_property
    def ingestor(self) -> IncrementalIngestor:
        return IncrementalIngestor(self.db, self.embedder, self.redis, self.api.save_document)

    @cached_property
    def retriever(self) -> Retriever:
        return Retriever(self.db, self.embedder, self.redis, self.settings.retrieval_cache_ttl_sec)

    @cached_property
    def cost(self) -> CostTracker:
        return CostTracker(self.db, self.settings.model_prices, self.settings.incident_budget_usd, self.api.save_call)

    @cached_property
    def router(self) -> LLMRouter:
        s = self.settings
        return LLMRouter(s.light_model, s.heavy_model, self.redis, self.cost, s.llm_cache_ttl_sec, self.model_factory)

    @cached_property
    def source(self):
        """SERVICE 소스. 코드 읽기 App 설정이 없으면 None이고, 코드 근거와 수정안이 빠진다."""
        from app.sources.service import make_service_source

        return make_service_source(self.settings)

    @cached_property
    def graph(self):
        from app.graph.nodes import Nodes
        from app.graph.workflow import build_graph

        return build_graph(Nodes(self.settings, self.router, self.retriever, self.cost, self.source),
                           self.settings.fix_max_attempts, checkpointer=checkpointer(self.db))

    @cached_property
    def sweep(self) -> LokiSweep | None:
        return LokiSweep(self.loki, self.api, self.redis) if self.loki else None

    @cached_property
    def metrics_saver(self) -> MetricsSaver:
        return MetricsSaver(self.api)

    @cached_property
    def scans(self) -> ScanSync | None:
        """S3 의 CI 스캔 결과. 버킷 설정이 없으면 None 이다."""
        s = self.settings
        if not s.security_scan_bucket:
            return None
        import boto3

        # 자격은 기본 체인(EKS Pod Identity)에서 온다
        return ScanSync(self.security, boto3.client("s3", region_name=s.aws_region), s.security_scan_bucket, self.api.save_scan)

    @cached_property
    def digest(self):
        from app.security.digest import SecurityDigest

        s = self.settings
        return SecurityDigest(self.security, self.router, self.discord, s.discord_security_channel_id, s.security_report_hour_kst)

    @cached_property
    def sec_incidents(self) -> WorkerSecIncidents:
        return WorkerSecIncidents(self.db, self.api)

    @cached_property
    def sec_alerts(self):
        from app.security.alerts import SecurityIncidentNotifier

        s = self.settings
        return SecurityIncidentNotifier(
            self.sec_incidents, self.discord, self.redis, s.discord_security_channel_id, tuple(s.security_alert_severities)
        )


class ApprovalsContainer(Container):
    service = "watchnyang-ops-approvals"

    @property
    def db(self):
        raise RuntimeError("승인 봇은 DB 에 접속하지 않는다")

    @cached_property
    def api(self) -> OpsApi:
        return self._client(self.settings.approvals_token)

    @cached_property
    def infra(self):
        """롤백 App 키가 없으면 None이고, 승인해도 되돌리지 못한다고 답한다."""
        s = self.settings
        return None if s.infra_repo_backend == "github" and not s.github_app_private_key else super().infra

    def save_event(self, event: dict) -> None:
        self.api.send_event(event)

    @cached_property
    def store(self) -> ApprovalIncidents:
        return ApprovalIncidents(self.api)
