"""통합 API. Alertmanager 알림(3단계 접수), 보안 스캔 결과, 공통 형식 이벤트, 서비스의 1분 HTTP 요약, 서비스의 OTLP 로그·트레이스·지표를 받는다.

알림은 근거(스택트레이스, Pod 로그와 이벤트, 직전 배포)를 붙여 큐에 넣고 바로 202를 돌려준다.
보안 결과는 비밀값을 버리고 security 스키마에 쌓는다. 요약은 워커가 하루에 한 번 한다.
실행: uvicorn app.main:app
"""
import logging
import threading
import uuid
import zlib
from contextlib import asynccontextmanager
from datetime import date, datetime, timezone

import httpx
import psycopg
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST
from pydantic import AwareDatetime
from redis.exceptions import RedisError

from app import records
from app.alerts import Alert, AlertmanagerPayload, Need
from app.auth import Caller, allow, get_container
from app.container import ApiContainer
from app.core.fingerprint import fingerprint
from app.deploys import ImagesFileError, deploy_from_history
from app.event_reads import (EVENTS_MAX, LOGS_MAX, Category, EventsPage, IncidentNo, InvalidRead, Level, LogsPage, Severity,
                             Term, TraceId, Window)
from app.events import Event
from app.guardrail import GuardrailError
from app.incident import AnalyzeJob, Deploy, Evidence, Incident, ResolvedJob
from app.incident_metrics import IncidentMetrics, compute
from app.metric_reads import MetricsSummary, window_of
from app.otlp import InvalidRequest, SignalName, receive, response
from app.traces import SERVICES, DailyTraces, IncidentTraces, Trace
from app.ingest import CALLER_SERVICE, ORIGIN_SERVICE, EventBatch, HttpSummary, InvalidEvent, check
from app.security.findings import SecurityReportIn, Source, parse
from app.sources.loki import LokiError
from app.sources.prometheus import PrometheusError

log = logging.getLogger("api")

OTLP_MAX_BYTES = 4 * 1024 * 1024  # 압축을 풀기 전
OTLP_MAX_INFLATED = 32 * 1024 * 1024
PROTOBUF = "application/x-protobuf"


def inflate(body: bytes) -> bytes:
    try:
        out = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(body, OTLP_MAX_INFLATED + 1)
    except zlib.error as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "body: gzip") from e
    if len(out) > OTLP_MAX_INFLATED:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "body: too large")
    return out


def collect_evidence(c: ApiContainer, alert: Alert, now: datetime) -> tuple[Evidence, str | None]:
    """(근거, 조회 실패 코드). 조회가 실패해도 접수는 한다. 분류와 런북 안내는 알림 문구만으로도 된다."""
    ev = Evidence()
    try:
        collect_logs(c, alert, now, ev)
    except LokiError as e:
        log.warning("loki: %s", e)
        return ev, "LOKI_QUERY_FAILED"
    return ev, None


def collect_logs(c: ApiContainer, alert: Alert, now: datetime, ev: Evidence) -> None:
    needs = alert.kind.needs
    pod = alert.labels.get("pod")
    if Need.STACKTRACE in needs and c.loki:
        if exc := c.loki.latest_exception(alert.namespace, alert.app, alert.starts_at, now):
            ev.stacktrace, ev.request_id = exc.stacktrace, exc.request_id
        app_logs = f'{{namespace="{alert.namespace}", container="{alert.app}"}} | json'
        ev.exception_lines = c.loki.count(f'{app_logs} | logger="app.error"', alert.starts_at, now)
        ev.access_5xx = c.loki.count(f'{app_logs} | logger="app.access" | status >= 500', alert.starts_at, now)
    if Need.POD_LOGS in needs and pod:
        ev.pod = pod
    if Need.POD_LOGS in needs and c.loki and pod:
        ev.pod_logs = c.loki.pod_tail(alert.namespace, pod, alert.starts_at, now)
    if Need.POD_EVENTS in needs and c.loki and pod:
        ev.pod_events = c.loki.pod_events(alert.namespace, pod, alert.starts_at, now)


def last_deploy(c: ApiContainer, app: str) -> tuple[Deploy | None, str | None]:
    """(직전 배포, 조회 실패 코드)."""
    try:
        return deploy_from_history(app, c.infra.history(c.settings.deploy_history_depth)), None
    except (httpx.HTTPError, ImagesFileError) as e:
        log.warning("deploy history of %s failed: %s", app, e)
        return None, "INFRA_HISTORY_" + ("HTTP" if isinstance(e, httpx.HTTPError) else "INVALID")


SEVERITIES = {"critical", "warning", "info"}


def alert_fields(alert: Alert) -> dict:
    """이벤트의 alert, target 값. target 은 Loki 라벨과 같은 이름이다. 빈 라벨은 null, 모르는 심각도는 unknown 으로 남긴다."""
    severity = alert.labels.get("severity")
    target = {"cluster": alert.labels.get("cluster"), "namespace": alert.namespace, "app": alert.app,
              "container": alert.labels.get("container"), "pod": alert.labels.get("pod")}
    return {"alert": {"name": alert.name, "fingerprint": alert.fingerprint, "severity": severity if severity in SEVERITIES else "unknown",
                      "status": alert.status},
            "target": {k: v or None for k, v in target.items()}}


def severity_level(alert: Alert) -> str:
    return "ERROR" if alert.labels.get("severity") == "critical" else "WARN"



def accept(c: ApiContainer, inc: Incident) -> tuple[str, bool]:
    """(장애 ID, 중복 여부). 같은 에러가 알림 폭주로 여러 번 와도 분석은 한 번만 돈다.
    큐에 넣지 못하면 장애를 남기지 않는다. 남기면 다시 온 알림이 분석되지 않을 장애에 묶인다."""
    fp = fingerprint(inc)
    existing = c.queue.recent(fp)
    if existing is None:
        incident_id = uuid.uuid4().hex[:12]
        c.store.create(incident_id, fp, inc)
        try:
            existing = c.queue.enqueue_new(AnalyzeJob(incident_id=incident_id, fingerprint=fp, incident=inc), c.settings.dedupe_ttl_sec)
        except RedisError:
            c.store.discard(incident_id)
            raise
        if existing is None:
            c.metrics.received.labels(deduplicated="false").inc()
            return incident_id, False
        c.store.discard(incident_id)
    c.metrics.received.labels(deduplicated="true").inc()
    return existing, True


@asynccontextmanager
async def forwarding(app: FastAPI):
    """넘길 곳이 있으면 OTLP 원본을 넘기는 스레드를, 와치냥 웹 주소가 있으면 장애 알림을 보내는 스레드를 띄운다."""
    c: ApiContainer = app.state.container
    stop = threading.Event()
    if c.forwards("metrics") or c.forwards("logs"):
        threading.Thread(target=c.forwarder.run, args=(stop,), name="telemetry-forward", daemon=True).start()
    if c.settings.web_notify_url:
        threading.Thread(target=c.web_notifier.run, args=(stop,), name="web-notify", daemon=True).start()
    yield
    stop.set()


def create_app(container: ApiContainer | None = None) -> FastAPI:
    app = FastAPI(title="OPS-watch-nyang", version="0.1.0", lifespan=forwarding)
    app.state.container = container or ApiContainer()

    app.include_router(records.worker)
    app.include_router(records.approvals)

    @app.exception_handler(RedisError)
    def queue_unavailable(_request: Request, e: RedisError) -> JSONResponse:
        """보낸 쪽(Alertmanager)이 다시 보내게 한다."""
        log.error("redis: %s", e)
        return JSONResponse({"detail": "queue unavailable"}, status.HTTP_503_SERVICE_UNAVAILABLE)

    @app.exception_handler(psycopg.OperationalError)
    def database_unavailable(_request: Request, e: psycopg.OperationalError) -> JSONResponse:
        log.error("database: %s", e)
        return JSONResponse({"detail": "database unavailable"}, status.HTTP_503_SERVICE_UNAVAILABLE)

    @app.exception_handler(PrometheusError)
    def prometheus_unavailable(_request: Request, e: PrometheusError) -> JSONResponse:
        log.error("prometheus: %s", e)
        return JSONResponse({"detail": "prometheus unavailable"}, status.HTTP_503_SERVICE_UNAVAILABLE)

    @app.exception_handler(GuardrailError)
    def guardrail_unavailable(_request: Request, e: GuardrailError) -> JSONResponse:
        log.error("guardrail: %s", e)
        return JSONResponse({"detail": "guardrail unavailable"}, status.HTTP_503_SERVICE_UNAVAILABLE)

    @app.exception_handler(InvalidRead)
    def invalid_read(_request: Request, e: InvalidRead) -> JSONResponse:
        return JSONResponse({"detail": str(e)}, status.HTTP_422_UNPROCESSABLE_CONTENT)

    @app.get("/livez")
    def livez() -> dict:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz(c: ApiContainer = Depends(get_container)) -> dict:
        """DB 만 본다. Redis 가 멈춰도 저장은 받아야 해서 Pod 를 빼지 않는다. Redis 는 지표 dependency_up 으로 알린다."""
        with c.db.connection(timeout=2) as conn:
            conn.execute("SELECT 1")
        return {"status": "ok"}

    @app.get("/metrics", include_in_schema=False)
    def metrics(c: ApiContainer = Depends(get_container)) -> Response:
        return Response(c.metrics.render(), media_type=CONTENT_TYPE_LATEST)

    @app.post("/api/v1/alerts/alertmanager", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(allow("alertmanager"))])
    def alertmanager_webhook(payload: AlertmanagerPayload, c: ApiContainer = Depends(get_container)) -> dict:
        accepted, deduplicated, already_open, resolved = [], [], [], []
        now = datetime.now(timezone.utc)
        for alert in payload.alerts:
            fields = alert_fields(alert)
            repeated = {**fields, "alert": {**fields["alert"], "deduplicated": True}}
            # Alertmanager 는 해소 전까지 같은 알림을 다시 보낸다. 같은 알림(지문, 시작 시각)은 한 행만 남긴다
            same_alert = f"{alert.fingerprint}:{alert.starts_at.isoformat()}"
            if alert.status == "resolved":
                for incident_id in c.store.resolve_alert(alert.fingerprint, alert.ends_at or now):
                    try:
                        c.queue.enqueue(ResolvedJob(incident_id=incident_id, resolved_at=alert.ends_at or now))
                    except RedisError:
                        c.store.reopen_alert(incident_id)
                        raise
                    c.events.emit(Event("inf.alert.resolved", incident_id, key="resolved",
                                        occurred_at=alert.ends_at or now, **fields))
                    resolved.append(incident_id)
                continue
            if open_id := c.store.open_alert_incident(alert.fingerprint):
                c.events.emit(Event("inf.alert.deduplicated", open_id, key=same_alert,
                                    reason_code="open", **repeated))
                already_open.append(open_id)
                continue
            deploy, deploy_error = last_deploy(c, alert.app)
            evidence, loki_error = collect_evidence(c, alert, now)
            inc = Incident(alertname=alert.name, alert_fingerprint=alert.fingerprint, app=alert.app, namespace=alert.namespace,
                           severity=alert.labels.get("severity", "unknown"), message=alert.summary,
                           occurred_at=alert.starts_at, received_at=now, evidence=evidence,
                           deploy=deploy)
            incident_id, dup = accept(c, inc)
            if dup:
                c.events.emit(Event("inf.alert.deduplicated", incident_id, key=same_alert,
                                    reason_code="fingerprint", **repeated))
                deduplicated.append(incident_id)
                continue
            level = severity_level(alert)
            ev = inc.evidence
            c.events.emit(Event("inf.alert.received", incident_id, key=same_alert, level=level,
                                occurred_at=alert.starts_at, request_id=ev.request_id,
                                deploy=deploy and deploy.event_fields(), target=fields["target"],
                                alert={**fields["alert"], "group_size": len(payload.alerts), "deduplicated": False}))
            c.events.emit(Event("inf.incident.opened", incident_id, key="opened", level=level, **fields))
            c.events.emit(Event("inf.evidence.collected", incident_id, key="collected", request_id=ev.request_id,
                                deploy=deploy and deploy.event_fields(), **fields,
                                evidence={"has_stacktrace": ev.stacktrace is not None}))
            for source, error in (("deploy", deploy_error), ("loki", loki_error)):
                if error:
                    c.events.emit(Event("inf.evidence.lookup_failed", incident_id, key=f"lookup:{source}",
                                        outcome="failure", error_code=error, **fields))
            accepted.append(incident_id)
        return {"accepted": accepted, "deduplicated": deduplicated, "already_open": already_open, "resolved": resolved}

    @app.post("/api/v1/alerts/history", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(allow("alertmanager"))])
    def alert_history(payload: AlertmanagerPayload, c: ApiContainer = Depends(get_container)) -> None:
        """Alertmanager 가 Discord 로 보내는 모든 경보를 이력으로 남긴다. 장애를 만들거나 분석하지 않는다."""
        c.alert_history.save(payload.alerts)

    @app.post("/api/v1/events")
    def ingest_events(batch: EventBatch, sender: Caller = Depends(allow("worker", "approvals", "maemusae", "external")),
                      c: ApiContainer = Depends(get_container)) -> dict:
        """하나라도 틀리면 아무것도 저장하지 않고 틀린 항목 번호를 돌려준다.
        origin 을 붙여 와치냥의 다른 프로그램 이벤트를 대신 보낼 수 있는 것은 Loki 를 읽는 worker 뿐이다. 매무새는 직접 보낸다."""
        checked, rejected = [], []
        for index, item in enumerate(batch.events):
            service = CALLER_SERVICE[sender]
            if item.origin:
                service = ORIGIN_SERVICE.get((item.origin.namespace, item.origin.container)) if sender == "worker" else None
            try:
                check(item.event, service)
            except InvalidEvent as e:
                rejected.append({"index": index, "reason": str(e)})
                c.metrics.rejected.labels(service=service or "unknown", reason=str(e)).inc()
                continue
            checked.append(item.event)
        if rejected:
            log.warning("events rejected: sender=%s received=%d rejected=%s", sender, len(batch.events), rejected)
            raise HTTPException(status.HTTP_400_BAD_REQUEST, {"rejected": rejected})
        stored, opened = c.ingest(checked)
        log.info("events received: sender=%s received=%d stored=%d opened=%s names=%s", sender, len(batch.events), stored,
                 opened, sorted({e.get("event_name") for e in checked if isinstance(e, dict)}))
        return {"stored": stored, "received": len(batch.events), "opened": opened}

    @app.post("/api/v1/ingest/http-summary", status_code=status.HTTP_202_ACCEPTED)
    def http_summary(body: HttpSummary, sender: Caller = Depends(allow("maemusae", "external")), c: ApiContainer = Depends(get_container)) -> dict:
        if body.service != CALLER_SERVICE[sender]:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "service: origin")
        c.metrics.http_requests.labels(service=body.service).inc(body.requests)
        c.metrics.http_server_errors.labels(service=body.service).inc(body.server_errors)
        c.metrics.http_summary_received.labels(service=body.service).set_to_current_time()
        log.info("http summary received: service=%s window_end=%s requests=%d server_errors=%d",
                 body.service, body.window_end.isoformat(), body.requests, body.server_errors)
        return {"accepted": True}

    @app.post("/otlp/v1/{signal}")
    async def otlp(signal: SignalName, request: Request, sender: Caller = Depends(allow("maemusae")),
                   c: ApiContainer = Depends(get_container)) -> Response:
        """틀린 리소스 묶음은 버리고 나머지를 저장한다. 가리지 못하거나 DB 에 쓰지 못하면 503 이라 SDK 가 다시 보낸다."""
        if request.headers.get("content-type", "").split(";")[0].strip() != PROTOBUF:
            raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, f"content-type: {PROTOBUF}")
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > OTLP_MAX_BYTES:
                raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "body: too large")
        raw = bytes(body)
        encoding = request.headers.get("content-encoding", "identity").strip().lower()
        if encoding == "gzip":
            raw = inflate(raw)
        elif encoding != "identity":
            raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "content-encoding: gzip")
        service = CALLER_SERVICE[sender]
        # 지표 속성은 경로 틀과 상태 코드뿐이다. 가드레일이 멈춰도 5xx 지표는 받는다
        sanitize = c.guardrail.sanitize if c.guardrail and signal != "metrics" else None
        try:
            received = await run_in_threadpool(receive, signal, raw, service, c.forwards(signal), sanitize)
        except InvalidRequest as e:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e)) from e
        await run_in_threadpool(c.telemetry.save, signal, received)
        for reason, n in received.rejected.items():
            c.metrics.rejected.labels(service=service, reason=reason).inc(n)
        c.metrics.telemetry.labels(service=service, signal=signal).inc(len(received.rows))
        if received.rejected:
            log.warning("otlp rejected: signal=%s stored=%d rejected=%s", signal, len(received.rows), dict(received.rejected))
        return Response(response(signal, received.rejected), media_type=PROTOBUF)

    @app.post("/api/v1/security/{source}", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(allow("security_report", "external"))])
    def security_report(source: Source, body: SecurityReportIn, c: ApiContainer = Depends(get_container)) -> dict:
        try:
            findings = parse(source, body)
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"{source} report: {e}") from e
        run_id = c.security.record_run(source, body.target, body.run_url, findings)
        return {"run_id": run_id, "findings": len(findings)}

    @app.get("/api/v1/incidents", dependencies=[Depends(allow("fullstack"))])
    def list_incidents(day: date | None = None, analysis_status: str | None = Query(None, alias="status"),
                       limit: int = Query(50, ge=1, le=200), c: ApiContainer = Depends(get_container)) -> dict:
        return {"incidents": [i.model_dump(mode="json") for i in c.store.summaries(day, analysis_status, limit)]}

    @app.get("/api/v1/reports/daily/{day}", dependencies=[Depends(allow("fullstack"))])
    def daily_report(day: date, c: ApiContainer = Depends(get_container)) -> dict:
        """그날(한국 날짜) 시작한 장애와, 그날 9시에 올린 보안 일일 보고(9시 전 24시간). 보고가 아직 없으면 security 는 null."""
        security = c.security.report(day)
        return {"date": day.isoformat(),
                "incidents": [i.model_dump(mode="json") for i in c.store.summaries(day, None, 200)],
                "security": {k: security[k] for k in ("counts", "new_count", "summary", "top_actions", "posted_at")}
                if security and security["status"] == "posted" else None}

    @app.get("/api/v1/incidents/{incident_id}", dependencies=[Depends(allow("alertmanager", "approvals", "fullstack"))])
    def get_incident(incident_id: str, c: ApiContainer = Depends(get_container)) -> dict:
        record = c.store.get(incident_id)
        if record is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "incident not found")
        return {**record.model_dump(mode="json"), "actions": c.store.actions(incident_id),
                "history": c.store.history(incident_id)}

    @app.get("/api/v1/incidents/{incident_id}/traces", dependencies=[Depends(allow("fullstack"))])
    def get_incident_traces(incident_id: str, limit: int = Query(10, ge=1, le=50),
                            c: ApiContainer = Depends(get_container)) -> IncidentTraces:
        record = c.store.get(incident_id)
        if record is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "incident not found")
        return c.traces.incident(record, datetime.now(timezone.utc), limit)

    @app.get("/api/v1/traces/{trace_id}", dependencies=[Depends(allow("fullstack"))])
    def get_trace(trace_id: str, c: ApiContainer = Depends(get_container)) -> Trace:
        if (trace := c.traces.trace(trace_id)) is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "trace not found")
        return trace

    @app.get("/api/v1/reports/daily/{day}/traces", dependencies=[Depends(allow("fullstack"))])
    def daily_traces(day: date, service: str = "maemusae-api", c: ApiContainer = Depends(get_container)) -> DailyTraces:
        """그날(한국 날짜) 서버 span 의 경로별 요약."""
        if service not in SERVICES:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown service")
        return c.traces.daily(day, service, datetime.now(timezone.utc))

    @app.get("/api/v1/events", dependencies=[Depends(allow("fullstack"))])
    def list_events(start: AwareDatetime, end: AwareDatetime, category: list[Category] | None = Query(None),
                    service: list[Term] | None = Query(None), level: list[Level] | None = Query(None),
                    event_name: Term | None = None, incident_id: IncidentNo | None = None,
                    limit: int = Query(50, ge=1, le=200), cursor: str | None = None,
                    c: ApiContainer = Depends(get_container)) -> EventsPage:
        return c.event_reads.events(Window.of(start, end, EVENTS_MAX), limit, cursor, category, service, level, event_name,
                                    incident_id)

    @app.get("/api/v1/logs", dependencies=[Depends(allow("fullstack"))])
    def list_logs(start: AwareDatetime, end: AwareDatetime, service: str = "maemusae-api",
                  severity: list[Severity] | None = Query(None), request_id: Term | None = None, trace_id: TraceId | None = None,
                  limit: int = Query(50, ge=1, le=200), cursor: str | None = None,
                  c: ApiContainer = Depends(get_container)) -> LogsPage:
        if service not in SERVICES:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown service")
        return c.event_reads.logs(Window.of(start, end, LOGS_MAX), datetime.now(timezone.utc), limit, service, cursor, severity,
                                  request_id, trace_id)

    @app.get("/api/v1/metrics/summary", dependencies=[Depends(allow("fullstack"))])
    def metrics_summary(start: AwareDatetime, end: AwareDatetime, step: int = 3600, service: str = "maemusae-api",
                        c: ApiContainer = Depends(get_container)) -> MetricsSummary:
        if service not in SERVICES:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown service")
        return c.metric_reads.summary(window_of(start, end, step), step, service, datetime.now(timezone.utc))

    @app.get("/api/v1/incidents/{incident_id}/metrics", dependencies=[Depends(allow("fullstack"))])
    def get_incident_metrics(incident_id: str, c: ApiContainer = Depends(get_container)) -> IncidentMetrics:
        """5xx 통계. 저장한 결과가 있으면 그대로, 없으면 지금까지의 값을 계산해 준다."""
        if saved := c.store.metrics(incident_id):
            return IncidentMetrics.model_validate(saved)
        record = c.store.get(incident_id)
        if record is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "incident not found")
        return compute(c.prometheus, record, datetime.now(timezone.utc), "in_progress")

    return app


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
app = create_app()
