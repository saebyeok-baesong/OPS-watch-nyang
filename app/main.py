"""통합 API. Alertmanager 알림(3단계 접수), 보안 스캔 결과, 공통 형식 이벤트를 받는다.

알림은 근거(스택트레이스, Pod 로그와 이벤트, 직전 배포)를 붙여 큐에 넣고 바로 202를 돌려준다.
보안 결과는 비밀값을 버리고 security 스키마에 쌓는다. 요약은 워커가 하루에 한 번 한다.
실행: uvicorn app.main:app
"""
import hmac
import logging
import uuid
from datetime import datetime, timezone

import httpx
import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST
from redis.exceptions import RedisError

from app.alerts import Alert, AlertmanagerPayload, Need
from app.container import Container
from app.core.fingerprint import fingerprint
from app.deploys import ImagesFileError, deploy_from_history
from app.events import Event
from app.incident import AnalyzeJob, Deploy, Evidence, Incident, ResolvedJob
from app.ingest import ORIGIN_SERVICE, EventBatch, InvalidEvent, check, history_row
from app.security.findings import SecurityReportIn, Source, parse

log = logging.getLogger("api")


def collect_evidence(c: Container, alert: Alert, now: datetime) -> Evidence:
    """조회가 실패해도 접수는 한다. 각 클라이언트가 실패를 None이나 빈 목록으로 돌려준다."""
    needs, ev = alert.kind.needs, Evidence()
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
    if Need.POD_EVENTS in needs and c.kube and pod:
        ev.pod_events = c.kube.pod_events(alert.namespace, pod)
    return ev


def last_deploy(c: Container, app: str) -> tuple[Deploy | None, str | None]:
    """(직전 배포, 조회 실패 코드)."""
    if c.infra is None:
        return None, None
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



def accept(c: Container, inc: Incident) -> tuple[str, bool]:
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


def create_app(container: Container | None = None) -> FastAPI:
    app = FastAPI(title="OPS-watch-nyang", version="0.1.0")
    app.state.container = container or Container()

    def get_container(request: Request) -> Container:
        return request.app.state.container

    def bearer(expected: str, authorization: str) -> None:
        token = authorization.removeprefix("Bearer ").strip()
        if not hmac.compare_digest(token.encode(), expected.encode()):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token")

    def alertmanager_auth(authorization: str = Header(default=""), c: Container = Depends(get_container)) -> None:
        bearer(c.settings.alertmanager_token, authorization)

    def security_auth(authorization: str = Header(default=""), c: Container = Depends(get_container)) -> None:
        bearer(c.settings.security_report_token, authorization)

    @app.exception_handler(RedisError)
    def queue_unavailable(_request: Request, e: RedisError) -> JSONResponse:
        """보낸 쪽(Alertmanager)이 다시 보내게 한다."""
        log.error("redis: %s", e)
        return JSONResponse({"detail": "queue unavailable"}, status.HTTP_503_SERVICE_UNAVAILABLE)

    def event_sender(authorization: str = Header(default=""), c: Container = Depends(get_container)) -> str:
        """토큰 주인의 service 이름."""
        s = c.settings
        token = authorization.removeprefix("Bearer ").strip().encode()
        for expected, service in ((s.worker_token, "watchnyang-ops-worker"), (s.approvals_token, "watchnyang-ops-approvals")):
            if hmac.compare_digest(token, expected.encode()):
                return service
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token")

    @app.get("/livez")
    def livez() -> dict:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz(c: Container = Depends(get_container)) -> dict:
        """DB 만 본다. Redis 가 멈춰도 저장은 받아야 해서 Pod 를 빼지 않는다. Redis 는 지표 dependency_up 으로 알린다."""
        try:
            with c.db.connection(timeout=2) as conn:
                conn.execute("SELECT 1")
        except psycopg.Error as e:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "database unavailable") from e
        return {"status": "ok"}

    @app.get("/metrics", include_in_schema=False)
    def metrics(c: Container = Depends(get_container)) -> Response:
        return Response(c.metrics.render(), media_type=CONTENT_TYPE_LATEST)

    @app.post("/api/v1/alerts/alertmanager", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(alertmanager_auth)])
    def alertmanager_webhook(payload: AlertmanagerPayload, c: Container = Depends(get_container)) -> dict:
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
            inc = Incident(alertname=alert.name, alert_fingerprint=alert.fingerprint, app=alert.app, namespace=alert.namespace,
                           severity=alert.labels.get("severity", "unknown"), message=alert.summary,
                           occurred_at=alert.starts_at, received_at=now, evidence=collect_evidence(c, alert, now),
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
            if deploy_error:
                c.events.emit(Event("inf.evidence.lookup_failed", incident_id, key="lookup:deploy",
                                    outcome="failure", error_code=deploy_error, **fields))
            accepted.append(incident_id)
        return {"accepted": accepted, "deduplicated": deduplicated, "already_open": already_open, "resolved": resolved}

    @app.post("/api/v1/events")
    def ingest_events(batch: EventBatch, sender: str = Depends(event_sender), c: Container = Depends(get_container)) -> dict:
        """하나라도 틀리면 아무것도 저장하지 않고 틀린 항목 번호를 돌려준다.
        origin 을 붙여 다른 프로그램의 이벤트를 대신 보낼 수 있는 것은 Loki 를 읽는 worker 뿐이다."""
        rows, rejected = [], []
        for index, item in enumerate(batch.events):
            service = sender
            if item.origin:
                service = ORIGIN_SERVICE.get((item.origin.namespace, item.origin.container)) if sender == "watchnyang-ops-worker" else None
            try:
                check(item.event, service)
            except InvalidEvent as e:
                rejected.append({"index": index, "reason": str(e)})
                c.metrics.rejected.labels(service=service or "unknown", reason=str(e)).inc()
                continue
            if row := history_row(item.event):
                rows.append(row)
        if rejected:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, {"rejected": rejected})
        return {"stored": c.event_store.save(rows), "received": len(batch.events)}

    @app.post("/api/v1/security/{source}", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(security_auth)])
    def security_report(source: Source, body: SecurityReportIn, c: Container = Depends(get_container)) -> dict:
        try:
            findings = parse(source, body)
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"{source} report: {e}") from e
        run_id = c.security.record_run(source, body.target, body.run_url, findings)
        return {"run_id": run_id, "findings": len(findings)}

    @app.get("/api/v1/incidents/{incident_id}", dependencies=[Depends(alertmanager_auth)])
    def get_incident(incident_id: str, c: Container = Depends(get_container)) -> dict:
        record = c.store.get(incident_id)
        if record is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "incident not found")
        return {"incident_id": record.id, "status": record.status, "fingerprint": record.fingerprint,
                "incident": record.incident.model_dump(mode="json"), "actions": c.store.actions(incident_id), **record.result}

    return app


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
app = create_app()
