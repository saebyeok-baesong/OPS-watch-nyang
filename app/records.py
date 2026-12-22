"""통합 API 중 worker 와 승인 봇이 저장하는 주소. 보내는 쪽은 app/api_client.py 다.

worker 는 분석 결과를, 승인 봇은 조치를 남긴다. 서로의 것은 남기지 못한다.
"""
from datetime import date, datetime, timezone
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Body, Depends, HTTPException, status
from pydantic import BaseModel

from app.auth import allow, get_container
from app.container import ApiContainer
from app.incident_metrics import save_finished
from app.llm.cost import LlmCall, insert_call
from app.rag.ingest import DocumentChange, apply_change
from app.security.scans import record_scan

worker = APIRouter(prefix="/api/v1", dependencies=[Depends(allow("worker"))])
approvals = APIRouter(prefix="/api/v1", dependencies=[Depends(allow("approvals"))])

Action = Literal["rollback"]


class StatusIn(BaseModel):
    status: str
    report: str | None = None
    result: dict


class CardIn(BaseModel):
    channel_id: str
    message_id: str


class ActionStart(BaseModel):
    target: str
    approver: str
    attempt_id: UUID


class ActionFinish(BaseModel):
    status: str
    detail: str


class ReportIn(BaseModel):
    counts: dict[str, dict[str, int]]
    new_count: int
    summary: str
    top_actions: list[str]
    message_id: str


class SecurityNotifiedIn(BaseModel):
    notified_at: datetime | None = None


def found(ok: bool) -> dict:
    if not ok:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")
    return {}


@worker.put("/incidents/{incident_id}/status")
def set_status(incident_id: str, body: StatusIn, c: ApiContainer = Depends(get_container)) -> dict:
    return found(c.store.set_status(incident_id, body.status, body.report, body.result))


@worker.put("/incidents/{incident_id}/card")
def set_card(incident_id: str, body: CardIn, c: ApiContainer = Depends(get_container)) -> dict:
    return found(c.store.set_card(incident_id, body.channel_id, body.message_id))


@worker.post("/incidents/metrics/save-finished")
def save_finished_metrics(c: ApiContainer = Depends(get_container)) -> dict:
    return {"saved": save_finished(c.store, c.prometheus, datetime.now(timezone.utc))}


@worker.post("/llm-calls")
def add_llm_call(body: LlmCall, c: ApiContainer = Depends(get_container)) -> dict:
    insert_call(c.db, body)
    return {}


@worker.post("/documents")
def change_document(body: DocumentChange, c: ApiContainer = Depends(get_container)) -> dict:
    apply_change(c.db, body)
    return {}


@worker.put("/security/scans")
def add_scan(key: str, body: bytes = Body(b"", media_type="application/octet-stream"), c: ApiContainer = Depends(get_container)) -> dict:
    return record_scan(c.security, key, body, c.settings.infra_repo.split("/")[0])


@worker.post("/security/reports/{day}/claim")
def claim_report(day: date, c: ApiContainer = Depends(get_container)) -> dict:
    return {"claimed": c.security.claim_report(day)}


@worker.put("/security/reports/{day}")
def finish_report(day: date, body: ReportIn, c: ApiContainer = Depends(get_container)) -> dict:
    return found(c.security.finish_report(day, body.counts, body.new_count, body.summary, body.top_actions, body.message_id))


@worker.put("/security/incidents/{incident_id}/notified")
def mark_security_incident_notified(
    incident_id: str,
    body: SecurityNotifiedIn = SecurityNotifiedIn(),
    c: ApiContainer = Depends(get_container),
) -> dict:
    return found(c.sec_incidents.mark_notified(incident_id, body.notified_at))


@approvals.post("/incidents/{incident_id}/actions/{action}")
def start_action(incident_id: str, action: Action, body: ActionStart, c: ApiContainer = Depends(get_container)) -> dict:
    """처음 승인이면 started 가 참이다. 같은 장애의 같은 조치는 한 번만 실행한다."""
    if c.store.display_id(incident_id) is None:
        return found(False)
    return {"started": c.store.start_action(incident_id, action, body.target, body.approver, body.attempt_id)}


@approvals.put("/incidents/{incident_id}/actions/{action}")
def finish_action(incident_id: str, action: Action, body: ActionFinish, c: ApiContainer = Depends(get_container)) -> dict:
    return found(c.store.finish_action(incident_id, action, body.status, body.detail))
