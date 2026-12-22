"""worker 와 승인 봇이 통합 API 로 저장하는 쪽. 받는 쪽은 app/records.py 다.

worker 는 읽기를 DB 에서 직접 하고 저장만 여기로 보낸다. 승인 봇은 DB 에 접속하지 않고 읽기도 여기로 한다.
같은 요청을 두 번 보내도 결과가 같아서 응답을 받지 못하면 그대로 다시 보낸다.
"""
import logging
import time
import uuid
from collections.abc import Callable
from datetime import date, datetime
from urllib.parse import quote

import httpx

from app.core import retry
from app.core.store import IncidentReader, IncidentRecord
from app.llm.cost import LlmCall
from app.rag.ingest import DocumentChange
from app.security.incidents import SecIncidentReader
from app.security.store import SecurityReader

log = logging.getLogger(__name__)

WAIT_SEC = 10
EVENT_TIMEOUT_SEC = 2


class ApiUnavailable(Exception):
    """통합 API 에 닿지 않거나 저장소가 멈춰 있다."""


class ApiRefused(Exception):
    """통합 API 가 받았지만 저장하지 않았다. 같은 요청을 다시 보내도 같다."""

    def __init__(self, what: str, status: int):
        super().__init__(f"{what}: HTTP {status}")


class OpsApi:
    def __init__(self, http: httpx.Client, sleep: Callable[[float], None] = time.sleep):
        self.http = http
        self.sleep = sleep

    def send(self, method: str, path: str, *, attempts: int = 3, **kwargs) -> httpx.Response:
        what = f"{method} {path}"
        try:
            resp = retry.call(lambda: self.http.request(method, f"/api/v1{path}", **kwargs), what=what, attempts=attempts,
                              sleep=self.sleep)
        except httpx.TransportError as e:
            raise ApiUnavailable(f"{what}: {type(e).__name__}") from e
        if resp.status_code in retry.NOT_PROCESSED:
            raise ApiUnavailable(f"{what}: HTTP {resp.status_code}")
        return resp

    def save(self, method: str, path: str, **kwargs) -> dict:
        """통합 API 가 돌아올 때까지 기다린다. 저장하지 못한 채 다음 AI 호출로 넘어가면 비용을 모르는 채 상한을 넘긴다.
        기다리는 동안 worker 가 죽어도 큐 메시지는 남아 체크포인트부터 이어진다."""
        while True:
            try:
                resp = self.send(method, path, **kwargs)
            except ApiUnavailable as e:
                log.error("통합 API 를 기다린다. %s", e)
                self.sleep(WAIT_SEC)
                continue
            if resp.is_error:
                raise ApiRefused(f"{method} {path}", resp.status_code)
            return resp.json()

    def send_event(self, event: dict) -> None:
        """한 번만 보낸다. 실패하면 같은 줄을 Loki 에서 읽어 다시 보낸다."""
        self.http.post("/api/v1/events", json={"events": [{"event": event}]}, timeout=EVENT_TIMEOUT_SEC).raise_for_status()

    def save_call(self, call: LlmCall) -> None:
        self.save("POST", "/llm-calls", json=call.model_dump(mode="json"))

    def save_scan(self, key: str, body: bytes) -> dict:
        return self.save("PUT", "/security/scans", params={"key": key}, content=body, timeout=60,
                         headers={"Content-Type": "application/octet-stream"})

    def save_document(self, change: DocumentChange) -> None:
        self.save("POST", "/documents", json=change.model_dump(mode="json"))


class WorkerIncidents(IncidentReader):
    def __init__(self, pool, api: OpsApi):
        super().__init__(pool)
        self.api = api

    def set_status(self, incident_id: str, status: str, *, report: str | None = None, **result) -> None:
        self.api.save("PUT", f"/incidents/{incident_id}/status", json={"status": status, "report": report, "result": result})

    def set_card(self, incident_id: str, channel_id: str, message_id: str) -> None:
        self.api.save("PUT", f"/incidents/{incident_id}/card", json={"channel_id": channel_id, "message_id": message_id})


class WorkerSecurity(SecurityReader):
    def __init__(self, pool, api: OpsApi):
        super().__init__(pool)
        self.api = api

    def claim_report(self, day: date) -> bool:
        # worker 가 몇 초마다 묻는다. 이미 올린 날은 통합 API 까지 가지 않는다
        if (report := self.report(day)) and report["status"] == "posted":
            return False
        return self.api.save("POST", f"/security/reports/{day}/claim")["claimed"]

    def finish_report(self, day: date, counts: dict, new_count: int, summary: str, top_actions: list[str],
                      message_id: str) -> None:
        self.api.save("PUT", f"/security/reports/{day}", json={"counts": counts, "new_count": new_count, "summary": summary,
                                                               "top_actions": top_actions, "message_id": message_id})


class WorkerSecIncidents(SecIncidentReader):
    """보안 사건은 DB 에서 직접 읽고, Discord 알림 완료 기록만 통합 API 로 보낸다."""

    def __init__(self, pool, api: OpsApi):
        super().__init__(pool)
        self.api = api

    def mark_notified(self, incident_id: str, notified_at: datetime | None = None) -> None:
        body = {"notified_at": notified_at.isoformat()} if notified_at else {}
        self.api.save("PUT", f"/security/incidents/{quote(incident_id, safe='')}/notified", json=body)


class ApprovalIncidents:
    """승인 봇이 보는 장애. 저장하지 못하면 기다리지 않고 ApiUnavailable 을 올린다. 사람이 답을 기다린다."""

    def __init__(self, api: OpsApi):
        self.api = api
        self._display_ids: dict[str, str] = {}

    def _send(self, method: str, incident_id: str, rest: str = "", **kwargs) -> dict | None:
        """장애가 없으면 None."""
        resp = self.api.send(method, f"/incidents/{quote(incident_id, safe='')}{rest}", **kwargs)
        if resp.status_code == httpx.codes.NOT_FOUND:
            return None
        if resp.is_error:
            raise ApiUnavailable(f"{method} /incidents{rest}: HTTP {resp.status_code}")
        return resp.json()

    def get(self, incident_id: str) -> IncidentRecord | None:
        if (body := self._send("GET", incident_id)) is None:
            return None
        record = IncidentRecord.model_validate(body)
        self._display_ids[incident_id] = record.display_id
        return record

    def display_id(self, incident_id: str) -> str | None:
        if incident_id not in self._display_ids:
            try:
                self.get(incident_id)
            except ApiUnavailable:
                return None
        return self._display_ids.get(incident_id)

    def start_action(self, incident_id: str, action: str, target: str, approver: str) -> bool:
        body = self._send("POST", incident_id, f"/actions/{action}",
                          json={"target": target, "approver": approver, "attempt_id": str(uuid.uuid4())})
        return bool(body and body["started"])

    def finish_action(self, incident_id: str, action: str, status: str, detail: str) -> None:
        self._send("PUT", incident_id, f"/actions/{action}", attempts=8, json={"status": status, "detail": detail})
