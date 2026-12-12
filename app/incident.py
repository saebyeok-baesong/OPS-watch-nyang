"""장애 한 건과 큐 메시지의 모양. API가 만들고 워커와 승인 봇이 읽는다."""
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, Field

from app.events import utc_ms


class Deploy(BaseModel):
    """알림 시점에 INFRA `images.yaml`이 가리키던 이미지와 그 직전 이미지(contracts/images-yaml.md)."""

    app: str
    image: str
    previous: str | None
    deployed_at: datetime
    commit: str
    by_rollback: bool = False

    def event_fields(self) -> dict:
        """이벤트 로그의 deploy 값(app/events.py)."""
        return {"image": self.image, "previous": self.previous, "commit": self.commit[:7],
                "deployed_at": utc_ms(self.deployed_at), "by_rollback": self.by_rollback}


class Evidence(BaseModel):
    stacktrace: str | None = None
    request_id: str | None = None
    # 조회 범위(알림 5분 전 ~ 접수) 안의 줄 수. Loki 가 센 값이고 None 이면 세지 못했다
    exception_lines: int | None = None
    access_5xx: int | None = None
    pod: str | None = None  # Pod 로그, 이벤트를 모은 Pod. 없으면 컨테이너(앱) 기준으로 모았다
    pod_logs: str | None = None
    pod_events: list[str] = Field(default_factory=list)


class Incident(BaseModel):
    alertname: str
    alert_fingerprint: str
    app: str
    namespace: str
    severity: str
    message: str
    occurred_at: datetime
    received_at: datetime | None = None  # OPS 가 받은 시각. 근거 조회 범위의 끝
    evidence: Evidence = Field(default_factory=Evidence)
    deploy: Deploy | None = None


class AnalyzeJob(BaseModel):
    kind: Literal["analyze"] = "analyze"
    incident_id: str
    fingerprint: str
    incident: Incident


class ResolvedJob(BaseModel):
    """알림이 해소됐다. 메시지에 해소 확인을 남긴다."""

    kind: Literal["resolved"] = "resolved"
    incident_id: str
    resolved_at: datetime


QueueJob = Annotated[AnalyzeJob | ResolvedJob, Field(discriminator="kind")]
