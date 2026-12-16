"""승인 후 조치. 허용된 조치는 하나뿐이다: 승인 역할을 가진 사람이 Discord에서 승인하면 INFRA `images.yaml`에서
앱 이미지를 직전 digest로 되돌리는 PR을 열고 merge한다. Argo CD가 sync하고 self-heal은 켜 둔 채다.
롤백 App 키는 승인 봇만 갖는다(SPEC contracts/images-yaml.md). worker는 되돌릴 이미지만 장애 기록에 남긴다.

조치 대상과 이미지는 알림 라벨과 INFRA git 이력에서만 정한다. LLM 출력은 쓰지 않는다.
"""
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from zoneinfo import ZoneInfo

import yaml
from pydantic import BaseModel

from app.alerts import ALERT_KINDS
from app.api_client import ApiUnavailable
from app.deploys import ROLLBACK_MARK, ImagesFileError, parse_images
from app.incident import Incident
from app.llm.mask import mask
from app.sources.github import PullRequest

log = logging.getLogger(__name__)
ACTION = "rollback"


class RollbackPlan(BaseModel):
    app: str
    from_image: str
    to_image: str
    deployed_at: datetime


def short(image: str) -> str:
    return image.rsplit("@sha256:", 1)[-1][:12]


def propose(inc: Incident, apps: list[str], window: timedelta) -> RollbackPlan | None:
    """배포 직후에 시작된 장애이고 되돌릴 직전 이미지가 있을 때만. 분석 결과와 상관없이 빠른 완화로 제안한다."""
    kind, d = ALERT_KINDS.get(inc.alertname), inc.deploy
    if not (kind and kind.rollback and d and d.previous) or d.by_rollback:
        return None
    if inc.app not in apps or d.app != inc.app:
        return None
    if not timedelta(0) <= inc.occurred_at - d.deployed_at <= window:
        return None
    return RollbackPlan(app=d.app, from_image=d.image, to_image=d.previous, deployed_at=d.deployed_at)


def branch_name(incident_id: str, app: str) -> str:
    return f"ops/rollback-{incident_id}-{app}"


def pr_title(plan: RollbackPlan) -> str:
    return f"ops: {plan.app} 롤백 {short(plan.from_image)} -> {short(plan.to_image)}"


KST = ZoneInfo("Asia/Seoul")


def _kst(at: datetime) -> str:
    return at.astimezone(KST).strftime("%Y-%m-%d %H:%M:%S KST")


def _count(n: int | None) -> str:
    return "세지 못함" if n is None else f"{n}건"


def pr_body(display_id: str, inc: Incident, plan: RollbackPlan) -> str:
    """INFRA 는 공개 저장소다. 로그 원문은 넣지 않고 수치만 넣는다. 원문은 장애 기록에 있다."""
    ev, minutes = inc.evidence, int((inc.occurred_at - plan.deployed_at).total_seconds() // 60)
    return (f"장애 `{display_id}` ({inc.alertname})가 `{plan.app}` 배포 {minutes}분 뒤에 시작되어 직전 이미지로 되돌립니다.\n\n"
            f"- 지금: `{plan.from_image}`\n- 되돌릴 이미지: `{plan.to_image}`\n\n"
            "## 롤백 근거\n\n"
            "| 항목 | 값 |\n| --- | --- |\n"
            f"| 알림 | `{inc.alertname}` ({inc.severity}). 배포 직후 나면 롤백을 제안하는 알림이다 |\n"
            f"| 알림 내용 | {mask(inc.message)[:200].replace('|', '/')} |\n"
            f"| 배포 | {_kst(plan.deployed_at)} |\n"
            f"| 장애 시작 | {_kst(inc.occurred_at)} (배포 {minutes}분 뒤) |\n"
            f"| 예외 로그 | {_count(ev.exception_lines)} (알림 5분 전부터 접수까지) |\n"
            f"| 5xx 응답 | {_count(ev.access_5xx)} (같은 범위) |\n"
            f"| 스택트레이스 | {'있음' if ev.stacktrace else '없음'} |\n\n"
            "대상과 이미지는 알림 라벨과 이 저장소의 git 이력으로만 정했다. AI 분석 결과는 쓰지 않았다. "
            "로그 원문과 AI 분석은 와치냥 장애 기록에 있다.\n\n"
            "승인 역할을 가진 사람이 Discord 장애 알림에서 승인해 장애 대응 봇이 열고 merge합니다. Discord 승인이 사람 리뷰입니다.")


def merge_title(plan: RollbackPlan, number: int) -> str:
    return f"ops: {plan.app} 롤백 {ROLLBACK_MARK} (#{number})"


def open_pr(infra, incident_id: str, display_id: str, inc: Incident, plan: RollbackPlan) -> PullRequest:
    return infra.open_rollback_pr(branch_name(incident_id, plan.app), plan.app, plan.to_image, pr_title(plan),
                                  pr_body(display_id, inc, plan))


class Status(StrEnum):
    MERGED = "merged"
    FAILED = "failed"
    STALE = "stale"               # 제안 뒤 배포나 PR이 바뀌었다
    REJECTED = "rejected"         # PR이 images.yaml의 그 앱 한 줄만 바꾸는 모양이 아니다
    ALREADY = "already"
    NOT_ALLOWED = "not_allowed"
    NO_PROPOSAL = "no_proposal"
    NOT_CONFIGURED = "not_configured"   # 롤백 App 키가 없다
    UNKNOWN = "unknown"
    UNAVAILABLE = "unavailable"   # 통합 API 에 저장하지 못했다. merge 하지 않았다


@dataclass(frozen=True)
class Approval:
    status: Status
    detail: str = ""
    plan: RollbackPlan | None = None
    pr: PullRequest | None = None


def approve(store, infra, incident_id: str, approver: str, approver_roles: list[str], allowed_roles: list[str]) -> Approval:
    """버튼 값은 장애 ID뿐이다. 무엇을 merge할지는 장애 기록에서 다시 읽고, merge 직전에 배포가 그대로인지 다시 본다."""
    if not set(approver_roles) & set(allowed_roles):
        return Approval(Status.NOT_ALLOWED)
    try:
        record = store.get(incident_id)
    except ApiUnavailable as e:
        return Approval(Status.UNAVAILABLE, str(e))
    if record is None:
        return Approval(Status.UNKNOWN)
    raw = record.result.get("rollback_plan")
    if not raw:
        return Approval(Status.NO_PROPOSAL)
    if infra is None:
        return Approval(Status.NOT_CONFIGURED)
    plan = RollbackPlan.model_validate(raw)
    try:
        if not store.start_action(incident_id, ACTION, plan.app, approver):
            return Approval(Status.ALREADY, plan=plan)
    except ApiUnavailable as e:
        return Approval(Status.UNAVAILABLE, str(e), plan)

    result = _execute(infra, incident_id, record.display_id, record.incident, plan)
    try:
        store.finish_action(incident_id, ACTION, result.status, result.detail[-4000:])
    except ApiUnavailable:
        log.exception("%s 롤백 결과(%s)를 저장하지 못했다", incident_id, result.status)
    return result


def _execute(infra, incident_id: str, display_id: str, inc: Incident, plan: RollbackPlan) -> Approval:
    pr = None
    try:
        now = infra.current_images().get(plan.app)
        if now != plan.from_image:
            return Approval(Status.STALE, f"제안 뒤 {plan.app} 이미지가 바뀌었다(제안 {short(plan.from_image)}, 지금 {short(now or '-')}). merge하지 않았다", plan)
        pr = infra.pull(open_pr(infra, incident_id, display_id, inc, plan).number)
        if pr.merged:
            return Approval(Status.MERGED, f"PR #{pr.number}은 이미 merge되어 있다", plan, pr)
        if pr.state != "open":
            return Approval(Status.STALE, f"PR #{pr.number}이 닫혀 있다. merge하지 않았다", plan, pr)
        if problem := diff_problem(plan, pr.base_ref, infra.pull_files(pr.number), infra.branch, infra.path):
            return Approval(Status.REJECTED, f"PR #{pr.number}: {problem}. merge하지 않았다", plan, pr)
        ok, detail = infra.merge(pr.number, pr.head_sha, merge_title(plan, pr.number))
    except Exception as e:  # noqa: BLE001 - 실패도 조치 기록과 회신으로 남긴다
        return Approval(Status.FAILED, repr(e), plan, pr)
    if ok:
        return Approval(Status.MERGED, f"PR #{pr.number} merge {detail[:7]}. Argo CD sync 뒤 {short(plan.to_image)}로 돌아간다", plan, pr)
    return Approval(Status.FAILED, detail, plan, pr)


def _changed_lines(patch: str) -> tuple[list[str], list[str]]:
    lines = [ln for ln in patch.splitlines() if not ln.startswith(("@@", "\\"))]
    return [ln[1:] for ln in lines if ln.startswith("-")], [ln[1:] for ln in lines if ln.startswith("+")]


def _line_image(line: str) -> dict[str, str] | None:
    try:
        return parse_images(line)
    except (ImagesFileError, yaml.YAMLError):
        return None


def diff_problem(plan: RollbackPlan, base_ref: str, files: list, branch: str, path: str) -> str | None:
    """롤백 App은 리뷰 없이 merge할 수 있고, App 권한은 파일 단위로 좁힐 수 없다. 그래서 merge 직전에 PR 모양을 코드로 확인한다."""
    if base_ref != branch:
        return f"base가 {branch}가 아니라 {base_ref}다"
    if [(f.filename, f.status) for f in files] != [(path, "modified")]:
        return f"바뀐 파일이 {path} 하나가 아니다({', '.join(f'{f.filename}({f.status})' for f in files) or '없음'})"
    if not files[0].patch:
        return "diff를 읽지 못했다"
    removed, added = _changed_lines(files[0].patch)
    if (len(removed), len(added)) != (1, 1):
        return f"바뀐 줄이 한 줄이 아니다(지운 줄 {len(removed)}, 더한 줄 {len(added)})"
    if _line_image(removed[0]) != {plan.app: plan.from_image} or _line_image(added[0]) != {plan.app: plan.to_image}:
        return f"바뀐 줄이 {plan.app}의 {short(plan.from_image)} -> {short(plan.to_image)}가 아니다"
    return None
