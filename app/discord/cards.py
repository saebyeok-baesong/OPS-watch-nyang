"""Discord 메시지 본문을 만든다(순수 함수). 장애 하나에 메시지 하나, 보안 일일 보고 하나에 메시지 하나.

Discord 한도: embed 제목 256, 설명 4096, 필드 값 1024, 필드 25개, embed 합계 6000자, 버튼 라벨 80, custom_id 100.
"""
from dataclasses import dataclass

from app.graph.nodes import impact_summary
from app.incident import Incident
from app.rollback import RollbackPlan, short

TITLE_MAX, DESC_MAX, FIELD_MAX, LABEL_MAX = 256, 4096, 1024, 80
# 메시지는 한눈에 읽는 요약이다. 전문은 장애 조회 API의 report에 남는다
BODY_MAX = 400
APPROVE_PREFIX = "rollback:"


@dataclass(frozen=True)
class Look:
    emoji: str
    title: str
    color: int


LOOKS = {
    "runbook": Look("📘", "코드 수정 대상 아님 · 런북 안내", 0x3498DB),
    "analyzed": Look("🔎", "코드 수정 필요 · 원인 분석", 0xE67E22),
    "fix_proposed": Look("🛠️", "코드 수정 필요 · 원인 분석과 수정안", 0xE67E22),
    "budget_exceeded": Look("💸", "LLM 비용 상한 도달 · 담당자 확인", 0x95A5A6),
    "llm_unavailable": Look("📡", "AI 분석 불가(외부 호출 실패) · 런북 안내", 0x95A5A6),
    "failed": Look("❌", "자동 분석 실패 · 담당자 확인", 0xE74C3C),
}
SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _field(name: str, value: str, inline: bool = False) -> dict:
    return {"name": name, "value": clip(value or "-", FIELD_MAX), "inline": inline}


def _evidence(inc: Incident) -> str:
    ev, lines = inc.evidence, []
    if ev.stacktrace:
        last = [line for line in ev.stacktrace.strip().splitlines() if line.strip()][-1]
        lines.append(f"`{clip(last, 200)}`" + (f" · request_id `{ev.request_id}`" if ev.request_id else ""))
    lines += [f"이벤트: {clip(e, 150)}" for e in ev.pod_events[-3:]]
    if ev.pod_logs and not ev.stacktrace:
        last = [line for line in ev.pod_logs.strip().splitlines() if line.strip()]
        if last:
            lines.append(f"마지막 로그: `{clip(last[-1], 200)}`")
    if d := inc.deploy:
        minutes = (inc.occurred_at - d.deployed_at).total_seconds() / 60
        lines.append(f"배포: `{short(d.image)}` ({minutes:.0f}분 전)" + (f", 직전 `{short(d.previous)}`" if d.previous else ""))
    return "\n".join(lines)


def _runbooks(docs: list[dict], base_url: str) -> str:
    ids = list(dict.fromkeys(d["doc_id"] for d in docs))[:5]
    return "\n".join(f"[{i}]({base_url.rstrip('/')}/{i})" for i in ids)


def incident_card(incident_id: str, state: dict, rollback: RollbackPlan | None, runbook_base_url: str) -> dict:
    inc = Incident.model_validate(state["incident"])
    outcome = state.get("outcome", "failed")
    look = LOOKS.get(outcome, Look("❓", outcome, 0x95A5A6))
    cls = state.get("classification") or {}
    cost = state.get("cost") or {}

    fields = [
        _field("앱", f"`{inc.app}` ({inc.namespace})", inline=True),
        _field("분류", f"{cls['category']} ({cls['confidence']:.2f})" if cls else "-", inline=True),
        _field("LLM 비용", f"${cost.get('usd', 0):.4f}", inline=True),
    ]
    if cls:
        fields.append(_field("요약", clip(cls["summary"], BODY_MAX)))
    if rc := state.get("root_cause"):
        steps = "\n".join(f"- {s}" for s in rc.get("next_steps", [])[:3])
        fields.append(_field("원인", clip(rc["root_cause"], BODY_MAX) + (f"\n{steps}" if steps else "")))
    if (fix := state.get("fix")) and (impact := state.get("impact")):
        src = state["source"]
        files = "\n".join(f"`{src['dir']}/{f['path']}` +{f['added']} -{f['removed']}" for f in state["diff"]["files"])
        fields.append(_field(f"수정안 (SERVICE `{src['sha'][:7]}`, 위험도 {fix['risk']})",
                             clip(fix["explanation"], BODY_MAX) + f"\n{files}"))
        fields.append(_field("영향 범위", "\n".join(impact_summary(impact))))
        fields.append(_field("diff", f"```diff\n{clip(fix['patch'], FIELD_MAX - 20)}\n```"))
    elif state.get("fix"):
        fields.append(_field("수정안", f"{state.get('fix_attempts', 0)}번 만들었지만 diff 형식이 아니어서 버렸다"))
    if evidence := _evidence(inc):
        fields.append(_field("근거", evidence))
    if docs := state.get("context_docs"):
        fields.append(_field("런북", _runbooks(docs, runbook_base_url)))
    if rollback:
        fields.append(_field("롤백 제안", f"`{rollback.app}` `{short(rollback.from_image)}` -> `{short(rollback.to_image)}`"))
    if state.get("error"):
        fields.append(_field("중단 사유", clip(state["error"], BODY_MAX)))

    embed = {
        "title": clip(f"{look.emoji} {look.title}", TITLE_MAX),
        "description": clip(f"`{inc.message.splitlines()[0]}`", 600),
        "color": look.color,
        "fields": fields,
        "footer": {"text": f"incident {incident_id} · {inc.alertname}"},
        "timestamp": inc.occurred_at.isoformat(),
    }
    message = {"content": clip(f"{look.emoji} {inc.app} · {inc.message.splitlines()[0]}", 200), "embeds": [embed],
               "allowed_mentions": {"parse": []}}
    if rollback:
        message["components"] = [approve_row(incident_id, rollback)]
    return message


def approve_row(incident_id: str, rollback: RollbackPlan) -> dict:
    """버튼 값은 장애 ID뿐이다. 무엇을 되돌릴지는 승인 봇이 장애 기록에서 다시 읽는다."""
    return {"type": 1, "components": [
        {"type": 2, "style": 4, "custom_id": f"{APPROVE_PREFIX}{incident_id}",
         "label": clip(f"롤백 승인: {rollback.app} -> {short(rollback.to_image)}", LABEL_MAX)},
    ]}


def reply(text: str) -> dict:
    return {"content": clip(text, 1900), "allowed_mentions": {"parse": []}}


def security_card(report_date: str, counts: dict[str, dict[str, int]], new_count: int, summary: str,
                  top_actions: list[str]) -> dict:
    """counts: 도구 -> 심각도 -> 건수. 새 결과가 없으면 초록색으로 '이상 없음'이 보이게 한다."""
    worst = next((s for s in SEVERITY_ORDER if any(c.get(s) for c in counts.values())), None)
    color = {"CRITICAL": 0xE74C3C, "HIGH": 0xE67E22}.get(worst, 0x2ECC71)
    fields = [
        _field(source, " · ".join(f"{s} {c[s]}" for s in SEVERITY_ORDER if c.get(s)) or "0", inline=True)
        for source, c in sorted(counts.items())
    ]
    fields.append(_field("오늘 처음 나온 결과", f"{new_count}건"))
    fields.append(_field("요약", clip(summary, BODY_MAX)))
    if top_actions:
        fields.append(_field("먼저 할 일", "\n".join(f"- {a}" for a in top_actions[:5])))
    embed = {"title": f"🛡️ 보안 일일 보고 · {report_date}", "color": color, "fields": fields[:25]}
    return {"content": f"🛡️ 보안 일일 보고 {report_date}", "embeds": [embed], "allowed_mentions": {"parse": []}}


SEC_INCIDENT_LOOKS = {
    "P1": Look("🚨", "P1 긴급 (CRITICAL)", 0xE74C3C),
    "P2": Look("⚠️", "P2 중요 (HIGH)", 0xE67E22),
    "P3": Look("⚡", "P3 주의 (MEDIUM)", 0xF1C40F),
    "P4": Look("ℹ️", "P4 일상 (LOW)", 0x3498DB),
}


def _short_ref(ref: str | None) -> str | None:
    if not ref:
        return None
    return ref if len(ref) <= 22 else f"{ref[:18]}…"


def security_incident_card(incident: dict) -> dict:
    """실시간 보안 사건 1건에 대한 Discord Embed 경보 카드를 만든다."""
    severity = str(incident.get("severity") or "P2")
    look = SEC_INCIDENT_LOOKS.get(severity, SEC_INCIDENT_LOOKS["P2"])
    incident_id = str(incident["incident_id"])
    rule_id = str(incident["rule_id"])
    title = str(incident.get("title") or incident.get("rule_name") or rule_id)
    service = str(incident.get("service") or "-")
    sla_min = incident.get("notify_sla_minutes")
    sla_text = f"{sla_min}분 이내" if isinstance(sla_min, int) else "-"

    detail_body = incident.get("detail_body") or {}
    event = detail_body.get("event") if isinstance(detail_body, dict) else None
    sec = (event.get("security") or {}) if isinstance(event, dict) else {}
    actor = (event.get("actor") or {}) if isinstance(event, dict) else {}
    err = (event.get("error") or {}) if isinstance(event, dict) else {}

    fields = [
        _field("사건 번호", f"`{incident_id}`", inline=True),
        _field("서비스", f"`{service}`", inline=True),
        _field("심각도 · SLA", f"`{look.title}` · {sla_text}", inline=True),
        _field("대응 수준", f"`{incident.get('response_level') or '-'}` · 범위 `{incident.get('block_scope') or '-'}`", inline=True),
    ]
    if isinstance(event, dict) and event.get("event_name"):
        ev_line = f"`{event['event_name']}`"
        if err.get("code"):
            ev_line += f" · 오류 `{err['code']}`"
        fields.append(_field("탐지 이벤트", ev_line, inline=True))

    obs_lines: list[str] = []
    if ref := _short_ref(sec.get("subject_ref") or actor.get("ref")):
        obs_lines.append(f"• 대상/계정: `{ref}`")
    if ref := _short_ref(sec.get("ip_ref")):
        obs_lines.append(f"• 출처 IP: `{ref}`")
    if ref := _short_ref(sec.get("resource_ref")):
        rtype = f" ({sec['resource_type']})" if sec.get("resource_type") else ""
        obs_lines.append(f"• 대상 자원{rtype}: `{ref}`")
    if sec.get("failed_count") is not None:
        obs_lines.append(f"• 누적 실패: `{sec['failed_count']}회`")
    if sec.get("revoked_count") is not None:
        obs_lines.append(f"• 폐기 토큰: `{sec['revoked_count']}건`")
    if obs_lines:
        fields.append(_field("관측 정보 (Zero-PII)", "\n".join(obs_lines)))

    action_summary = incident.get("auto_action_summary") or (detail_body.get("auto_action") if isinstance(detail_body, dict) else "")
    if action_summary:
        fields.append(_field("권고 / 조치 요약", clip(str(action_summary), BODY_MAX)))

    detected_at = incident.get("detected_at")
    ts = detected_at.isoformat() if hasattr(detected_at, "isoformat") else (str(detected_at) if detected_at else None)

    embed = {
        "title": clip(f"{look.emoji} [{rule_id}] {title}", TITLE_MAX),
        "description": clip(f"서비스 `{service}`에서 보안 사건 `{incident_id}`이(가) 탐지되었습니다.", DESC_MAX),
        "color": look.color,
        "fields": fields[:25],
        "footer": {"text": f"WatchNyang 보안 경보 · {incident_id}"},
    }
    if ts:
        embed["timestamp"] = ts

    return {
        "content": clip(f"{look.emoji} [{severity}] {rule_id} · {title} (`{service}`)", 200),
        "embeds": [embed],
        "allowed_mentions": {"parse": []},
    }
