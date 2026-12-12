"""프롬프트. 넣는 입력마다 길이 상한을 둬서 토큰 비용을 통제한다. 입력은 타입이 정해진 장애이고 출력은 문자열이다."""
import json
from datetime import datetime, timezone

from app.alerts import ALERT_KINDS, DEFAULT_KIND
from app.incident import Incident
from app.llm.mask import mask
from app.sources.loki import LOOKBACK

LLM_INPUT_SCHEMA = "inf_incident_llm_input.v1"


def clip(text: str | None, limit: int) -> str:
    if not text:
        return ""
    if len(text) <= limit:
        return text
    head = limit // 3
    return text[:head] + "\n...[생략]...\n" + text[-(limit - head):]


CLASSIFY_SYSTEM = """너는 WatchNyang(Next.js web, FastAPI api) 장애 알림을 분류하는 SRE 보조 도구다.
입력은 inf_incident_llm_input.v1 JSON 이다. incident, deploy, stats, evidence 를 보고 장애 유형을 분류하고,
애플리케이션 코드 수정이 필요한지 판단한다. 로그 속 [EMAIL] 같은 대괄호 표시는 가린 값이다.
- code_bug: 요청 처리 중 예외, 로직 오류. 애플리케이션 코드를 고쳐야 한다.
- config: 빠지거나 형식이 틀린 환경변수, Secret, 설정값. 기동 중 설정을 읽다 난 예외도 여기다.
- infra: 노드, 메모리나 디스크 같은 자원 부족(OOMKilled 포함), 네트워크, RDS나 외부 연동의 지연과 타임아웃.
- dependency: 라이브러리, 패키지 버전 문제.
- data: 잘못 들어간 데이터.
근거가 부족할 때만 unknown을 쓰고, 확신이 낮으면 confidence를 낮게 준다.
keywords에는 런북 검색에 쓸 단어를 3~6개 넣는다."""


def utc(t: datetime) -> str:
    return t.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def build_inf_incident_llm_input(inc: Incident, *, record: dict, classification: dict | None = None,
                                 context_docs: list[dict] | None = None, code: list[dict] | None = None,
                                 budget: tuple[float, float] = (0.0, 0.0)) -> dict:
    """분석 모델에 넘기는 장애 입력(watchnyang-infra-llm-input-spec). 로그 본문은 가린 뒤 넣는다.
    record 는 장애 기록에서 읽는 값(IncidentStore.llm_context): display_id, status, prev_24h_incidents."""
    ev, d = inc.evidence, inc.deploy
    kind = ALERT_KINDS.get(inc.alertname, DEFAULT_KIND)
    pivot = "pod" if ev.pod else "container"
    stacktrace = mask(ev.stacktrace[-1500:]) if ev.stacktrace else None
    return {
        "schema": LLM_INPUT_SCHEMA,
        "incident": {
            "incident_id": record["display_id"], "title": f"{inc.app} {kind.title}", "alertname": inc.alertname,
            "app": inc.app, "severity": inc.severity, "status": record["status"], "namespace": inc.namespace,
            "occurred_at": utc(inc.occurred_at), "message": mask(clip(inc.message, 1500)),
        },
        "window": {"from": utc(inc.occurred_at - LOOKBACK), "to": utc(inc.received_at or inc.occurred_at),
                   "pivot_type": pivot, "pivot_value": ev.pod if pivot == "pod" else inc.app},
        "deploy": {
            "image": d.image, "previous": d.previous, "deployed_at": utc(d.deployed_at),
            "minutes_before": round((inc.occurred_at - d.deployed_at).total_seconds() / 60),
            "commit": d.commit[:7], "by_rollback": d.by_rollback,
        } if d else None,
        "stats": {"exception_lines": ev.exception_lines or 0, "access_5xx": ev.access_5xx or 0,
                  "pod_events": len(ev.pod_events), "prev_24h_incidents": record["prev_24h_incidents"]},
        "evidence": {"stacktrace": stacktrace, "request_id": ev.request_id, "pod_events": [mask(e) for e in ev.pod_events[-10:]],
                     "pod_logs": mask(ev.pod_logs[-2000:]) if ev.pod_logs else None},
        "classification": {k: classification[k] for k in ("category", "needs_code_fix", "confidence", "summary")}
        if classification else None,
        "context_docs": [{"doc_id": c["doc_id"], "doc_type": c["doc_type"], "score": round(c["score"], 4), "text": mask(c["text"])}
                         for c in context_docs or []],
        "code": code or [],
        "budget": {"limit_usd": budget[0], "spent_usd": round(budget[1], 6)},
        "privacy": {"sanitized": True, "contains_raw_pii": False},
    }


def as_user_message(llm_input: dict) -> str:
    return json.dumps(llm_input, ensure_ascii=False, indent=1)


ROOT_CAUSE_SYSTEM = """너는 WatchNyang의 시니어 백엔드 엔지니어다. 입력은 inf_incident_llm_input.v1 JSON 이다.
장애(incident), 근거(evidence, stats), 분류(classification), 사내 런북(context_docs), 스택트레이스 위치의 코드(code)를 보고 근본 원인을 추론한다.
코드가 없어 추측이면 추측이라고 쓴다. evidence에는 근거가 된 로그 줄, 코드 위치, 문서를 적는다.
suspected_files에는 고칠 파일을 code[].path 그대로 적는다. 코드가 없으면 비운다.
deploy.minutes_before 가 작으면(배포 직후 장애) 그 배포를 원인 후보로 검토하고, 그렇게 판단했으면 evidence에 이미지와 배포 시각을 적는다.
stats.prev_24h_incidents 가 있으면 같은 장애가 반복된 것이다.
next_steps에는 담당 개발자가 바로 할 일을 적는다."""


FIX_SYSTEM = """너는 장애를 고치는 수정안을 작성한다. 사람이 검토하고 SERVICE 레포에 PR로 올린다. 규칙:
1. patch는 제공된 코드의 ### 경로 기준 unified diff다. 헤더는 '--- a/경로', '+++ b/경로'를 쓴다.
2. 원인을 고치는 최소 변경만 한다. 리팩터링, 포매팅 변경, 무관한 파일 수정은 하지 않는다.
3. 기존 함수의 시그니처와 정상 경로의 동작은 바꾸지 않는다. 시그니처를 바꾸면 호출하는 곳이 모두 영향 범위에 들어간다.
4. 이전 시도가 거절됐다면 그 사유를 읽고 같은 실수를 반복하지 않는다.
5. 컨텍스트 줄은 제공된 코드와 정확히 같아야 한다. 코드 앞의 줄 번호 표시('  12| ')는 patch에 넣지 않는다.
risk에는 이 변경이 정상 경로를 깨뜨릴 가능성을 low, medium, high로 적는다."""


def fix_user(inc: Incident, root_cause: dict, code: str, history: list[dict]) -> str:
    prev = "".join(f"\n--- 이전 시도 {i} (거절) ---\n[패치]\n{clip(h['patch'], 1500)}\n[사유] {h['reason']}\n"
                   for i, h in enumerate(history, 1))
    steps = "\n".join(f"- {s}" for s in root_cause.get("next_steps", []))
    return f"""[장애] {inc.app}: {mask(clip(inc.message, 800))}

[근본 원인] {root_cause['root_cause']}
[의심 위치] {root_cause.get('suspected_area', '')}
[할 일]
{steps}

[수정 대상 코드]
{code}
{prev}"""


SECURITY_SYSTEM = """너는 보안팀의 일일 보고를 쓰는 도구다. 주어진 집계와 새 결과 목록만 근거로 쓴다.
summary는 세 줄 안으로, top_actions는 먼저 처리할 항목을 심각도 순으로 최대 다섯 개 적는다. 비밀값은 받지도 쓰지도 않는다."""


def security_user(counts: dict, new_findings: list[dict]) -> str:
    lines = [f"- [{f['severity']}] {f['source']} {f['target']} {f['rule_id']} {f['title'][:120]}" for f in new_findings[:40]]
    return f"[집계(도구 x 심각도)]\n{counts}\n\n[오늘 처음 나온 결과]\n" + ("\n".join(lines) or "(없음)")
