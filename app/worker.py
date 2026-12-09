"""큐 소비 워커(4단계 분석, 5단계 보고). 메시지 하나가 LangGraph 실행 한 번이다. 기다리는 틈에 보안 일일 보고를 챙긴다.

실행: python -m app.worker
"""
import logging
import os
import signal
import socket
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import RedisError

from app import rollback
from app.container import Container
from app.core.queue import IncidentQueue
from app.discord import cards
from app.events import Event
from app.graph.workflow import RECURSION_LIMIT
from app.incident import AnalyzeJob, QueueJob, ResolvedJob
from app.llm.router import TASK_TIER, Tier
from app.rag.loader import load_markdown_dir

log = logging.getLogger("worker")
KNOWLEDGE_DIR = "knowledge"


def run_graph(c: Container, job: AnalyzeJob) -> tuple[dict, list[str]]:
    """체크포인트가 있으면 남은 단계부터 잇는다. 두 번째 값은 이어서 시작한 단계(새로 시작하면 빈 목록)."""
    config = {"configurable": {"thread_id": job.incident_id}, "recursion_limit": RECURSION_LIMIT}
    snapshot = c.graph.get_state(config)
    if snapshot and snapshot.next:
        return c.graph.invoke(None, config), list(snapshot.next)
    if snapshot and snapshot.values.get("report"):
        # 그래프는 끝났고 저장이나 메시지 게시 전에 워커가 죽었다
        return snapshot.values, ["(완료)"]
    initial = {"incident_id": job.incident_id, "incident": job.incident.model_dump(mode="json"), "fingerprint": job.fingerprint,
               "record": c.store.llm_context(job.incident_id)}
    return c.graph.invoke(initial, config), []


# llm_calls.task -> (이벤트, 화면 제목)
AI_EVENTS = {"classify": ("inf.ai.classified", "장애 분류"), "root_cause": ("inf.ai.root_cause_analyzed", "원인 분석"),
             "generate_fix": ("inf.ai.fix_generated", "수정안 생성")}
CLOSE_REASON = {"budget_exceeded": "budget", "llm_unavailable": "llm_unavailable"}


def target_of(job: AnalyzeJob) -> dict:
    inc = job.incident
    return {"namespace": inc.namespace, "app": inc.app}


def emit_ai_steps(c: Container, job: AnalyzeJob, final: dict) -> None:
    """LLM 호출 기록마다 AI 단계 이벤트 하나. 호출 ID 가 키라 다시 처리해도 행이 늘지 않는다."""
    attempts, target = 0, target_of(job)
    calls = c.cost.calls(job.incident_id)
    for call in calls:
        if call["task"] not in AI_EVENTS:
            continue
        name, title = AI_EVENTS[call["task"]]
        if call["task"] == "generate_fix":
            attempts += 1
            title = f"{title} {attempts}차"
        heavy = TASK_TIER.get(call["task"]) is Tier.HEAVY
        c.events.emit(Event(
            name, title, job.incident_id, key=f"llm:{call['id']}", occurred_at=call["created_at"],
            actor_label="AI 고성능 모델" if heavy else "AI 경량 모델", model=call["model"], llm_call_id=call["id"],
            target=target,
            ai={"node": call["task"], "model": call["model"], "tokens_in": call["tokens_in"], "tokens_out": call["tokens_out"],
                "usd": float(call["usd"] or 0), "cache_hit": call["cache_hit"], "llm_call_id": call["id"]},
        ))
        if call["task"] == "classify" and final.get("context_docs") is not None:
            docs = final["context_docs"]
            c.events.emit(Event("inf.ai.runbook_retrieved", "런북 검색", job.incident_id, key="runbook",
                                occurred_at=call["created_at"], target=target,
                                meta={"docs": len(docs), "doc_ids": [d["doc_id"] for d in docs][:5]}))
    if final["outcome"] == "budget_exceeded":
        c.events.emit(Event("inf.ai.budget_exceeded", "비용 상한으로 분석 중단", job.incident_id, key="budget",
                            outcome="failure", reason_code="budget", target=target,
                            meta={"spent_usd": final.get("cost", {}).get("usd")}))


def emit_card(c: Container, incident_id: str, channel: str, message_id: str) -> None:
    if message_id:
        c.events.emit(Event("inf.card.posted", "Discord 장애 알림", incident_id, key="card", meta={"channel": "discord"}))
    elif c.discord.enabled:
        c.events.emit(Event("inf.card.post_failed", "Discord 장애 알림 실패", incident_id, outcome="failure",
                            error_code="DISCORD_POST"))



def plan_rollback(c: Container, job: AnalyzeJob, previous: dict) -> tuple[rollback.RollbackPR | None, str | None]:
    """(열린 PR, 메시지에 남길 사유). PR 열기는 같은 branch 이름이라 다시 불러도 PR은 하나다."""
    s = c.settings
    plan = rollback.propose(job.incident, s.rollback_apps, timedelta(minutes=s.rollback_window_min))
    if plan is None:
        return None, None
    if raw := previous.get("rollback_pr"):
        return rollback.RollbackPR.model_validate(raw), None
    if c.infra is None:
        return None, "배포 직후 장애지만 GitHub App 설정이 없어 롤백 PR을 열지 않았다"
    try:
        pr = rollback.open_pr(c.infra, job.incident_id, job.incident, plan)
        c.events.emit(Event("inf.rollback.proposed", f"롤백 PR #{pr.number} 제안", job.incident_id, key=f"rollback:{plan.app}",
                            target=target_of(job), deploy=job.incident.deploy and job.incident.deploy.event_fields(),
                            action={"type": "rollback", "pr": pr.number}))
        return pr, None
    except Exception as e:  # noqa: BLE001 - PR을 못 열어도 분석 메시지는 보낸다
        log.exception("rollback PR for %s failed", job.incident_id)
        return None, f"롤백 PR을 열지 못했다: {type(e).__name__}"


def process_analyze(c: Container, msg_id: str, job: AnalyzeJob) -> dict:
    channel = c.settings.discord_incident_channel_id
    c.store.set_status(job.incident_id, "running")
    try:
        final, resumed_from = run_graph(c, job)
    except Exception as e:  # noqa: BLE001 - 어떤 실패든 DLQ로 보내고 다음 메시지를 처리한다
        log.exception("incident %s failed", job.incident_id)
        c.store.set_status(job.incident_id, "failed", error=str(e))
        c.events.emit(Event("inf.incident.failed", "분석 실패", job.incident_id, key="failed", outcome="failure",
                            target=target_of(job), error_code=type(e).__name__))
        state = {"incident": job.incident.model_dump(mode="json"), "outcome": "failed", "error": str(e)}
        # 알림부터 올리고 DLQ로 보낸다. dead_letter가 XACK한 뒤에 죽으면 아무도 메시지를 회수하지 않아 장애가 조용히 사라진다
        record = c.store.get(job.incident_id)
        if not (record and record.card_message_id):
            message_id = c.discord.post(channel, cards.incident_card(job.incident_id, state, None, c.settings.runbook_base_url))
            if message_id:
                c.store.set_card(job.incident_id, channel, message_id)
            emit_card(c, job.incident_id, channel, message_id)
        c.queue.dead_letter(msg_id, job, repr(e))
        return state

    emit_ai_steps(c, job, final)
    record = c.store.get(job.incident_id)
    pr, note = plan_rollback(c, job, record.result)
    c.store.set_status(
        job.incident_id, final["outcome"], report=final["report"],
        classification=final.get("classification", {}), root_cause=final.get("root_cause"),
        source=final.get("source"), fix=final.get("fix"), diff=final.get("diff"), impact=final.get("impact"),
        context_doc_ids=[d["doc_id"] for d in final.get("context_docs", [])], cost=final.get("cost", {}),
        rollback_pr=pr.model_dump(mode="json") if pr else None, rollback_note=note, resumed_from=resumed_from,
        error=final.get("error"),  # 예산 상한, LLM 미도달처럼 분석을 멈춘 사유. 보고서와 조회 화면이 읽는다
    )
    # 다시 처리한 큐 메시지가 Discord 메시지를 두 번 올리지 않게 한다. 게시와 기록 사이에 죽으면 두 번 갈 수 있다
    if not record.card_message_id:
        message_id = c.discord.post(channel, cards.incident_card(job.incident_id, final, pr, c.settings.runbook_base_url, note))
        if message_id:
            c.store.set_card(job.incident_id, channel, message_id)
        emit_card(c, job.incident_id, channel, message_id)
    # 경보 시작부터 카드까지. Grafana 패널이 unwrap 으로 읽는다(INFRA gitops/monitoring)
    elapsed = (datetime.now(timezone.utc) - job.incident.occurred_at).total_seconds()
    c.events.emit(Event("inf.incident.closed", "분석 완료", job.incident_id, key="closed", target=target_of(job),
                        reason_code=CLOSE_REASON.get(final["outcome"]),
                        meta={"outcome": final["outcome"], "spent_usd": final.get("cost", {}).get("usd"),
                              "elapsed_sec": round(elapsed, 1)}))
    c.queue.ack(msg_id)
    return {**final, "rollback_pr": pr, "rollback_note": note}


def process_resolved(c: Container, msg_id: str, job: ResolvedJob) -> str | None:
    """메시지에 해소 확인을 단다. 승인된 롤백이 있었으면 조치부터 해소까지 걸린 시간을 같이 남긴다."""
    record = c.store.get(job.incident_id)
    text = None
    # 메시지를 올리지 못했으면(Discord를 끈 로컬 데모 포함) 답 대신 새 메시지로 남긴다
    if record:
        minutes = (job.resolved_at - record.incident.occurred_at).total_seconds() / 60
        text = f"✅ 알림 해소 확인 · 발생 {minutes:.0f}분 뒤"
        merged = [a for a in c.store.actions(job.incident_id) if a["status"] == rollback.Status.MERGED and a["finished_at"]]
        if merged:
            after = (job.resolved_at - merged[0]["finished_at"]).total_seconds() / 60
            approver = merged[0]["approver"]
            text += f" · 롤백 merge {after:.0f}분 뒤 (승인 {f'`{approver}`' if approver.startswith('cli:') else f'<@{approver}>'})"
        channel = record.card_channel_id or c.settings.discord_incident_channel_id
        c.discord.post(channel, cards.reply(text), reply_to=record.card_message_id)
    c.queue.ack(msg_id)
    return text


def process(c: Container, msg_id: str, job: QueueJob):
    match job:
        case AnalyzeJob():
            return process_analyze(c, msg_id, job)
        case ResolvedJob():
            return process_resolved(c, msg_id, job)


@contextmanager
def holding(queue: IncidentQueue, consumer: str, msg_id: str, claim_idle_ms: int) -> Iterator[None]:
    """처리가 회수 기준보다 길어져도 다른 워커가 같은 메시지를 가져가지 않게 붙잡아 둔다.
    없으면 두 워커가 같은 장애를 이어 처리하고 둘 다 메시지를 올린다."""
    stop = threading.Event()

    def beat() -> None:
        while not stop.wait(claim_idle_ms / 3000):
            try:
                queue.keep_claimed(consumer, msg_id)
            except RedisError as e:
                log.warning("메시지 %s 붙잡기 실패: %s", msg_id, e)

    t = threading.Thread(target=beat, daemon=True)
    t.start()
    try:
        yield
    finally:
        stop.set()
        t.join()


def run_forever() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    c = Container()
    consumer = f"{socket.gethostname()}-{os.getpid()}"
    idle_ms = c.settings.queue_claim_idle_ms
    running = True

    def stop(*_):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    # 이미지에 든 런북을 증분 수집한다. 바뀐 청크만 임베딩하므로 재시작마다 돌아도 비용이 거의 없다
    report = c.ingestor.ingest(load_markdown_dir(KNOWLEDGE_DIR))
    log.info("worker %s started, knowledge %s", consumer, {k: v for k, v in report.to_dict().items() if k != "details"})

    while running:
        try:
            c.queue.ensure_group()
            for msg_id, job in c.queue.reclaim_stale(consumer, idle_ms):
                with holding(c.queue, consumer, msg_id, idle_ms):
                    process(c, msg_id, job)
            for msg_id, job in c.queue.consume(consumer, count=1, block_ms=5000):
                with holding(c.queue, consumer, msg_id, idle_ms):
                    process(c, msg_id, job)
            c.digest.tick(datetime.now(timezone.utc))
        except RedisConnectionError:
            # 처리 중이던 메시지는 pending으로 남아 다시 처리된다
            log.warning("redis(%s) 연결 실패, 3초 후 재시도", c.settings.redis_url)
            time.sleep(3)


if __name__ == "__main__":
    run_forever()
