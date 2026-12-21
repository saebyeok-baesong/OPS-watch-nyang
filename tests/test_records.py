"""worker 와 승인 봇의 저장은 통합 API 를 거친다. API 가 끊겨도 잃거나 두 번 하지 않는다."""
import uuid
from datetime import date

import httpx
import psycopg
import pytest

from app.api_client import ApiRefused, OpsApi
from app.approvals import handle_click
from app.incident import AnalyzeJob
from app.llm.cost import LlmCall
from app.rag.loader import load_markdown_dir
from app.rollback import Status
from app.worker import process
from tests.conftest import INFRA_ROLE
from tests.test_incident_schema import incident
from tests.test_pipeline import drain, evidence, post  # noqa: F401 - evidence 는 fixture
from tests.test_rollback import with_proposal


class Flaky:
    """통합 API 앞의 끊기는 회선. refuse 면 보내기 전에, lose 면 처리된 뒤 응답을 잃는다."""

    def __init__(self, http):
        self.http, self.refuse, self.lose, self.seen = http, lambda m, p: False, lambda m, p: False, []

    def request(self, method, path, **kwargs):
        self.seen.append((method, path))
        if self.refuse(method, path):
            raise httpx.ConnectError("refused")
        resp = self.http.request(method, path, **kwargs)
        if self.lose(method, path):
            raise httpx.ReadTimeout("lost")
        return resp

    def post(self, path, **kwargs):
        return self.request("POST", path, **kwargs)


def flaky(c) -> Flaky:
    """c 는 worker 나 approvals 컨테이너."""
    line = Flaky(c.api.http)
    c.api.http = line
    return line


def first(n: int):
    """처음 n 번만 참."""
    left = iter([True] * n)
    return lambda *_: next(left, False)


def click(system):
    return handle_click(system.approvals, "inc1", "U-ALICE", [INFRA_ROLE], "C", "M")


def rows(system, query: str) -> list[dict]:
    with system.db.connection() as conn:
        return conn.execute(query).fetchall()


def test_saving_waits_for_the_api_and_does_not_call_the_model_again(evidence, webhook, llm_calls):  # noqa: F811
    [incident_id] = post(evidence, webhook, 0)["accepted"]
    line = flaky(evidence.worker)
    failures = first(20)
    line.refuse = lambda m, p: p.endswith("/status") and len(llm_calls) == 2 and failures()
    [final] = drain(evidence)
    assert final["outcome"] == "analyzed" and len(llm_calls) == 2
    assert evidence.api.store.get(incident_id).status == "analyzed"
    assert evidence.worker.queue.depth()["in_progress"] == 0


def test_every_lost_response_is_sent_again_without_doubling(evidence, webhook, llm_calls):  # noqa: F811
    [incident_id] = post(evidence, webhook, 0)["accepted"]
    line, lost = flaky(evidence.worker), set()

    def once_per_request(method, path):
        if path == "/api/v1/llm-calls":
            return len([1 for s in line.seen if s == (method, path)]) % 2 == 1
        return (method, path) not in lost and not lost.add((method, path))

    line.lose = once_per_request
    drain(evidence)
    assert len(rows(evidence, "SELECT 1 FROM llm_calls")) == len(llm_calls) == 2
    assert len(rows(evidence, "SELECT 1 FROM inf_incident_history")) == 9
    assert len(evidence.discord.posts) == 1


def test_events_lost_to_an_outage_do_not_delay_the_analysis(evidence, webhook):  # noqa: F811
    post(evidence, webhook, 0)
    line = flaky(evidence.worker)
    line.refuse = lambda m, p: p == "/api/v1/events"
    [final] = drain(evidence)
    assert final["outcome"] == "analyzed"
    assert len([1 for _, p in line.seen if p == "/api/v1/events"]) == 6, "이벤트마다 한 번만 보낸다"


def test_approval_that_cannot_be_saved_does_not_merge(system, github):
    with_proposal(system)
    line = flaky(system.approvals)
    for down in (lambda m, p: True, lambda m, p: "/actions/" in p):
        line.refuse = down
        status, private = click(system)
        assert status == Status.UNAVAILABLE and "다시 눌러" in private
    assert not any(p.endswith("/merge") for _, p in github.calls) and system.api.store.actions("inc1") == []

    line.refuse = lambda m, p: False
    assert click(system)[0] == Status.MERGED


def test_approval_whose_answer_was_lost_still_merges_once(system, github):
    with_proposal(system)
    flaky(system.approvals).lose = first(2)
    assert click(system)[0] == Status.MERGED
    assert click(system)[0] == Status.ALREADY
    assert len([1 for _, p in github.calls if p.endswith("/merge")]) == 1


def test_a_merge_is_reported_even_if_its_result_cannot_be_saved(system, github):
    with_proposal(system)
    flaky(system.approvals).refuse = lambda m, p: m == "PUT"
    assert click(system)[0] == Status.MERGED
    assert "롤백 PR merge" in system.discord.posts[-1][1]["content"]


WORKER_ONLY = [
    ("PUT", "/incidents/inc1/status", {"status": "analyzed", "result": {}}),
    ("PUT", "/incidents/inc1/card", {"channel_id": "C", "message_id": "M"}),
    ("POST", "/incidents/metrics/save-finished", None),
    ("POST", "/llm-calls", {"subject": "inc1", "task": "classify", "model": "m"}),
    ("POST", "/documents", {"doc_id": "d", "service": "s", "category": "c", "doc_type": "t", "updated_at": "2026-12-13T00:00:00Z",
                            "embed_model": "e", "delete": [], "add": []}),
    ("POST", "/security/reports/2026-12-13/claim", None),
    ("PUT", "/security/reports/2026-12-13", {"counts": {}, "new_count": 0, "summary": "", "top_actions": [], "message_id": ""}),
]
APPROVALS_ONLY = [
    ("POST", "/incidents/inc1/actions/rollback", {"target": "api", "approver": "U", "attempt_id": str(uuid.uuid4())}),
    ("PUT", "/incidents/inc1/actions/rollback", {"status": "merged", "detail": ""}),
]


def test_worker_and_approvals_cannot_do_each_others_work(system):
    system.api.store.create("inc1", "fp", incident())
    for requests, allowed, refused in ((WORKER_ONLY, system.worker, system.approvals), (APPROVALS_ONLY, system.approvals, system.worker)):
        for method, path, body in requests:
            assert refused.api.http.request(method, f"/api/v1{path}", json=body).status_code == 401, path
            assert allowed.api.http.request(method, f"/api/v1{path}", json=body).status_code == 200, path


def test_worker_account_cannot_write_and_approvals_has_no_database(system):
    with pytest.raises(psycopg.errors.InsufficientPrivilege), system.worker.db.connection() as conn:
        conn.execute("UPDATE inf_incident_info SET analysis_status = 'x'")
    with pytest.raises(RuntimeError):
        _ = system.approvals.db


def test_a_posted_report_is_not_claimed_again_over_http(system):
    day, line = date(2026, 12, 13), flaky(system.worker)
    assert system.worker.security.claim_report(day)
    system.worker.security.finish_report(day, {}, 0, "s", [], "m")
    line.seen.clear()
    assert not system.worker.security.claim_report(day) and line.seen == []


def test_the_same_call_is_stored_once(system):
    call = LlmCall(subject="s", task="classify", model="m", usd=0.5)
    system.worker.api.save_call(call)
    system.worker.api.save_call(call)
    assert system.worker.cost.summary("s")["usd"] == 0.5


def test_two_workers_starting_together_index_the_runbooks_once(system):
    sent = []
    system.worker.ingestor.save = sent.append
    system.worker.ingestor.ingest(load_markdown_dir("knowledge"))
    for change in sent + sent:
        system.worker.api.save_document(change)
    [count] = rows(system, "SELECT count(*) AS n, count(DISTINCT (doc_id, chunk_hash)) AS d FROM inf_document")
    assert count["n"] == count["d"] == sum(len(c.add) for c in sent) > 0


def test_a_job_whose_incident_was_taken_back_is_dropped(system):
    system.worker.queue.enqueue(AnalyzeJob(incident_id="gone", fingerprint="fp", incident=incident()))
    [(msg_id, job)] = system.worker.queue.consume("w", block_ms=10)
    process(system.worker, msg_id, job)
    assert system.discord.posts == [] and system.worker.queue.depth()["in_progress"] == 0


def test_a_request_the_api_refuses_is_not_retried_forever():
    def refuse(_request):
        return httpx.Response(422, json={})

    api = OpsApi(httpx.Client(base_url="http://api", transport=httpx.MockTransport(refuse)), sleep=lambda _s: None)
    with pytest.raises(ApiRefused):
        api.save("PUT", "/incidents/x/status", json={})
