"""분석 모델이 받는 입력(inf_incident_llm_input.v1, watchnyang-infra-llm-input-spec)."""
import json
from datetime import datetime, timedelta, timezone

from app.incident import Deploy, Evidence, Incident
from app.llm.fake import demo_responder, fake_model_factory
from app.llm.prompts import build_inf_incident_llm_input
from tests import fakes
from tests.test_fix import service  # noqa: F401 - fixture
from tests.test_pipeline import drain, evidence, post  # noqa: F401 - evidence 는 fixture

RECORD = {"display_id": "INF-20261204-01", "status": "running", "prev_24h_incidents": 0}


def capture(c, llm_calls) -> dict:
    inputs: dict = {}

    def responder(schema, messages):
        inputs[schema.__name__] = json.loads(messages[-1].content)
        return demo_responder(schema, messages)

    c.model_factory = fake_model_factory(responder, llm_calls)
    return inputs


def test_root_cause_gets_the_designed_input(evidence, webhook, llm_calls, service):  # noqa: F811
    c = evidence
    inputs = capture(c, llm_calls)
    c.__dict__["source"] = service[1]
    post(c, webhook, 0)
    drain(c)

    cls, rc = inputs["Classification"], inputs["RootCause"]
    assert rc["schema"] == "inf_incident_llm_input.v1"
    assert rc["incident"]["incident_id"].startswith("INF-") and rc["incident"]["status"] == "running"
    assert rc["incident"]["title"] == "api 처리하지 못한 예외" and rc["incident"]["severity"] == "critical"
    assert (rc["window"]["pivot_type"], rc["window"]["pivot_value"]) == ("container", "api")
    assert rc["window"]["from"].endswith("Z") and rc["window"]["from"] < rc["incident"]["occurred_at"] < rc["window"]["to"]
    assert rc["deploy"]["minutes_before"] == 4 and rc["deploy"]["commit"] == "2a3427d"
    assert rc["stats"] == {"exception_lines": 1, "access_5xx": 0, "pod_events": 0, "prev_24h_incidents": 0}
    assert rc["evidence"]["request_id"] == fakes.REQUEST_ID and "orders.py" in rc["evidence"]["stacktrace"]
    assert rc["classification"]["category"] == "code_bug" and set(rc["classification"]) == {
        "category", "needs_code_fix", "confidence", "summary"}
    assert rc["context_docs"] and {"doc_id", "doc_type", "score", "text"} == set(rc["context_docs"][0])
    [code] = [b for b in rc["code"] if b["path"] == "app/api/routes/orders.py"]
    assert code["start"] <= 88 <= code["end"] and "  88|" in code["text"]
    assert rc["budget"]["limit_usd"] == 0.5 and rc["budget"]["spent_usd"] > 0, "분류 비용이 이미 쓰였다"
    assert cls["classification"] is None and cls["code"] == [] and cls["budget"]["spent_usd"] == 0


def test_crashloop_evidence_is_grouped_by_pod(evidence, webhook, llm_calls):  # noqa: F811
    inputs = capture(evidence, llm_calls)
    post(evidence, webhook, 1)
    drain(evidence)
    cls = inputs["Classification"]
    assert (cls["window"]["pivot_type"], cls["window"]["pivot_value"]) == ("pod", "web-7c9f8d6b5d-x2kqp")
    assert cls["incident"]["title"] == "web Pod 재시작 반복" and cls["evidence"]["pod_logs"]


def test_same_fingerprint_within_24h_is_counted(container):
    base = datetime(2026, 12, 4, 5, 0, tzinfo=timezone.utc)
    for i, hours in enumerate((30, 20, 1)):
        inc = Incident(alertname="A", alert_fingerprint=f"a{i}", app="api", namespace="maemusae", severity="critical",
                       message="x", occurred_at=base - timedelta(hours=hours))
        container.store.create(f"old{i}", "fp", inc)
    now = Incident(alertname="A", alert_fingerprint="a9", app="api", namespace="maemusae", severity="critical",
                   message="x", occurred_at=base)
    container.store.create("now", "fp", now)
    container.store.create("other", "fp2", now)
    assert container.store.llm_context("now")["prev_24h_incidents"] == 2


def test_secrets_and_personal_data_in_logs_are_masked():
    leaked = ("KeyError: 'user'\nemail=kim@example.com token sk-proj-AbCdEfGhIjKlMnOpQrStUvWx "
              "AKIAABCDEFGHIJKLMNOP 010-1234-5678 900101-1234567 Authorization: Bearer abcdefghijklmnop1234 "
              "password=hunter2!")
    inc = Incident(alertname="MaemusaeUnhandledException", alert_fingerprint="f", app="api", namespace="maemusae",
                   severity="critical", message="api 예외 kim@example.com", occurred_at=datetime(2026, 12, 4, tzinfo=timezone.utc),
                   evidence=Evidence(stacktrace=leaked, pod_logs=leaked, pod_events=[leaked]),
                   deploy=Deploy(app="api", image="i", previous=None, deployed_at=datetime(2026, 12, 4, tzinfo=timezone.utc),
                                 commit="abcdef0123"))
    text = json.dumps(build_inf_incident_llm_input(inc, record=RECORD), ensure_ascii=False)
    for raw in ("kim@example.com", "sk-proj-", "AKIAABCD", "010-1234-5678", "900101-1234567", "abcdefghijklmnop1234", "hunter2"):
        assert raw not in text, raw
    assert "KeyError: 'user'" in text and "Bearer [BEARER]" in text and "password=[SECRET_VALUE]" in text
