"""POST /api/v1/events. 형식, 보낸 쪽, 중복을 검사하고 장애 히스토리에 넣는다."""
import copy
import json
import os
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.ingest import MAX_EVENTS
from app.main import create_app
from tests.conftest import APPROVALS_TOKEN, EXTERNAL_TOKEN, MAEMUSAE_TOKEN, ROOT, SECURITY_TOKEN, TOKEN, WORKER_TOKEN
from tests.test_events import lines
from tests.test_incident_schema import incident
from tests.test_pipeline import drain, evidence, post as post_alert  # noqa: F401 - evidence 는 fixture

SAMPLE = json.loads((ROOT / "tests/fixtures/common-event.json").read_text())
SPEC = os.environ.get("SPEC_DIR")
WORKER, API = ({"namespace": "watchnyang", "container": name} for name in ("worker", "api"))


@pytest.fixture
def event(system):
    system.api.store.create("inc1", "fp", incident())
    display_id = system.api.store.display_id("inc1")

    def make(**overrides) -> dict:
        return {**copy.deepcopy(SAMPLE), "event_id": str(uuid.uuid4()), "service": "watchnyang-ops-worker",
                "incident_id": display_id, **overrides}
    return make


@pytest.fixture
def post(system):
    client = TestClient(create_app(system.api))

    def _post(*events, origin=None, headers=WORKER_TOKEN):
        """origin 이 함수면 이벤트마다 다르게 붙인다."""
        origin_of = origin if callable(origin) else lambda _ev: origin
        items = [{"event": e, **({"origin": origin_of(e)} if origin else {})} for e in events]
        return client.post("/api/v1/events", content=json.dumps({"events": items}), headers={**headers, "Content-Type": "application/json"})
    return _post


def container_of(event: dict) -> dict:
    """그 로그 줄에 Alloy 가 붙이는 라벨."""
    return {"namespace": "watchnyang", "container": event["service"].removeprefix("watchnyang-ops-")}


def history(c) -> list[dict]:
    with c.db.connection() as conn:
        rows = conn.execute("SELECT * FROM inf_incident_history ORDER BY occurred_at, history_id").fetchall()
    return [{k: v for k, v in r.items() if k not in ("history_id", "created_at")} for r in rows]


def reasons(resp) -> list[tuple[int, str]]:
    assert resp.status_code == 400, resp.text
    return [(r["index"], r["reason"]) for r in resp.json()["detail"]["rejected"]]


def test_same_event_is_stored_once(post, event, system):
    a, b = event(), event()
    assert post(a).json()["stored"] == 1
    assert post(a, b, b).json()["stored"] == 1
    assert [r["detail_body"] for r in history(system)] == [a, b]


def test_one_bad_event_stores_nothing_and_names_it(post, event, system):
    assert reasons(post(event(), event(level="LOUD"), event())) == [(1, "level: enum")]
    assert history(system) == []
    assert 'ingest_rejected_total{reason="level: enum",service="watchnyang-ops-worker"} 1.0' in system.api.metrics.render().decode()


def test_rejection_does_not_repeat_the_value(post, event):
    resp = post(event(actor={"ref": "someone@example.com"}))
    assert resp.status_code == 400 and "someone" not in resp.text


@pytest.mark.parametrize("bad", [
    {"request_id": "a\u0000b"}, {"request_id": "a\ud800b"}, {"timestamp": "2026-02-30T00:00:00.000Z"},
    {"event_id": SAMPLE["event_id"] + "\n"}, {"event_name": "inf.no.such_event"},
])
def test_values_the_history_cannot_take_are_rejected(post, event, bad):
    assert post(event(**bad)).status_code == 400


@pytest.mark.parametrize("value", [None, "text", 1, []])
def test_event_must_be_an_object(post, value):
    assert post(value).status_code == 400


def test_a_caller_speaks_only_for_itself(post, event):
    mine, approvals = event(), event(service="watchnyang-ops-approvals")
    assert reasons(post(approvals)) == [(0, "service: origin")]
    assert reasons(post(mine, headers=APPROVALS_TOKEN)) == [(0, "service: origin")]
    assert post(approvals, headers=APPROVALS_TOKEN).status_code == 200


def test_only_the_worker_relays_and_the_container_label_decides_the_service(post, event):
    from_api = event(service="watchnyang-ops-api")
    assert post(from_api, origin=API).json()["stored"] == 1
    assert reasons(post(event(service="maemusae-api"), origin=API)) == [(0, "service: origin")]
    assert reasons(post(event(), origin={"namespace": "maemusae", "container": "worker"})) == [(0, "service: origin")]
    assert reasons(post(event(service="watchnyang-ops-api"), origin=API, headers=APPROVALS_TOKEN)) == [(0, "service: origin")]


def test_maemusae_sends_only_its_own_events_and_never_relays(post, event, system):
    from tests.test_security_incidents import security_event

    assert post(security_event(), headers=MAEMUSAE_TOKEN).status_code == 200
    assert reasons(post(event(), headers=MAEMUSAE_TOKEN)) == [(0, "service: origin")]
    assert reasons(post(security_event(), origin={"namespace": "maemusae", "container": "api"}, headers=MAEMUSAE_TOKEN)) == \
        [(0, "service: origin")]
    assert reasons(post(event(service="watchnyang-ops-api"), origin=API, headers=MAEMUSAE_TOKEN)) == [(0, "service: origin")]


def test_external_sends_only_as_external(post, event):
    """밖에서 온 이벤트가 매무새나 와치냥 프로그램이 보낸 것처럼 보이지 않는다."""
    from tests.test_security_incidents import security_event

    assert post({**security_event(), "service": "external"}, headers=EXTERNAL_TOKEN).json()["opened"], "밖에서 온 보안 이벤트도 사건을 연다"
    assert reasons(post(security_event(), headers=EXTERNAL_TOKEN)) == [(0, "service: origin")]
    assert reasons(post(event(service="watchnyang-ops-api"), origin=API, headers=EXTERNAL_TOKEN)) == [(0, "service: origin")]
    assert reasons(post(event(service="external"), headers=EXTERNAL_TOKEN)) == [(0, "event_name: service")]

def test_inf_events_belong_to_watchnyang(post, event, system):
    """매무새가 와치냥 장애 히스토리에 행을 넣거나 W- 규칙 사건을 열지 못한다."""
    assert reasons(post(event(service="maemusae-api"), headers=MAEMUSAE_TOKEN)) == [(0, "event_name: service")]
    assert history(system) == []


@pytest.mark.parametrize("headers", [{}, TOKEN, SECURITY_TOKEN])
def test_other_tokens_cannot_send_events(post, event, system, headers):
    assert post(event(), headers=headers).status_code == 401
    assert history(system) == []


def test_events_without_a_known_incident_are_accepted_but_not_stored(post, event, system):
    resp = post(event(incident_id=None), event(incident_id="INF-20200101-99"))
    assert (resp.status_code, resp.json()["stored"], history(system)) == (200, 0, [])


def test_a_call_id_that_does_not_exist_does_not_block_the_batch(post, event, system):
    ev = event()
    ev["infra"]["ai"]["llm_call_id"] = 10**30
    assert post(ev).json()["stored"] == 1 and history(system)[0]["llm_call_id"] is None


def test_batch_limit(post, event):
    assert post(*[event() for _ in range(MAX_EVENTS + 1)]).status_code == 422
    assert post(*[event() for _ in range(MAX_EVENTS)]).json()["stored"] == MAX_EVENTS


def test_relaying_the_logged_lines_rebuilds_the_same_timeline(evidence, webhook, post, capsys):  # noqa: F811
    """저장이 실패해도 로그를 다시 보내면 화면이 같다."""
    c = evidence
    post_alert(c, webhook, 0)
    drain(c)
    direct = history(c)
    assert len(direct) == 9
    with c.db.connection() as conn:
        conn.execute("DELETE FROM inf_incident_history")
    assert post(*lines(capsys), origin=container_of).json()["stored"] == 9
    assert history(c) == direct


def test_a_failing_store_does_not_stop_the_work(evidence, webhook, monkeypatch, capsys):  # noqa: F811
    def down(_rows):
        raise RuntimeError("db down")

    monkeypatch.setattr(evidence.api.event_store, "save", down)
    post_alert(evidence, webhook, 0)
    [final] = drain(evidence)
    assert final["outcome"] == "analyzed" and history(evidence) == [] and len(lines(capsys)) == 9


@pytest.mark.skipif(not SPEC, reason="SPEC_DIR 가 있을 때만")
def test_matches_the_spec_contract(post):
    spec = Path(SPEC)
    assert (ROOT / "app/common-event-1.0.schema.json").read_bytes() == (spec / "contracts/schemas/common-event-1.0.schema.json").read_bytes()
    for path in (spec / "fixtures/events/invalid").glob("*.json"):
        [(_, reason)] = reasons(post(json.loads(path.read_text()), origin=API))
        assert reason != "service: origin", path.name
    for path in (spec / "fixtures/events/valid").glob("infra-*.json"):
        ev = json.loads(path.read_text())
        assert post(ev, origin=container_of).status_code == 200, path.name
