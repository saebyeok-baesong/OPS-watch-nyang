import pytest

from app.llm.cost import BudgetExceeded
from app.llm.router import default_model_factory
from app.llm.schemas import Classification, RootCause


def test_tasks_go_to_their_tier_and_cache(system, llm_calls):
    r = system.worker.router
    r.invoke("classify", Classification, "s", "OOMKilled", subject="i1", cache_key="fp")
    r.invoke("classify", Classification, "s", "OOMKilled", subject="i1", cache_key="fp")
    r.invoke("root_cause", RootCause, "s", "u", subject="i1")
    assert llm_calls == [("fake:light", "Classification"), ("fake:heavy", "RootCause")]
    summary = system.worker.cost.summary("i1")
    assert summary["cache_hits"] == 1 and summary["usd"] > 0, "단가표로 비용을 계산한다"


def test_budget_is_checked_before_each_call(system):
    system.settings.incident_budget_usd = 0.0
    system.reset("cost")
    system.reset("router")
    with pytest.raises(BudgetExceeded):
        system.worker.router.invoke("root_cause", RootCause, "s", "u", subject="i2")


def test_model_names_need_a_provider_prefix(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    with pytest.raises(ValueError):
        default_model_factory("gpt-4.1")
    assert default_model_factory("openai:any-model").model_name == "any-model"
