"""LLM 비용 기록과 예산 차단. 호출 한 번이 llm_calls 한 줄이고, subject(장애 ID 또는 security:날짜)별로 상한을 건다."""
from collections.abc import Callable
from datetime import datetime, timezone
from uuid import UUID, uuid4

from psycopg_pool import ConnectionPool
from pydantic import AwareDatetime, BaseModel, Field


class BudgetExceeded(Exception):
    pass


class LlmCall(BaseModel):
    """호출 하나. request_id 가 같으면 한 번만 저장된다. 시각은 부른 쪽의 시계다. 장애 히스토리의 다른 시각과 순서가 맞아야 한다."""

    request_id: UUID = Field(default_factory=uuid4)
    subject: str
    task: str
    model: str
    tokens_in: int | None = None
    tokens_out: int | None = None
    usd: float = 0
    cache_hit: bool = False
    created_at: AwareDatetime = Field(default_factory=lambda: datetime.now(timezone.utc))


def insert_call(pool: ConnectionPool, call: LlmCall) -> None:
    with pool.connection() as conn:
        conn.execute(
            """INSERT INTO llm_calls (request_id, subject, task, model, tokens_in, tokens_out, usd, cache_hit, created_at)
               VALUES (%(request_id)s, %(subject)s, %(task)s, %(model)s, %(tokens_in)s, %(tokens_out)s, %(usd)s, %(cache_hit)s,
                       %(created_at)s)
               ON CONFLICT (request_id) DO NOTHING""",
            call.model_dump())


class CostTracker:
    def __init__(self, pool: ConnectionPool, prices: dict[str, list[float]], budget_usd: float,
                 save: Callable[[LlmCall], None]):
        self.pool = pool
        self.prices = prices
        self.budget = budget_usd
        self.save = save

    def estimate(self, model: str, tokens_in: int, tokens_out: int) -> float:
        p_in, p_out = self.prices.get(model, [0.0, 0.0])
        return (tokens_in * p_in + tokens_out * p_out) / 1_000_000

    def check_budget(self, subject: str) -> None:
        with self.pool.connection() as conn:
            row = conn.execute("SELECT coalesce(sum(usd), 0) AS usd FROM llm_calls WHERE subject = %s", (subject,)).fetchone()
        spent = float(row["usd"])
        if spent >= self.budget:
            raise BudgetExceeded(f"{subject} spent ${spent:.4f} >= budget ${self.budget:.2f}")

    def record(self, subject: str, model: str, task: str, tokens_in: int, tokens_out: int) -> float:
        usd = self.estimate(model, tokens_in, tokens_out)
        self.save(LlmCall(subject=subject, task=task, model=model, tokens_in=tokens_in, tokens_out=tokens_out, usd=usd))
        return usd

    def record_cache_hit(self, subject: str, task: str) -> None:
        self.save(LlmCall(subject=subject, task=task, model="cache", cache_hit=True))

    def calls(self, subject: str) -> list[dict]:
        with self.pool.connection() as conn:
            return conn.execute(
                """SELECT llm_call_id AS id, task, model, tokens_in, tokens_out, usd, cache_hit, created_at
                   FROM llm_calls WHERE subject = %s ORDER BY llm_call_id""",
                (subject,),
            ).fetchall()

    def summary(self, subject: str) -> dict:
        with self.pool.connection() as conn:
            rows = conn.execute(
                """SELECT task, model, cache_hit, count(*) AS n, sum(usd) AS usd,
                          sum(coalesce(tokens_in, 0)) AS tin, sum(coalesce(tokens_out, 0)) AS tout
                   FROM llm_calls WHERE subject = %s GROUP BY task, model, cache_hit""",
                (subject,),
            ).fetchall()
        out: dict = {"usd": 0.0, "tokens_in": 0, "tokens_out": 0, "cache_hits": 0}
        for r in rows:
            if r["cache_hit"]:
                out["cache_hits"] += r["n"]
                continue
            out["usd"] += float(r["usd"])
            out["tokens_in"] += r["tin"]
            out["tokens_out"] += r["tout"]
            out[f"calls:{r['model']}"] = out.get(f"calls:{r['model']}", 0) + r["n"]
        out["usd"] = round(out["usd"], 6)
        return out
