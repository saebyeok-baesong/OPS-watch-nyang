"""저장하기 전에 텔레메트리 글자를 보안팀 가드레일(SECURITY-watch-nyang guardrail/, POST /v1/sanitize-logs)로 가린다."""
import time
from collections.abc import Sequence
from typing import Literal

import httpx
from prometheus_client import Counter
from pydantic import BaseModel, ValidationError

Mode = Literal["fast", "deep"]
MAX_TEXTS = 64  # 가드레일이 요청 하나에 받는 글자 수와 길이. 넘으면 422 다
MAX_CHARS = 1_048_576
UNMASKED = "[마스킹 실패]"


class GuardrailError(Exception):
    """가리지 못했다. 원문을 저장하지 않고 보낸 쪽이 다시 보내게 한다."""


class _Item(BaseModel):
    sanitized_text: str
    privacy_status: Literal["sanitized", "safe_fallback"]


class _Reply(BaseModel):
    results: list[_Item]


class Guardrail:
    def __init__(self, http: httpx.Client, mode: Mode, timeout_sec: float, failures: Counter):
        """timeout_sec 는 나눠 보낸 요청을 모두 합친 시간이다."""
        self.http, self.mode, self.timeout_sec, self.failures = http, mode, timeout_sec, failures

    def sanitize(self, texts: Sequence[str]) -> list[str]:
        """같은 글자는 한 번만 보낸다. span 은 메서드, 경로 같은 값이 계속 되풀이된다."""
        unique = list(dict.fromkeys(texts))
        deadline = time.monotonic() + self.timeout_sec
        clean: dict[str, str] = {}
        for i in range(0, len(unique), MAX_TEXTS):
            part = unique[i:i + MAX_TEXTS]
            clean.update(zip(part, self._send(part, deadline), strict=True))
        return [clean[t] for t in texts]

    def _send(self, texts: list[str], deadline: float) -> list[str]:
        try:
            if (left := deadline - time.monotonic()) <= 0:
                raise GuardrailError("timeout")
            resp = self.http.post("/v1/sanitize-logs", timeout=left, json={
                "mode": self.mode, "detect_threats": False, "texts": [t[:MAX_CHARS] for t in texts]})
            resp.raise_for_status()
            results = _Reply.model_validate_json(resp.content).results
            if len(results) != len(texts):
                raise GuardrailError("results: count")
        except (httpx.HTTPError, ValidationError, GuardrailError) as e:
            self.failures.labels(reason="unavailable").inc()
            # 응답 본문과 검사 오류에는 원문이 섞일 수 있어 종류만 남긴다
            raise GuardrailError(str(e) if isinstance(e, GuardrailError) else type(e).__name__) from None
        return [self._text(r) for r in results]

    def _text(self, item: _Item) -> str:
        """이름, 주소 검사가 끝나지 않은 글자는 버린다. 503 을 주면 같은 글자가 계속 실패해 묶음 전체를 잃는다."""
        if item.privacy_status == "sanitized":
            return item.sanitized_text
        self.failures.labels(reason="fallback").inc()
        return UNMASKED
