"""외부 HTTP 호출(Discord, GitHub)의 짧은 재시도.

NAT, 상대 서비스가 잠깐 끊기거나 429 를 줄 때 바로 실패로 끝내지 않는다. 오래 기다리지는 않는다.
워커는 메시지를 붙잡고 있는 동안 여기서 기다리므로, 몇 초 안에 포기하고 실패를 기록하는 쪽이 낫다.

같은 요청을 두 번 보내면 결과가 달라지는 호출(메시지 게시, PR 만들기)은 idempotent=False 로 부른다.
그때는 요청이 상대에게 닿지 않은 게 확실한 연결 실패와, 처리하지 않았다고 알려 주는 429, 502, 503, 504 만 다시 보낸다.
"""
import logging
import random
import time
from collections.abc import Callable

import httpx

log = logging.getLogger(__name__)

# 상대가 처리하지 않았다고 알려 주는 상태. 500 은 처리했을 수도 있어 같은 결과가 보장되는 호출에서만 다시 보낸다
NOT_PROCESSED = {429, 502, 503, 504}
RETRY_IF_IDEMPOTENT = {500}


def retry_after(resp: httpx.Response) -> float | None:
    """Retry-After 헤더(초), 없으면 Discord 429 본문의 retry_after(초)."""
    if value := resp.headers.get("Retry-After"):
        try:
            return float(value)
        except ValueError:
            return None
    if resp.status_code == 429:
        try:
            return float(resp.json().get("retry_after"))
        except (ValueError, TypeError, AttributeError):
            return None
    return None


def call(send: Callable[[], httpx.Response], *, what: str, idempotent: bool = True, attempts: int = 3,
         base: float = 0.5, cap: float = 8.0, sleep: Callable[[float], None] = time.sleep) -> httpx.Response:
    """send 를 최대 attempts 번 부른다. 마지막 응답을 그대로 돌려주거나 마지막 예외를 올린다."""
    for i in range(attempts):
        last = i == attempts - 1
        wait = min(cap, base * 2**i + random.uniform(0, base))
        try:
            resp = send()
        except (httpx.ConnectError, httpx.ConnectTimeout) as e:
            # 연결 전에 실패했다. 상대는 요청을 받지 않았다
            if last:
                raise
            log.warning("%s: 연결 실패 %s, %.1f초 뒤 다시 (%d/%d)", what, e, wait, i + 1, attempts)
        except httpx.TransportError as e:
            # 보낸 뒤 끊겼다. 상대가 처리했을 수 있어 같은 결과가 보장될 때만 다시 보낸다
            if last or not idempotent:
                raise
            log.warning("%s: 응답 없음 %s, %.1f초 뒤 다시 (%d/%d)", what, e, wait, i + 1, attempts)
        else:
            code = resp.status_code
            again = code in NOT_PROCESSED or (idempotent and code in RETRY_IF_IDEMPOTENT)
            if last or not again:
                return resp
            wait = min(cap, retry_after(resp) or wait)
            log.warning("%s: HTTP %d, %.1f초 뒤 다시 (%d/%d)", what, code, wait, i + 1, attempts)
        sleep(wait)
    raise AssertionError("unreachable")
