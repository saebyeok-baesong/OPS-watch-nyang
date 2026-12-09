"""외부 HTTP 호출 재시도(app.core.retry). 실제로 기다리지 않게 sleep 을 바꿔 끼운다."""
import httpx
import pytest

from app.core import retry


def sender(*outcomes):
    """outcomes 를 차례로 돌려주거나 던지는 send 와 호출 기록."""
    calls = []
    it = iter(outcomes)

    def send():
        calls.append(1)
        out = next(it)
        if isinstance(out, Exception):
            raise out
        return out

    return send, calls


REQ = httpx.Request("POST", "https://x/y")


def test_connect_error_is_retried_even_for_non_idempotent_calls():
    send, calls = sender(httpx.ConnectError("down", request=REQ), httpx.Response(200))
    assert retry.call(send, what="t", idempotent=False, sleep=lambda s: None).status_code == 200
    assert len(calls) == 2


def test_read_timeout_after_sending_is_not_retried_when_a_retry_could_duplicate():
    send, calls = sender(httpx.ReadTimeout("slow", request=REQ), httpx.Response(200))
    with pytest.raises(httpx.ReadTimeout):
        retry.call(send, what="t", idempotent=False, sleep=lambda s: None)
    assert len(calls) == 1


def test_read_timeout_is_retried_for_idempotent_calls():
    send, calls = sender(httpx.ReadTimeout("slow", request=REQ), httpx.Response(200))
    assert retry.call(send, what="t", sleep=lambda s: None).status_code == 200
    assert len(calls) == 2


def test_429_waits_for_retry_after():
    waits = []
    send, _ = sender(httpx.Response(429, json={"retry_after": 1.5}), httpx.Response(200))
    assert retry.call(send, what="t", idempotent=False, sleep=waits.append).status_code == 200
    assert waits == [1.5]


def test_500_is_retried_only_when_idempotent():
    send, calls = sender(httpx.Response(500), httpx.Response(200))
    assert retry.call(send, what="t", idempotent=False, sleep=lambda s: None).status_code == 500
    assert len(calls) == 1
    send, calls = sender(httpx.Response(500), httpx.Response(200))
    assert retry.call(send, what="t", sleep=lambda s: None).status_code == 200


def test_4xx_is_returned_at_once_and_retries_stop_after_attempts():
    send, calls = sender(httpx.Response(404))
    assert retry.call(send, what="t", sleep=lambda s: None).status_code == 404 and len(calls) == 1
    send, calls = sender(httpx.Response(503), httpx.Response(503), httpx.Response(503), httpx.Response(200))
    assert retry.call(send, what="t", sleep=lambda s: None).status_code == 503 and len(calls) == 3
