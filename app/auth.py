"""부르는 프로그램마다 토큰이 다르다. 토큰 하나가 새도 다른 프로그램의 일은 하지 못한다."""
import hmac
from collections.abc import Callable
from typing import Literal

from fastapi import Depends, Header, HTTPException, Request, status

from app.container import ApiContainer

Caller = Literal["alertmanager", "security_report", "worker", "approvals", "maemusae", "fullstack", "external"]


def get_container(request: Request) -> ApiContainer:
    return request.app.state.container


def allow(*callers: Caller) -> Callable[..., Caller]:
    """이 프로그램들의 토큰만 받고, 누구의 토큰인지 돌려준다."""

    def dependency(authorization: str = Header(default=""), c: ApiContainer = Depends(get_container)) -> Caller:
        token = authorization.removeprefix("Bearer ").strip().encode()
        for caller in callers:
            expected = getattr(c.settings, f"{caller}_token").encode()
            if expected and hmac.compare_digest(token, expected):
                return caller
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token")

    return dependency
