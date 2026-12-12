"""LLM 에 보내기 전에 로그 속 개인정보와 키를 가린다. LiteLLM pii-mask 가드레일(INFRA gitops/litellm/config.yaml)과 같은 규칙에
로그에 잘 섞이는 Bearer 토큰, password= 값을 더했다. 프록시를 거치지 않는 개발 환경에서도 입력이 같다."""
import re

PATTERNS = [
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("openai_key", re.compile(r"sk-[A-Za-z0-9_-]{20,}")),
    ("bearer", re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{16,}")),
    ("secret_value", re.compile(r"(?i)((?:password|passwd|secret|token|api_key)\s*[=:]\s*)[^\s,;'\"]+")),
    ("kr_rrn", re.compile(r"\b\d{6}-?[1-4]\d{6}\b")),
    ("kr_phone", re.compile(r"\b01[016789]-?\d{3,4}-?\d{4}\b")),
]


def mask(text: str | None) -> str | None:
    if text is None:
        return None
    for name, pattern in PATTERNS:
        text = pattern.sub(lambda m, n=name: (m.group(1) if m.re.groups else "") + f"[{n.upper()}]", text)
    return text
