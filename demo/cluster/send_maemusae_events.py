"""매무새 대신 통합 API 로 이벤트 3건과 1분 요약 1건을 보낸다. 표준 라이브러리만 쓴다.

  OPS_INGEST_URL=http://localhost:18000 OPS_INGEST_TOKEN=... python3 send_maemusae_events.py

request_id 가 demo- 로 시작해 진짜 매무새 이벤트와 구분된다. 같은 event_id 는 한 번만 저장되므로 돌릴 때마다 새로 만든다.
"""
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime

URL = os.environ["OPS_INGEST_URL"].rstrip("/")
TOKEN = os.environ["OPS_INGEST_TOKEN"]
NOW = datetime.now(UTC)
STAMP = NOW.isoformat(timespec="milliseconds").replace("+00:00", "Z")
RUN = uuid.uuid4().hex[:8]

SECURITY = dict.fromkeys(["rule_id", "subject_ref", "ip_ref", "session_ref", "resource_type", "resource_ref",
                          "failed_count", "lock_threshold", "revoked_count"])
INFRA = {
    "alert": dict.fromkeys(["name", "fingerprint", "severity", "status", "group_size", "deduplicated"]),
    "target": dict.fromkeys(["cluster", "namespace", "app", "container", "pod"]),
    "deploy": dict.fromkeys(["image", "previous", "commit", "deployed_at", "by_rollback"]),
    "ai": dict.fromkeys(["node", "model", "tokens_in", "tokens_out", "usd_micros", "cache_hit", "llm_call_id",
                         "doc_count", "spent_usd_micros"]),
    "evidence": {"has_stacktrace": None},
    "action": dict.fromkeys(["type", "result", "pr"]),
    "elapsed_sec": None, "reason_code": None, "report_hash": None,
}


def event(category: str, event_name: str, level: str, outcome: str, error: str | None = None,
          security: dict | None = None, target: dict | None = None) -> dict:
    infra = json.loads(json.dumps(INFRA))
    infra["target"].update(target or {})
    return {
        "schema_version": "1.0", "event_id": str(uuid.uuid4()), "timestamp": STAMP,
        "tenant_id": "watchnyang-default", "service": "maemusae-api", "environment": "development",
        "source": "application", "category": category, "event_name": event_name, "level": level, "outcome": outcome,
        "request_id": f"demo-{RUN}-{category}", "incident_id": None, "actor": {"ref": None},
        "error": {"code": error}, "security": {**SECURITY, **(security or {})}, "infra": infra,
        "privacy": {"policy_version": "2.0", "key_version": "v1", "status": "sanitized",
                    "methods": ["field_policy", "hmac"]},
    }


EVENTS = [
    # 잠기기 전(5회 중 2회)이라 보안 사건은 열리지 않는다
    (event("security", "auth.login_failed", "WARN", "failure", "INVALID_CREDENTIALS",
           security={"rule_id": "A-01", "subject_ref": "login_v1_" + hashlib.sha256(RUN.encode()).hexdigest(), "failed_count": 2, "lock_threshold": 5}),
     "security.sec_event"),
    (event("audit", "auth.password_changed", "INFO", "success"), "security.sec_event"),
    (event("application", "app.exception.unhandled", "ERROR", "failure", "KEY_ERROR",
           target={"namespace": "maemusae", "app": "api", "container": "api"}),
     "infra_incident.inf_service_event"),
]
SUMMARY = {"service": "maemusae-api", "window_end": NOW.replace(second=0, microsecond=0).isoformat().replace("+00:00", "Z"),
           "window_sec": 60, "requests": 120, "server_errors": 1}


def post(path: str, body: dict) -> str:
    req = urllib.request.Request(f"{URL}{path}", json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as res:
            return f"{res.status} {res.read().decode()}"
    except urllib.error.HTTPError as e:
        sys.exit(f"{path} -> {e.code} {e.read().decode()[:1000]}")


print("POST /api/v1/events ->", post("/api/v1/events", {"events": [{"event": e} for e, _ in EVENTS]}))
for e, table in EVENTS:
    print(f"  {e['event_id']}  {e['category']:<12} {e['event_name']:<24} -> {table}")
print("POST /api/v1/ingest/http-summary ->", post("/api/v1/ingest/http-summary", SUMMARY))
print("  DB 에는 남지 않는다. service_http_requests_total, service_http_server_errors_total 만 오른다")
print(f"request_id 앞부분: demo-{RUN}")
