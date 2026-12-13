"""GitHub Actions 보안 스캔 결과(SPEC contracts/security-scan-upload.md).

러너는 클러스터 밖이라 ClusterIP api에 닿지 않는다. 그래서 CI는 도구 JSON을 S3에 올리고, worker가 읽어 통합 API로 보낸다.
worker는 내용을 보지 않는다. 키와 본문을 검사하고 비밀값을 버리는 일은 통합 API가 한다.
"""
import json
import logging
import re
from collections.abc import Callable
from datetime import date, datetime, timedelta

from app.api_client import ApiRefused
from app.security.findings import SecurityReportIn, Source, parse
from app.security.store import SecurityReader, SecurityStore

log = logging.getLogger(__name__)

SCAN_REPOS = ("SERVICE-maemusae", "OPS-watch-nyang", "INFRA-watch-nyang")
SCAN_TOOLS = (Source.TRIVY, Source.GITLEAKS)
# 버킷을 다른 로그와 함께 쓴다. worker 는 이 접두사 아래만 읽을 수 있다(INFRA iam/policies/ops-worker.json.tftpl)
SCAN_PREFIX = "security-scans/"
KEY_RE = re.compile(rf"{SCAN_PREFIX}({'|'.join(SCAN_REPOS)})/({'|'.join(SCAN_TOOLS)})/(\d{{4}}-\d{{2}}-\d{{2}})/(\d+)\.json")
SYNC_EVERY = timedelta(minutes=10)
MAX_BYTES = 20 * 1024 * 1024


def parse_key(key: str) -> tuple[str, Source, str]:
    """(저장소, 도구, 실행 번호)."""
    m = KEY_RE.fullmatch(key)
    if not m:
        raise ValueError(f"키가 {SCAN_PREFIX}<repo>/<tool>/<YYYY-MM-DD>/<run_id>.json 형식이 아니다")
    date.fromisoformat(m[3])
    return m[1], Source(m[2]), m[4]


def record_scan(store: SecurityStore, key: str, body: bytes, github_owner: str) -> dict:
    """통합 API 가 부른다. 같은 키는 한 번만 넣는다. 고쳐지지 않는 객체는 사유를 남겨 다시 읽지 않게 한다."""
    try:
        repo, tool, run_id = parse_key(key)
        findings = parse(tool, SecurityReportIn(target=repo, report=json.loads(body)))
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        # 파서의 오류 문구에는 스캔이 찾은 비밀값이 섞일 수 있어 종류만 남긴다
        reason = str(e) if type(e) is ValueError else f"본문을 읽지 못했다: {type(e).__name__}"
        store.reject_object(key, reason)
        return {"status": "rejected", "reason": reason}
    run_url = f"https://github.com/{github_owner}/{repo}/actions/runs/{run_id}"
    if store.record_object(key, tool, repo, run_url, findings) is None:
        return {"status": "duplicate"}
    return {"status": "stored", "findings": len(findings)}


class ScanSync:
    """worker 가 메시지를 기다리는 틈마다 tick() 을 부른다."""

    def __init__(self, reader: SecurityReader, s3, bucket: str, send: Callable[[str, bytes], dict]):
        self.reader, self.s3, self.bucket, self.send = reader, s3, bucket, send
        self.next_at: datetime | None = None

    def tick(self, now: datetime) -> None:
        if self.next_at and now < self.next_at:
            return
        self.next_at = now + SYNC_EVERY
        from botocore.exceptions import BotoCoreError, ClientError

        try:
            if results := self.sync():
                log.info("scan results: %s", results)
        except (BotoCoreError, ClientError) as e:
            # 넣지 못한 키는 다음 차례에 다시 읽는다
            log.error("scan results from s3 failed: %s", e)

    def sync(self) -> dict[str, dict]:
        """새 객체의 키와 통합 API 의 답."""
        pages = self.s3.get_paginator("list_objects_v2").paginate(Bucket=self.bucket, Prefix=SCAN_PREFIX)
        sizes = {o["Key"]: o["Size"] for page in pages for o in page.get("Contents", [])}
        results = {}
        for key in sorted(sizes.keys() - self.reader.ingested(list(sizes))):
            if sizes[key] > MAX_BYTES:
                log.error("%s 는 %d 바이트라 읽지 않는다", key, sizes[key])
                body = b""
            else:
                body = self.s3.get_object(Bucket=self.bucket, Key=key)["Body"].read()
            try:
                results[key] = self.send(key, body)
            except ApiRefused as e:
                # 객체 하나 때문에 장애 분석까지 멈추지 않는다. 다음 차례에 다시 보낸다
                log.error("%s 를 저장하지 못했다: %s", key, e)
        return results
