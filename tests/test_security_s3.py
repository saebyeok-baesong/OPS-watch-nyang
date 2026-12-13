"""CI가 S3에 올린 스캔 결과를 worker 가 읽어 통합 API 로 보낸다. S3는 moto로 바꿔 끼워 boto3 호출을 그대로 지나간다."""
import json
from datetime import datetime, timedelta, timezone

import boto3
import pytest
from moto import mock_aws

from app.security.findings import Severity
from app.security.scans import ScanSync, parse_key
from tests.test_security import GITLEAKS, SECRET, TRIVY

BUCKET = "maemusae-private-123456789012"


@pytest.fixture
def s3(monkeypatch):
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(name, "testing")
    with mock_aws():
        client = boto3.client("s3", region_name="ap-northeast-2")
        client.create_bucket(Bucket=BUCKET, CreateBucketConfiguration={"LocationConstraint": "ap-northeast-2"})
        yield client


def upload(s3, key: str, body) -> None:
    s3.put_object(Bucket=BUCKET, Key=key, Body=body if isinstance(body, bytes) else json.dumps(body).encode())


def rows(c, sql: str) -> list[dict]:
    with c.db.connection() as conn:
        return conn.execute(sql).fetchall()


@pytest.fixture
def sync(system, s3) -> ScanSync:
    return ScanSync(system.worker.security, s3, BUCKET, system.worker.api.save_scan)


P = "security-scans/"
LEAKS, VULNS = f"{P}SERVICE-maemusae/gitleaks/2026-11-25/111.json", f"{P}OPS-watch-nyang/trivy/2026-11-25/222.json"


def test_key_contract():
    assert parse_key(LEAKS) == ("SERVICE-maemusae", "gitleaks", "111")
    for bad in ("SERVICE-maemusae/trivy/2026-11-25/1.json", f"{P}SERVICE-maemusae/kube-bench/2026-11-25/1.json",
                f"{P}OTHER/trivy/2026-11-25/1.json", f"{P}OPS-watch-nyang/trivy/2026-13-01/1.json",
                f"{P}OPS-watch-nyang/trivy/2026-11-25/1.sarif", LEAKS + "\n"):
        with pytest.raises(ValueError):
            parse_key(bad)


def test_uploaded_scans_are_stored_once(system, s3, sync):
    upload(s3, LEAKS, GITLEAKS)
    upload(s3, VULNS, TRIVY)
    upload(s3, "loki/chunk", b"other data in the same bucket")

    assert sync.sync() == {LEAKS: {"status": "stored", "findings": 1}, VULNS: {"status": "stored", "findings": 3}}
    assert sync.sync() == {}, "이미 넣은 키는 다시 읽지 않는다"
    runs = rows(system, "SELECT source, target, run_url, finding_count FROM security_runs ORDER BY source")
    assert runs == [
        {"source": "gitleaks", "target": "SERVICE-maemusae", "finding_count": 1,
         "run_url": "https://github.com/saebyeok-baesong/SERVICE-maemusae/actions/runs/111"},
        {"source": "trivy", "target": "OPS-watch-nyang", "finding_count": 3,
         "run_url": "https://github.com/saebyeok-baesong/OPS-watch-nyang/actions/runs/222"},
    ]
    [leak] = rows(system, "SELECT severity FROM security_findings WHERE source = 'gitleaks'")
    assert leak["severity"] == Severity.CRITICAL, "비밀번호 유출은 최고 심각도"
    assert SECRET not in str(rows(system, "SELECT * FROM security_findings"))


def test_two_workers_sending_one_object_store_it_once(system):
    send = system.worker.api.save_scan
    assert send(LEAKS, json.dumps(GITLEAKS).encode())["status"] == "stored"
    assert send(LEAKS, json.dumps(GITLEAKS).encode()) == {"status": "duplicate"}
    assert rows(system, "SELECT count(*) AS n FROM security_runs") == [{"n": 1}]


def test_broken_objects_are_recorded_without_their_content_and_not_retried(system, s3, sync):
    upload(s3, f"{P}SERVICE-maemusae/trivy/2026-11-25/1.json", f"not json {SECRET}".encode())
    upload(s3, f"{P}SERVICE-maemusae/gitleaks/2026-11-25/2.json", {"not": "a list"})
    upload(s3, f"{P}SERVICE-maemusae/gitleaks/2026-11-25/3.json", [SECRET])
    upload(s3, f"{P}SERVICE-maemusae/gitleaks/2026-11-25/4.json", f'"{SECRET}"'.encode())
    upload(s3, f"{P}somewhere/else.json", GITLEAKS)

    assert [r["status"] for r in sync.sync().values()] == ["rejected"] * 5
    assert sync.sync() == {}
    errors = rows(system, "SELECT key, error FROM security_scan_objects WHERE run_id IS NULL")
    assert len(errors) == 5 and all(e["error"] for e in errors) and SECRET not in str(errors)
    assert rows(system, "SELECT count(*) AS n FROM security_runs") == [{"n": 0}]


def test_oversized_object_is_not_read(system, s3, sync, monkeypatch):
    monkeypatch.setattr("app.security.scans.MAX_BYTES", 10)
    upload(s3, LEAKS, GITLEAKS)
    assert [r["status"] for r in sync.sync().values()] == ["rejected"]


def test_s3_is_read_every_ten_minutes_and_failures_do_not_stop_the_worker(system, s3, sync):
    now = datetime(2026, 12, 13, tzinfo=timezone.utc)
    upload(s3, LEAKS, GITLEAKS)
    sync.bucket = "no-such-bucket"
    sync.tick(now)
    sync.bucket = BUCKET
    sync.tick(now + timedelta(minutes=9))
    assert rows(system, "SELECT 1 FROM security_runs") == []
    sync.tick(now + timedelta(minutes=10))
    assert len(rows(system, "SELECT 1 FROM security_runs")) == 1


def test_one_object_the_api_cannot_store_does_not_stop_the_others(system, s3, sync):
    """PostgreSQL 이 받지 않는 글자가 든 결과는 500 이 된다."""
    upload(s3, VULNS, {"Results": [{"Target": "t", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-1", "Severity": "HIGH", "Title": "a\0b", "PkgName": "p"}]}]})
    upload(s3, LEAKS, GITLEAKS)
    sync.tick(datetime(2026, 12, 13, tzinfo=timezone.utc))
    assert rows(system, "SELECT source FROM security_runs") == [{"source": "gitleaks"}]


def test_only_the_worker_can_send_scans(system):
    assert system.approvals.api.http.put("/api/v1/security/scans", params={"key": LEAKS}, content=b"[]").status_code == 401
