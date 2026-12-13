"""INFRA 레포. 배포 이력은 키 없이 읽고(공개 저장소), 승인된 롤백 PR은 롤백 App 자격으로 열고 merge한다.

App 권한은 INFRA 레포 하나에 contents, pull requests 쓰기만 준다. git clone 없이 REST API만 쓴다.
"""
import base64
import logging
import time
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime

import httpx
import jwt

from app.core import retry

from app.deploys import ImagesFileError, Revision, parse_images, set_image

log = logging.getLogger(__name__)
API = "https://api.github.com"
MERGE_ATTEMPTS, MERGE_WAIT_SEC = 5, 2


class GitHubAppAuth:
    """설치 토큰은 1시간 유효하다. 만료 5분 전에 새로 받는다."""

    def __init__(self, app_id: str, installation_id: str, private_key: str, http: httpx.Client):
        self.app_id, self.installation_id, self.private_key, self.http = app_id, installation_id, private_key, http
        self._token, self._expires = "", 0.0

    def token(self) -> str:
        if time.time() < self._expires - 300:
            return self._token
        now = int(time.time())
        app_jwt = jwt.encode({"iat": now - 60, "exp": now + 540, "iss": self.app_id}, self.private_key, algorithm="RS256")
        # 토큰 발급은 다시 불러도 새 토큰 하나를 받을 뿐이다
        resp = retry.call(lambda: self.http.post(f"/app/installations/{self.installation_id}/access_tokens",
                                                 headers={"Authorization": f"Bearer {app_jwt}"}),
                          what="github installation token")
        resp.raise_for_status()
        body = resp.json()
        self._token = body["token"]
        self._expires = datetime.fromisoformat(body["expires_at"]).timestamp()
        return self._token


@dataclass(frozen=True)
class PullRequest:
    number: int
    url: str
    head_sha: str
    state: str          # open | closed
    merged: bool
    base_ref: str


@dataclass(frozen=True)
class PullFile:
    filename: str
    status: str         # added | modified | removed | renamed ...
    patch: str | None   # GitHub가 큰 diff는 비워 보낸다


def _pr(body: dict) -> PullRequest:
    return PullRequest(body["number"], body["html_url"], body["head"]["sha"], body["state"], bool(body.get("merged")),
                       body["base"]["ref"])


class InfraRepo:
    def __init__(self, repo: str, branch: str, images_path: str, auth: GitHubAppAuth | None, http: httpx.Client):
        self.repo, self.branch, self.path, self.auth, self.http = repo, branch, images_path, auth, http
        # 커밋의 내용은 바뀌지 않는다. 키 없이는 시간당 60번만 읽을 수 있어 한 번 읽은 커밋은 다시 읽지 않는다
        self._at_commit: dict[str, str] = {}

    def _call(self, method: str, url: str, **kwargs) -> httpx.Response:
        headers = {**({"Authorization": f"Bearer {self.auth.token()}"} if self.auth else {}), "Accept": "application/vnd.github+json",
                   "X-GitHub-Api-Version": "2022-11-28", **kwargs.pop("headers", {})}
        # 읽기(GET)만 다시 보낸다. 쓰기는 open_rollback_pr 가 이미 남은 단계만 하도록 짜여 있어 호출한 쪽이 다시 부른다
        return retry.call(lambda: self.http.request(method, f"/repos/{self.repo}{url}", headers=headers, **kwargs),
                          what=f"github {method} {url}", idempotent=method == "GET",
                          attempts=3 if method == "GET" else 1)

    def _file(self, ref: str) -> tuple[str, str]:
        resp = self._call("GET", f"/contents/{self.path}", params={"ref": ref})
        resp.raise_for_status()
        body = resp.json()
        return base64.b64decode(body["content"]).decode(), body["sha"]

    def history(self, depth: int) -> Iterator[Revision]:
        """images.yaml을 바꾼 커밋을 최신부터. 파일 내용은 꺼낼 때 하나씩 읽는다. 형식이 깨진 옛 커밋은 건너뛴다."""
        resp = self._call("GET", "/commits", params={"path": self.path, "sha": self.branch, "per_page": depth})
        resp.raise_for_status()
        for c in resp.json():
            try:
                if c["sha"] not in self._at_commit:
                    self._at_commit[c["sha"]] = self._file(c["sha"])[0]
                images = parse_images(self._at_commit[c["sha"]])
            except ImagesFileError as e:
                log.warning("images.yaml at %s skipped: %s", c["sha"][:7], e)
                continue
            yield Revision(c["sha"], datetime.fromisoformat(c["commit"]["committer"]["date"]), c["commit"]["message"], images)

    def current_images(self) -> dict[str, str]:
        return parse_images(self._file(self.branch)[0])

    def open_rollback_pr(self, branch: str, app: str, image: str, title: str, body: str) -> PullRequest:
        """같은 branch로 다시 불러도 PR은 하나다. 중간에 죽었으면 남은 단계만 한다."""
        existing = self._find_pr(branch)
        if existing:
            return existing
        base = self._call("GET", f"/git/ref/heads/{self.branch}").raise_for_status().json()["object"]["sha"]
        resp = self._call("POST", "/git/refs", json={"ref": f"refs/heads/{branch}", "sha": base})
        if resp.status_code != 422:  # 422: branch가 이미 있다(이전 시도가 만들었다)
            resp.raise_for_status()
        text, blob = self._file(branch)
        if parse_images(text).get(app) != image:
            self._call("PUT", f"/contents/{self.path}", json={
                "message": title, "branch": branch, "sha": blob,
                "content": base64.b64encode(set_image(text, app, image).encode()).decode(),
            }).raise_for_status()
        resp = self._call("POST", "/pulls", json={"title": title, "head": branch, "base": self.branch, "body": body})
        if resp.status_code == 422 and (pr := self._find_pr(branch)):
            return pr
        resp.raise_for_status()
        return _pr(resp.json())

    def _find_pr(self, branch: str) -> PullRequest | None:
        owner = self.repo.split("/")[0]
        resp = self._call("GET", "/pulls", params={"head": f"{owner}:{branch}", "state": "all"})
        resp.raise_for_status()
        pulls = resp.json()
        return _pr(pulls[0]) if pulls else None

    def pull(self, number: int) -> PullRequest:
        return _pr(self._call("GET", f"/pulls/{number}").raise_for_status().json())

    def pull_files(self, number: int) -> list[PullFile]:
        resp = self._call("GET", f"/pulls/{number}/files", params={"per_page": 100})
        resp.raise_for_status()
        return [PullFile(f["filename"], f["status"], f.get("patch")) for f in resp.json()]

    def merge(self, number: int, head_sha: str, title: str) -> tuple[bool, str]:
        """head_sha가 다르면 GitHub가 거절한다. 확인한 뒤 누가 PR에 커밋을 더했으면 merge하지 않는다."""
        for _ in range(MERGE_ATTEMPTS):
            resp = self._call("PUT", f"/pulls/{number}/merge",
                              json={"sha": head_sha, "merge_method": "squash", "commit_title": title})
            # 방금 연 PR은 GitHub가 충돌 여부를 계산하는 동안 405를 준다
            if resp.status_code != 405:
                break
            time.sleep(MERGE_WAIT_SEC)
        if resp.status_code == 200:
            return True, resp.json().get("sha", "")
        return False, f"HTTP {resp.status_code}: {resp.json().get('message', resp.text)[:300]}"


def make_infra_repo(settings) -> InfraRepo:
    s = settings
    http = httpx.Client(base_url=API, timeout=10)
    auth = None
    if s.github_app_private_key:
        auth = GitHubAppAuth(s.github_app_id, s.github_app_installation_id, s.github_app_private_key, http)
    return InfraRepo(s.infra_repo, s.infra_branch, s.images_path, auth, http)
