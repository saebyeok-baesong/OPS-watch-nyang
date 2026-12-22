"""환경변수 설정. 로컬은 .env, 클러스터는 Secret과 ConfigMap으로 넣는다."""
from functools import lru_cache
from typing import Annotated, Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from app.events import Environment
from app.guardrail import Mode


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # 접수. 토큰을 둘로 나눈 이유: kube-bench Job에 있는 보안 보고 토큰이 새도 장애를 위조할 수 없게 한다
    alertmanager_token: str = "change-me"
    security_report_token: str = "change-me-too"
    # 이벤트와 기록을 보내는 프로그램마다 다르다
    worker_token: str = "change-me-worker"
    approvals_token: str = "change-me-approvals"
    # 풀스택 웹이 장애와 일일 보고를 읽을 때만 쓴다. 비어 있으면 이 토큰으로는 아무것도 부르지 못한다
    fullstack_token: str = ""
    # 클러스터 밖에서 ALB 로 장애 이벤트, 1분 요약, 보안 결과를 보내는 쪽. 비우면 아무도 못 쓴다
    external_token: str = ""
    # 매무새 api 가 이벤트와 1분 요약을 보낼 때 쓴다. 매무새 쪽 이름은 OPS_INGEST_TOKEN
    maemusae_token: str = "change-me-maemusae"
    # worker 와 승인 봇이 저장을 보내는 주소
    ops_api_url: str = "http://localhost:8000"
    dedupe_ttl_sec: int = 600

    environment: Environment = "development"
    # 승인한 사람의 Discord ID 를 가명(op_v1_...)으로 바꾸는 HMAC 키
    actor_hmac_key: str = "change-me-actor"

    # 큐
    redis_url: str = "redis://localhost:6379/0"
    queue_stream: str = "incidents"
    queue_group: str = "ops-workers"
    queue_dlq_stream: str = "incidents:dlq"
    queue_claim_idle_ms: int = 15 * 60 * 1000

    # RDS ops 의 watchnyang DB 하나. 스키마와 계정 권한은 app/db.py. 계정은 프로세스마다 다르다
    database_url: str = "postgresql://ops:ops@localhost:55432/watchnyang"
    # 운영은 비밀번호 없이 IAM 토큰으로 접속한다. 로컬은 DATABASE_URL 의 비밀번호를 쓴다
    db_iam_auth: bool = False
    aws_region: str = "ap-northeast-2"
    # 프로세스 하나의 최대 DB 연결 수. 운영 값은 docs/infra-requirements.md
    db_pool_max: int = 4

    # 임베딩. inf_document.embedding이 vector(384)라서 모델을 바꾸면 마이그레이션이 필요하다
    embedding_provider: str = "fastembed"  # fastembed | hash(테스트용)
    embedding_model: str = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"

    # LLM. 모델 이름과 단가는 기본값을 쓰기 전에 OpenAI 모델 목록과 요금표에서 확인한다
    light_model: str = "openai:gpt-4.1-mini"
    heavy_model: str = "openai:gpt-4.1"
    # 100만 토큰당 USD [입력, 출력]. 표에 없는 모델은 0으로 계산되어 예산 상한이 듣지 않는다
    model_prices: dict[str, list[float]] = Field(
        default_factory=lambda: {"openai:gpt-4.1-mini": [0.40, 1.60], "openai:gpt-4.1": [2.0, 8.0]}
    )
    llm_cache_ttl_sec: int = 86400
    incident_budget_usd: float = 0.5

    # 런북 검색
    retrieval_cache_ttl_sec: int = 600
    retrieval_top_k: int = 5
    retrieval_lookback_days: int = 365
    context_chunk_max_chars: int = 1200
    runbook_base_url: str = "https://github.com/saebyeok-baesong/OPS-watch-nyang/blob/main/knowledge"

    # 근거 수집. 비우면 그 근거 없이 접수한다
    loki_url: str = ""

    # 장애의 5xx 통계를 읽고 OTLP 로 받은 지표를 넘기는 곳. 비우면 통계 조회는 503 이고 지표는 DB 에만 둔다
    prometheus_url: str = ""
    # 매무새 stdout 수집을 끄기 전에는 Loki 에 같은 줄이 두 번 들어가 끈다(SPEC service-otlp.md 옮기는 순서 4)
    otlp_logs_to_loki: bool = False

    # 받은 OTLP 로그와 트레이스를 저장하기 전에 가리는 가드레일. 비우면 app/otlp.py 의 규칙으로만 가린다
    guardrail_url: str = ""
    # deep 은 이름과 주소도 가린다. 가드레일 Pod 에 GUARDRAIL_ENABLE_ML=true 가 있어야 한다
    guardrail_mode: Mode = "fast"
    # 요청 하나에 쓰는 시간. 넘으면 503 이다. 매무새 전송 제한 시간(10초)보다 짧아야 같은 기록이 두 번 저장되지 않는다
    guardrail_timeout_sec: float = 1.5

    # 와치냥 웹에 장애 알림을 보내는 곳(SERVICE-watch-nyang 백엔드). 비우면 보내지 않는다. 서명 비밀값이 함께 있어야 한다
    web_notify_url: str = ""
    web_notify_secret: str = ""

    # Discord. 메시지 게시와 승인 버튼을 봇 하나가 맡는다
    discord_bot_token: str = ""
    discord_incident_channel_id: str = ""
    discord_security_channel_id: str = ""
    # 승인할 수 있는 Discord 역할 ID. 쉼표로 나눈다. 이 중 하나라도 가진 사람이 승인한다. 비우면 아무도 승인하지 못한다
    discord_approver_role_ids: Annotated[list[str], NoDecode] = []
    # python -m app.approvals approve(Discord 없이 승인)를 허용한다. 로컬 데모만 켠다. 운영에서 켤지는 정하지 않았다
    cli_approval_enabled: bool = False

    # 롤백(INFRA 레포 PR)
    github_app_id: str = ""
    github_app_installation_id: str = ""
    github_app_private_key: str = ""
    infra_repo: str = "saebyeok-baesong/INFRA-watch-nyang"
    infra_branch: str = "main"
    images_path: str = "gitops/apps/images.yaml"
    # github: GitHub App으로 INFRA 레포. local-git: 로컬 bare 저장소(demo/ 전용, GitHub 없이 롤백까지 돌려 본다)
    infra_repo_backend: Literal["github", "local-git"] = "github"
    infra_local_git_dir: str = "/gitops/infra.git"
    # local-git PR에는 웹 주소가 없다. Discord 링크 버튼이 http 주소를 요구해서 자리표시 주소를 쓴다
    infra_local_pr_url: str = "http://localhost/local-gitops/pulls"
    rollback_apps: list[str] = ["web", "api"]
    rollback_window_min: int = 30
    deploy_history_depth: int = 20

    # 코드 수정안(원인 분석, 수정 코드 생성, diff, 영향 범위). 코드 읽기 App은 SERVICE 하나에 Contents, Metadata 읽기만 준다.
    # 비우면 코드 없이 원인 분석에서 끝난다
    code_app_id: str = ""
    code_app_installation_id: str = ""
    code_app_private_key: str = ""
    service_repo: str = "saebyeok-baesong/SERVICE-maemusae"
    service_ref: str = "main"
    # 앱 -> SERVICE 레포 안 소스 디렉터리. 영향 범위가 Python만 보므로 지금은 api만. web(frontend, TS)은 나중에 더한다
    service_source_dirs: dict[str, str] = Field(default_factory=lambda: {"api": "backend"})
    source_cache_dir: str = "/tmp/ops-source"
    # 수정안이 diff 형식이 아니면 실패 사유를 붙여 다시 만든다. 이 횟수까지
    fix_max_attempts: int = 2

    # 보안 일일 보고(한국 시각)
    security_report_hour_kst: int = 9
    # 실시간 보안 사건 Discord 알림 발송 등급 (쉼표 구분, 기본 P1·P2)
    security_alert_severities: Annotated[list[str], NoDecode] = ["P1", "P2"]
    # GitHub Actions 스캔 결과가 올라오는 S3 버킷(INFRA output security_scan_bucket). 비우면 가져오지 않는다
    security_scan_bucket: str = ""

    @field_validator("discord_approver_role_ids", "security_alert_severities", mode="before")
    @classmethod
    def _comma_separated(cls, v):
        return [r.strip() for r in v.split(",") if r.strip()] if isinstance(v, str) else v


@lru_cache
def get_settings() -> Settings:
    return Settings()
