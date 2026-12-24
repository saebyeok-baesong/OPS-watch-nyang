# INFRA 레포가 준비할 것

OPS 이미지 하나를 INFRA `gitops/`에서 세 Deployment와 마이그레이션 Job으로 올립니다. 이 문서는 그 정의를 쓰는 사람을 위한 목록입니다. 매니페스트 자체는 INFRA에 둡니다.

## 워크로드

모두 `watchnyang` namespace에 둡니다.

| 이름 | 명령 | 개수 | 쿠버네티스 권한 | 바깥으로 나가는 연결 |
| --- | --- | --- | --- | --- |
| api | 이미지 기본 명령(`uvicorn app.main:app --host 0.0.0.0 --port 8000`) | 1개 이상 | 없음 | Loki, Prometheus, `api.github.com`, Redis, RDS ops |
| worker | `python -m app.worker` | 2개 권장 | 없음(`automountServiceAccountToken: false`) | api, Loki, `api.openai.com`, `discord.com`, `api.github.com`, S3, Redis, RDS ops(읽기, 체크포인트) |
| approvals | `python -m app.approvals` | 1개, `strategy: Recreate` | 없음 | api, `gateway.discord.gg`(wss), `discord.com`, `api.github.com` |
| migrate | `python -m app.db` | Argo CD PreSync Job | 없음 | RDS ops |

- api와 worker에 init container `python -m app.wait --schema`(worker는 `--schema --redis`)를 붙이면 마이그레이션이 끝난 뒤에 뜹니다.
- api의 liveness probe는 `/livez`, readiness probe는 `/readyz`입니다. `/readyz`는 DB만 봅니다. Redis가 멈추면 지표 `dependency_up{name="redis"}`가 0이 되고 새 경보 접수는 503을 돌려줍니다. Alertmanager가 다시 보냅니다. 이 지표가 0이면 Discord로 알리는 규칙이 필요합니다.
- worker는 저장하지 못한 이벤트를 Loki에서 다시 읽습니다. worker에도 `LOKI_URL`을 줍니다. Loki 라벨 `namespace="watchnyang"`과 `container`가 `api`, `worker`, `approvals`여야 합니다. 마지막으로 끝까지 읽은 뒤 지난 시간이 api의 지표 `loki_sweep_age_seconds`입니다. 300을 넘거나 지표가 없으면 알리고, `ingest_rejected_total`이 늘어도 알리는 규칙이 필요합니다.
- api의 Service는 ClusterIP입니다. Alertmanager가 있는 monitoring namespace, kube-bench Job, worker, approvals, 매무새 api Pod에서만 들어오게 NetworkPolicy로 막습니다. 매무새 api 는 `http://ops-api.watchnyang.svc.cluster.local:8000`으로 이벤트(`POST /api/v1/events`)와 1분 요약(`POST /api/v1/ingest/http-summary`)을 보냅니다. OTLP 로그, 트레이스, 지표는 `/otlp/v1/{logs,traces,metrics}`로 같은 토큰을 씁니다(SPEC `contracts/service-otlp.md`).
- `inf_telemetry` 는 받은 날(UTC)로 나눕니다. 소유자 계정(migrate Job 과 같은 접속)으로 `python -m app.db partitions` 를 하루 한 번 돌리는 CronJob 이 있어야 합니다. 3일 앞 파티션을 만들고 30일 지난 파티션을 지웁니다. 빠지면 3일 뒤부터 OTLP 저장이 503 으로 실패합니다.
- api 는 OTLP 지표를 `PROMETHEUS_URL` 의 `/api/v1/otlp/v1/metrics` 로 넘깁니다. Prometheus 에 OTLP 수신기(`enableOTLPReceiver`)를 켜고 리소스 속성 `namespace`, `container`, `pod` 를 라벨로 올려야(`otlp.promoteResourceAttributes`) 합니다. 비우면 넘기지 않습니다.
- OTLP 로그는 `OTLP_LOGS_TO_LOKI=true` 일 때만 `LOKI_URL` 의 push API 로 넘깁니다. 매무새 stdout 수집을 끄기 전에는 같은 줄이 두 번 들어가므로 false 로 둡니다. false 여도 DB 에는 남습니다.
- api 는 받은 OTLP 로그와 트레이스를 `GUARDRAIL_URL`(`http://guardrail.watchnyang.svc.cluster.local:8000`)의 `POST /v1/sanitize-logs` 로 가린 뒤 저장합니다. 가드레일 NetworkPolicy 가 ops-api 를 받아야 합니다. `GUARDRAIL_MODE=deep` 은 가드레일에 `GUARDRAIL_ENABLE_ML=true` 가 있어야 이름과 주소를 가립니다. 꺼져 있으면 오류 없이 `fast` 와 같게 동작합니다. 가드레일이 멈추면 503 을 주고, 매무새가 다시 보내다 포기한 로그와 트레이스는 잃습니다. 지표는 영향을 받지 않습니다.
- 넘기기 실패는 지표 `ingest_telemetry_forwarded_total{outcome="retry"|"dropped"|"rejected"}` 로 셉니다. dropped, rejected 가 늘면 알리는 규칙이 필요합니다.
- approvals를 두 개 띄우면 두 봇 세션이 같은 클릭을 받을 수 있습니다. merge는 DB 제약 때문에 한 번이지만 답이 두 번 달립니다. 그래서 한 개입니다.
- 런북은 이미지 안 `knowledge/`에 있고 worker가 시작할 때 바뀐 청크만 임베딩합니다. 따로 Job이 필요 없습니다.
- ECR 저장소는 `ops` 하나입니다. 위 네 워크로드가 모두 같은 이미지를 명령만 바꿔 씁니다.

### CI 보안 스캔 결과

GitHub Actions 러너는 클러스터 밖이라 ClusterIP인 api에 닿지 않습니다. 그래서 CI는 Trivy, gitleaks JSON을 S3에 올립니다. worker가 10분마다 새 객체를 읽어 api로 보내고, api가 검사해 security 스키마에 넣습니다. 계약은 [SPEC contracts/security-scan-upload.md](https://github.com/saebyeok-baesong/SPEC-watch-nyang/blob/main/contracts/security-scan-upload.md)에 있습니다.

| 항목 | 값 |
| --- | --- |
| ServiceAccount | `watchnyang/ops-worker` |
| worker 환경변수 | `SECURITY_SCAN_BUCKET`(INFRA output `security_scan_bucket`), `AWS_REGION=ap-northeast-2` |
| api 환경변수 | `INFRA_REPO`(실행 링크의 조직 이름을 여기서 읽는다) |
| AWS 권한 | EKS Pod Identity. `security-scans/` 아래만 `s3:ListBucket`, `s3:GetObject` |

- 이미 넣은 객체 키는 security 스키마의 `security_scan_objects`에 남깁니다. worker 둘이 같은 객체를 보내도 한 번만 들어갑니다.
- 키나 JSON 형식이 틀린 객체와 20MiB를 넘는 객체는 사유와 함께 기록하고 다시 읽지 않습니다. S3 읽기가 실패하면 오류 로그를 남기고 10분 뒤 다시 읽습니다.
- 객체는 90일 뒤 지워집니다. 이미 넣은 결과는 security 스키마에 남습니다.

## 데이터베이스와 Redis

RDS ops 의 DB `watchnyang` 하나에 스키마 셋을 둡니다. DB, 스키마, 계정, 확장(`vector`, `pg_trgm`)은 INFRA `terraform/sql/ops-db-roles.sql`이 만들고, 테이블과 테이블 권한은 migrate Job이 만듭니다. 권한표는 `app/db.py`의 `TABLES`입니다.

| 스키마 | 내용 |
| --- | --- |
| `infra_incident` | 장애, 경보 이력(`inf_alert`), 조치, 런북 벡터, 장애 보고서, LLM 호출, 받은 인프라 이벤트(`inf_service_event`), 담당자(`inf_operator`) |
| `security` | 보안 사건, 받은 보안 이벤트(`sec_event`), 스캔 결과, 일일 보고, 가져온 S3 키. 보안 사건의 사람 열은 `infra_incident.inf_operator`를 가리킨다 |
| `langgraph` | 분석 이어하기용 체크포인트 |

| 워크로드 | DB 계정 | `infra_incident`, `security` | `langgraph` | `DB_POOL_MAX` |
| --- | --- | --- | --- | --- |
| api | `ingest_app` | 읽기, 쓰기. 기록 테이블은 넣기만 한다 | 없음 | 8 |
| worker | `worker_app` | 읽기 | 읽기, 쓰기 | 4 |
| migrate | `watchnyang_owner` | 소유자 | 소유자 | 쓰지 않는다(연결 하나) |

- `DATABASE_URL=postgresql://<계정>@<RDS ops 주소>:5432/watchnyang`과 `DB_IAM_AUTH=true`를 줍니다. 비밀번호가 없어 비밀이 아닙니다. 토큰은 연결할 때마다 Pod Identity 자격으로 만듭니다.
- approvals는 DB 계정이 없습니다. 장애를 읽는 것도 api에 묻습니다.
- worker와 approvals에는 `OPS_API_URL`(api의 Service 주소)과 각자의 토큰을 줍니다.

### Redis

`watchnyang` namespace에 StatefulSet(Pod 하나)으로 띄웁니다. ElastiCache는 쓰지 않습니다. 큐(Redis Streams)와 캐시를 담습니다. AOF(`--appendonly yes`)와 PVC를 붙이면 하루 안의 Pod 재시작에는 큐 메시지가 남습니다.

클러스터를 매일 내리면 Redis 데이터도 함께 사라집니다. 받아들인 결정이고, 뜻은 다음과 같습니다.

- 코어 타임이 끝나면 큐가 비워집니다. 클러스터를 내릴 때 아직 분석하지 않은 장애는 다음 날로 넘어가지 않습니다. 그 장애는 infra_incident 스키마에 `queued` 또는 `running`으로 남고 메시지는 올라가지 않습니다. 다시 처리하려면 Alertmanager가 다시 보내야 합니다.
- 실패 메시지 보관 스트림(`incidents:dlq`)도 사라집니다. 실패 사유는 infra_incident 스키마의 장애 상태(`failed`, `error`)에 남습니다.
- 중복 제거 키(10분), LLM 응답 캐시, 임베딩 캐시, 검색 캐시가 비워집니다. 다음 날 첫 장애는 캐시 없이 돌아 LLM 비용이 조금 더 듭니다.
- 장애 기록, 조치(롤백) 기록, LangGraph 체크포인트, 보안 결과는 RDS에 있어 남습니다.

## 비밀값

Secrets Manager `maemusae/ops`에 넣고 External Secrets로 옮깁니다.

| 키 | 쓰는 워크로드 |
| --- | --- |
| `ALERTMANAGER_TOKEN` | api. 같은 값을 monitoring namespace의 Alertmanager Secret에도 넣는다 |
| `SECURITY_REPORT_TOKEN` | api. 같은 값을 kube-bench Job에도 넣는다. GitHub Actions에는 넣지 않는다 |
| `WORKER_TOKEN` | api, worker |
| `APPROVALS_TOKEN` | api, approvals |
| `FULLSTACK_TOKEN` | api. 풀스택 웹이 읽기(장애 목록, 장애 한 건, 5xx 통계, 일일 보고)만 부른다. 다른 워크로드에는 넣지 않는다 |
| `MAEMUSAE_TOKEN` | api. 값은 Secrets Manager `watchnyang/maemusae-ingest-token`. 같은 값을 매무새 api 의 `OPS_INGEST_TOKEN`에도 넣는다 |
| `OPENAI_API_KEY` | worker. OpenAI 실제 키가 아니라 LiteLLM 가상 키(Secrets Manager `watchnyang/ops-llm-key`). `OPENAI_BASE_URL=http://litellm.watchnyang.svc:4000` 과 같이 준다 |
| `ACTOR_HMAC_KEY` | approvals. 이벤트 로그에 승인한 사람을 Discord ID 대신 가명(`op_v1_` 뒤 64자, SPEC 공통 이벤트 형식의 가명 규칙)으로 남기는 키. 32자 이상 |
| `DISCORD_BOT_TOKEN` | worker, approvals |
| `GITHUB_APP_ID`, `GITHUB_APP_INSTALLATION_ID`, `GITHUB_APP_PRIVATE_KEY` | 롤백 App. approvals만 쓴다(롤백 PR 열기, merge) |
| `CODE_APP_ID`, `CODE_APP_INSTALLATION_ID`, `CODE_APP_PRIVATE_KEY` | 코드 읽기 App. worker(SERVICE 소스 읽기) |

비밀이 아닌 값(`DATABASE_URL`, `DB_IAM_AUTH`, `DB_POOL_MAX`, `REDIS_URL`, `OPS_API_URL`, `ENVIRONMENT`(`production`, `development`, `local`, `test` 중 하나. 다른 값이면 시작하지 않는다), `OPENAI_BASE_URL`, `LOKI_URL`, `PROMETHEUS_URL`(api), `DISCORD_*_CHANNEL_ID`, `DISCORD_APPROVER_ROLE_IDS`, `LIGHT_MODEL`, `HEAVY_MODEL`, `MODEL_PRICES`, `ROLLBACK_APPS`, `SECURITY_SCAN_BUCKET`)은 ConfigMap에 둡니다.

## GitHub App 세 개

쓰기 봇을 두 개로 나눕니다. 키를 갖는 곳이 다르기 때문입니다. 이미지 PR App의 키는 GitHub Actions(CI)에, 롤백 App의 키는 클러스터에 있습니다. 하나가 새도 다른 쪽 권한은 드러나지 않습니다.

| App | 쓰는 곳 | 하는 일 | 리뷰 규칙 우회 |
| --- | --- | --- | --- |
| 이미지 PR App | SERVICE, OPS의 GitHub Actions | 새 digest로 `images.yaml`의 자기 줄을 바꾸는 PR을 연다 | 없음. 사람이 리뷰하고 merge한다 |
| 롤백 App | 클러스터 안 OPS approvals | Discord 승인 뒤 롤백 PR을 열고 merge한다 | INFRA `main` ruleset에서 이 App 하나만 |
| 코드 읽기 App | 클러스터 안 OPS worker | SERVICE 소스를 tarball로 읽어 원인 분석, 수정안, 영향 범위에 쓴다 | 없음. 읽기만 한다 |

### 롤백 App

Discord에서 사람이 승인했으면 merge 때 GitHub 리뷰를 다시 받지 않습니다. Discord 승인이 사람 리뷰입니다. 그래서 롤백 App은 사람 확인 없이 `main`에 merge할 수 있고, 접근 범위를 아래처럼 좁힙니다.

1. 조직 `saebyeok-baesong`에 GitHub App을 만듭니다. Webhook은 끕니다.
2. Repository permissions는 Contents(Read and write), Pull requests(Read and write), Metadata(Read)만 줍니다. Workflows, Administration, Actions, Secrets를 비롯한 다른 권한과 Organization permissions는 주지 않습니다.
3. 설치 범위는 "Only select repositories"로 INFRA-watch-nyang 하나만 고릅니다. 설치 ID가 `GITHUB_APP_INSTALLATION_ID`입니다.
4. private key를 만들어 Secrets Manager `maemusae/github-rollback-app`에 App ID, 설치 ID와 함께 넣습니다. `maemusae/` 경로 밖에는 두지 않고, 내려받은 `.pem` 파일은 넣은 뒤 지웁니다. 이 키를 담은 쿠버네티스 Secret은 approvals만 받습니다. worker는 되돌릴 이미지를 장애 기록에 남기기만 하고, api는 배포 이력을 키 없이 읽습니다.
5. INFRA `main` ruleset의 우회 목록(bypass list)에 이 App 하나만 넣습니다. 봇은 PR을 열자마자 merge하므로, 우회가 없으면 필수 검사가 끝나기 전이라 GitHub가 거절합니다. 우회는 `main` 브랜치에만 적용합니다. 다른 브랜치, 다른 레포, 다른 App이나 사람으로 우회 범위를 넓히려면 보안팀 리뷰를 받습니다.

GitHub App 권한은 파일 단위로 좁힐 수 없습니다. Contents 쓰기가 있으면 INFRA의 어떤 파일이든 바꿀 수 있습니다. 그래서 OPS 코드가 merge 직전에 PR을 다시 확인하고, 아래 중 하나라도 어긋나면 merge하지 않고 장애 알림에 거부 사유를 답니다(`app/rollback.py`의 `diff_problem`).

- PR의 base가 `main`이다.
- 바뀐 파일이 `gitops/apps/images.yaml` 하나이고 상태가 modified다.
- 바뀐 줄이 롤백 대상 앱 한 줄뿐이고, 그 줄이 제안 때 이미지에서 직전 이미지로 바뀐다.

봇이 쓰는 경로는 `gitops/apps/images.yaml` 한 파일입니다. 형식은 [SPEC contracts/images-yaml.md](https://github.com/saebyeok-baesong/SPEC-watch-nyang/blob/main/contracts/images-yaml.md)를 따릅니다.

### 코드 읽기 App

롤백 App을 SERVICE에 설치하지 않으려고 따로 둡니다. 롤백 App의 Contents 쓰기가 SERVICE까지 넓어지기 때문입니다.

1. 조직 `saebyeok-baesong`에 GitHub App을 만듭니다. Webhook은 끕니다.
2. Repository permissions는 Contents(Read-only), Metadata(Read-only)만 줍니다.
3. 설치 범위는 "Only select repositories"로 SERVICE-maemusae 하나만 고릅니다. 설치 ID가 `CODE_APP_INSTALLATION_ID`입니다.
4. private key는 Secrets Manager `maemusae/ops`의 `CODE_APP_PRIVATE_KEY`로 넣고, 그 Secret은 worker ServiceAccount만 읽게 합니다.

worker는 커밋마다 SERVICE `backend/`의 `.py` 파일만 `/tmp/ops-source`(`SOURCE_CACHE_DIR`)에 풀어 둡니다. 루트 파일시스템을 읽기 전용으로 두면 이 경로에 `emptyDir`(`sizeLimit: 500Mi`)를 붙입니다. Pod가 다시 뜨면 다시 받습니다.

### 이미지 PR App

SERVICE, OPS의 CI가 씁니다. 권한은 Contents, Pull requests 쓰기와 Metadata 읽기이고 INFRA-watch-nyang에만 설치합니다. 키는 각 레포의 GitHub Actions Secrets에 둡니다. ruleset 우회 목록에는 넣지 않습니다.

## Discord 봇

1. Discord Developer Portal에서 애플리케이션과 봇을 만듭니다. Privileged Gateway Intents는 모두 끕니다. 봇은 버튼 클릭(interaction)만 받습니다.
2. Interactions Endpoint URL은 비워 둡니다. 클릭은 Gateway 연결로 받습니다.
3. OAuth2 URL Generator에서 scope `bot`, 권한 View Channels, Send Messages, Embed Links, Read Message History를 골라 서버에 초대합니다.
4. 장애 채널과 보안 채널 ID, 승인 역할 ID를 개발자 모드에서 복사해 ConfigMap에 넣습니다.

`DISCORD_APPROVER_ROLE_IDS`는 쉼표로 나눈 역할 ID 목록입니다(예: `111,222,333`). 이 중 하나라도 가진 사람이 롤백을 승인합니다. 처음에는 풀스택팀, 인프라팀, 보안팀 역할 셋을 모두 넣고, 운영이 익숙해지면 줄입니다. 비우면 아무도 승인하지 못합니다.

## 보안 결과를 보내는 쪽

| 보내는 쪽 | 경로 |
| --- | --- |
| GitHub Actions(Trivy, gitleaks) | S3 버킷에 올린다. worker가 가져온다 |
| kube-bench Job(클러스터 안) | `POST /api/v1/security/kube-bench`로 api에 바로 보낸다 |

형식은 [security-reports.md](security-reports.md)에 있습니다.
