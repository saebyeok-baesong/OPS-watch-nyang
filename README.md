# OPS-watch-nyang

WatchNyang의 AI 장애 대응 자동화입니다. Alertmanager 경보를 받아 근거를 붙이고, 분류하고, 런북을 찾고, 코드 수정이 필요하면 SERVICE 코드를 보고 원인을 분석해 수정 코드(diff)와 영향 범위까지 만들어 Discord 장애 알림 하나로 알립니다. 수정안은 적용하지 않고 사람이 보고 SERVICE에 PR로 올립니다. 배포 직후 장애면 런북 안내든 원인 분석이든 메시지에 롤백 버튼이 붙고, 승인 역할을 가진 사람이 누르면 INFRA 레포의 롤백 PR이 리뷰 없이 merge됩니다. Discord 승인이 사람 리뷰입니다. 같은 워커가 보안 스캔 결과를 하루에 한 번 요약해 보안 채널에 올립니다.

레포를 나눈 이유는 [SPEC adr/0001](https://github.com/saebyeok-baesong/SPEC-watch-nyang/blob/main/adr/0001-repo-structure.md)에 있습니다. Alertmanager payload 예시는 [SPEC fixtures](https://github.com/saebyeok-baesong/SPEC-watch-nyang/tree/main/fixtures)에, `images.yaml` 계약은 [SPEC contracts](https://github.com/saebyeok-baesong/SPEC-watch-nyang/tree/main/contracts)에 둡니다. 이 레포에는 쿠버네티스 매니페스트가 없습니다. 클러스터에 올리는 정의는 INFRA 레포 `gitops/`에 두고, 거기에 필요한 것은 [docs/infra-requirements.md](docs/infra-requirements.md)에 적었습니다.

## 흐름

```mermaid
flowchart LR
    subgraph EKS
      API_APP[매무새 api, web<br/>JSON 로그] --> LOKI[Loki]
      KSM[kube-state-metrics] --> PROM[Prometheus]
      LOKI -->|ruler| AM[Alertmanager]
      PROM --> AM
    end
    AM -->|webhook, Bearer| HOOK[api<br/>3 접수]
    API_APP -->|이벤트, 1분 요약, Bearer| HOOK
    HOOK -->|/metrics| PROM
    HOOK -->|근거 조회| LOKI
    HOOK -->|images.yaml 이력| INFRA[(INFRA 레포)]
    HOOK -->|XADD| Q[(Redis Streams)]
    Q --> W[worker<br/>4 분석 LangGraph]
    W -->|tarball 읽기| SVC[(SERVICE 레포)]
    W -->|메시지| DC[Discord 장애 채널<br/>5 보고]
    DC -->|버튼| BOT[approvals<br/>6 조치]
    BOT -->|merge| INFRA
    INFRA -->|sync| ARGO[Argo CD]
    CI[GitHub Actions<br/>Trivy, gitleaks] -->|PutObject| S3[(S3 security-scans)]
    S3 -->|ListBucket, GetObject| W
    KB[kube-bench Job] -->|POST| HOOK
    HOOK --> SDB[(RDS ops<br/>infra_incident, security)]
    W -->|분석 결과, 비용, 스캔 결과, 보안 보고 저장| HOOK
    BOT -->|승인 기록 저장| HOOK
    W -->|보안 보고| DS[Discord 보안 채널]
```

| 단계 | 하는 일 | 코드 |
| --- | --- | --- |
| 1 감지 | 5xx 비율과 처리 못 한 예외(매무새가 통합 API 로 보낸 것을 센 지표의 Prometheus 규칙), 준비 상태(DB) 실패, CrashLoop, OOMKilled. 규칙은 INFRA에 둔다 | [docs/alerting.md](docs/alerting.md) |
| 2 전달 | Alertmanager가 같은 장애를 묶고, 예외 경보가 뜨면 5xx 경보를 막고, Bearer 토큰으로 보낸다 | [docs/alerting.md](docs/alerting.md) |
| 3 접수 | payload 파싱, 지문 중복 제거, 스택트레이스와 Pod 로그, Pod 이벤트, 직전 배포를 붙여 큐에 넣고 202 | `app/main.py`, `app/alerts.py` |
| 4 분석 | 분류(경량 모델, 지문 캐시) -> 런북 검색(pgvector + 키워드) -> 코드 수정이 필요하면 스택트레이스 위치의 SERVICE 코드로 원인 분석 -> 수정 코드 생성(고성능 모델, diff가 아니면 사유를 붙여 한 번 더) -> diff 분석(바뀐 함수, 시그니처 변경) -> 영향 범위(import 그래프 역추적, 위험도). 장애당 비용 상한 | `app/graph/`, `app/llm/`, `app/rag/`, `app/analysis/` |
| 5 보고 | 장애 하나에 장애 알림 하나. 요약, 근거, 원인, 수정안과 영향 범위와 diff, 런북 링크, 배포 직후면 롤백 버튼 | `app/discord/cards.py`, `app/worker.py` |
| 6 조치 | 승인 역할(처음에는 풀스택, 인프라, 보안팀) 중 하나를 가진 사람만 승인. PR이 `images.yaml` 그 앱 한 줄만 바꾸는지 다시 보고 merge하고 기록. 알림이 해소되면 메시지에 해소 확인 | `app/rollback.py`, `app/approvals.py` |
| 보안 일일 보고 | CI 스캔은 worker가 S3에서 읽어 api로 보내고, kube-bench는 api로 바로 받아 비밀값 없이 security 스키마에 쌓고, 매일 9시(KST)에 요약해 보안 채널에 올린다 | `app/security/`, [docs/security-reports.md](docs/security-reports.md) |

## 모듈

| 경로 | 내용 |
| --- | --- |
| `app/incident.py` | 장애(`Incident`), 근거(`Evidence`), 배포(`Deploy`), 큐 메시지(`AnalyzeJob`, `ResolvedJob`)의 모양 |
| `app/alerts.py` | Alertmanager payload 파싱과 알림 종류 표 `ALERT_KINDS`. 표 하나가 대상 라벨, 수집할 근거, 롤백 여부를 정한다 |
| `app/alert_history.py` | Alertmanager 가 Discord 로 보내는 모든 경보를 `inf_alert` 에 남긴다. 장애 접수와 따로 저장한다 |
| `app/deploys.py` | INFRA `images.yaml` 계약(파싱, 한 줄 바꾸기)과 git 이력에서 직전 배포 찾기 |
| `app/rollback.py` | 롤백 제안 조건, PR 내용, 승인 처리(권한, 중복, 제안 뒤 변경 확인, PR 열기, PR diff 확인, merge) |
| `app/main.py` | api 진입점. 알림 webhook, 경보 이력 webhook(`POST /api/v1/alerts/history`), kube-bench 결과 webhook, 공통 이벤트(`POST /api/v1/events`), 서비스 1분 요약(`POST /api/v1/ingest/http-summary`), 서비스 OTLP 로그·트레이스·지표(`POST /otlp/v1/{logs,traces,metrics}`), 장애 조회, `/livez`, `/readyz`, `/metrics` |
| `app/otlp.py` | OTLP 수신. 리소스 묶음 검사, 2차 마스킹, `inf_telemetry`(기록), `inf_telemetry_batch`(넘길 원본) 저장 |
| `app/guardrail.py` | 받은 로그와 트레이스를 저장하기 전에 보안팀 가드레일로 한 번 더 가린다. 실패하면 저장하지 않고 503 |
| `app/otlp_forward.py` | api 안의 스레드. 넘길 원본을 Prometheus OTLP 수신기(지표)와 Loki push API(로그, stdout JSON 모양)로 보낸다 |
| `app/events.py`, `app/ingest.py` | 공통 이벤트를 stdout 에 남기는 쪽과, 통합 API 에서 검사해 원본(`sec_event`, `inf_service_event`)과 장애 히스토리에 넣고 세는 쪽. 저장이 실패해도 로그를 다시 보내면 같은 행이 된다 |
| `app/records.py`, `app/api_client.py`, `app/auth.py` | worker 와 승인 봇이 저장하는 주소와 그것을 부르는 쪽, 프로그램별 토큰(매무새 포함) |
| `app/container.py` | 프로그램별 의존성 조립. DB 에 쓰는 구성 요소는 `ApiContainer` 에만 있다 |
| `app/loki_sweep.py` | 저장하지 못한 이벤트를 Loki 에서 읽어 다시 보낸다 |
| `app/incident_metrics.py`, `app/sources/prometheus.py` | 장애 구간, 직전 1시간, 전날 같은 시간의 요청 수와 5xx 비율. 장애가 끝나면 DB 에 저장한다. 형식은 SPEC `contracts/incident-metrics.md` |
| `app/worker.py` | worker 진입점. 큐 소비, 그래프 실행, 롤백 제안, 메시지 게시, 해소 확인, 보안 보고 시각 확인 |
| `app/approvals.py` | approvals 진입점. Discord Gateway 봇. 버튼 클릭을 받아 `rollback.approve`를 부른다. `approve <장애 ID> --by <이름>`은 Discord 없이 승인한다(`CLI_APPROVAL_ENABLED`) |
| `app/graph/` | LangGraph 노드와 흐름. 체크포인터는 langgraph 스키마 |
| `app/llm/` | 모델 분리와 응답 캐시(`router.py`), 비용과 예산(`cost.py`), 프롬프트, 출력 스키마, 가짜 LLM |
| `app/rag/` | 문단 경계 청킹, 임베딩 캐시, 증분 수집, 메타데이터 필터 + 벡터 + 키워드(RRF) 검색 |
| `app/analysis/` | 코드 근거 자르기(`code_context.py`), diff 분석(`diff.py`), 영향 범위(`impact.py`). 지금은 Python(api, SERVICE `backend/`)만 본다 |
| `app/sources/` | 바깥 시스템 클라이언트. Loki(로그, Pod 이벤트), GitHub App(INFRA 롤백, SERVICE 코드 읽기), 로컬 데모용 git 저장소(`local_git.py`) |
| `app/discord/` | Discord REST 클라이언트와 메시지 빌더 |
| `app/security/` | 도구별 파서(Trivy, gitleaks, kube-bench), S3 스캔 결과 가져오기(`scans.py`), security 스키마 저장, 일일 보고 |
| `app/core/` | 에러 지문, Redis Streams 큐, 장애 저장소 |
| `app/db.py`, `migrations/infra_incident/`, `migrations/security/` | DB `watchnyang` 의 연결, 스키마별 Alembic 마이그레이션, 계정별 테이블 권한 |
| `knowledge/` | 런북 원문. 워커가 시작할 때 바뀐 청크만 임베딩한다 |
| `tests/fixtures/alertmanager-webhook.json` | SPEC `fixtures/`의 사본. 바꿀 때는 SPEC부터 바꾼다 |

## 로컬에서 실행

준비물은 Docker와 Python 3.12입니다.

1. PostgreSQL(pgvector)과 Redis를 띄웁니다. 호스트 포트는 55432, 56379입니다.

   ```bash
   docker compose up -d postgres redis
   ```

2. 테스트를 돌립니다. LLM, GitHub, Discord, Loki, Kubernetes는 가짜라 외부 네트워크가 필요 없습니다.

   ```bash
   python3.12 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
   .venv/bin/python -m pytest
   ```

3. 전체 구성을 띄웁니다. `.env.example`의 기본값은 가짜 LLM이라 API 키가 없어도 됩니다.

   ```bash
   cp .env.example .env
   docker compose up -d --build api worker
   curl -X POST localhost:8000/api/v1/alerts/alertmanager \
     -H "Authorization: Bearer change-me" -H "Content-Type: application/json" \
     -d @tests/fixtures/alertmanager-webhook.json
   docker compose logs -f worker
   ```

   Discord 토큰이 없으면 메시지 내용이 worker 로그에 `[discord disabled]`로 찍힙니다. 실제 채널로 보내려면 `.env`에 `DISCORD_*`를 채우고 `docker compose --profile discord up -d`로 승인 봇도 띄웁니다.

노트북 한 대에서 WatchNyang api, 알림 규칙, OPS를 같이 띄우고 문제가 있는 배포와 롤백, DB 장애를 재현하는 통합 데모는 [demo/README.md](demo/README.md)에 있습니다. GitHub과 Argo CD 대신 로컬 git 저장소와 배포 스크립트를 씁니다.

## 환경변수

전체 목록과 기본값은 `app/config.py`에 있습니다. 운영에서 꼭 넣는 값은 다음과 같습니다.

| 이름 | 쓰는 곳 | 내용 |
| --- | --- | --- |
| `ALERTMANAGER_TOKEN` | api | Alertmanager가 `Authorization: Bearer`로 보내는 값 |
| `SECURITY_REPORT_TOKEN` | api | kube-bench Job이 보내는 값. 장애 접수 토큰과 나눴다 |
| `WORKER_TOKEN`, `APPROVALS_TOKEN` | api와 각 프로그램 | worker와 승인 봇이 통합 API 에 보낼 때 쓰는 값. 서로의 이름으로 보낼 수 없게 나눴다 |
| `FULLSTACK_TOKEN` | api | 풀스택 웹이 읽기만 할 때 쓰는 값. 장애 목록 `GET /api/v1/incidents?day=&status=&limit=`, 한 건(AI 보고서 본문 `report`, 진행 기록 `history` 포함) `GET /api/v1/incidents/{id}`, 5xx 통계 `GET /api/v1/incidents/{id}/metrics`, 일일 보고 `GET /api/v1/reports/daily/{day}`(그날 KST 장애와 그날 9시 보안 보고), 트레이스(SPEC `contracts/traces-read.md`) `GET /api/v1/incidents/{id}/traces`, `GET /api/v1/traces/{trace_id}`, `GET /api/v1/reports/daily/{day}/traces`, 시간 구간의 이벤트와 매무새 로그 줄(SPEC `contracts/events-logs-read.md`) `GET /api/v1/events`, `GET /api/v1/logs`. 비우면 꺼진다 |
| `WEB_NOTIFY_URL` | api | 와치냥 웹에 장애 알림(접수, 분석 완료, 해소, 통계 확정)을 보내는 주소. 비우면 보내지 않는다. 형식은 `app/web_notify.py` |
| `WEB_NOTIFY_SECRET` | api | 알림 서명(HMAC-SHA256) 비밀값. 웹과 같은 값을 쓴다. 주소만 있고 이 값이 없으면 api 가 뜨지 않는다 |
| `MAEMUSAE_TOKEN` | api | 매무새 api 가 이벤트와 1분 요약을 보낼 때 쓰는 값. 매무새 쪽 `OPS_INGEST_TOKEN` 과 같다. 이 토큰의 이벤트는 `service` 가 `maemusae-api` 여야 한다 |
| `REDIS_URL` | api, worker | 큐와 캐시 |
| `DATABASE_URL` | api, worker, migrate | RDS ops 의 DB `watchnyang`. 스키마 `infra_incident`(장애, 받은 인프라 이벤트 원본, 런북 벡터, LLM 호출, 조치), `security`(보안 사건, 받은 보안 이벤트 원본, 스캔 결과, 일일 보고, 가져온 S3 키), `langgraph`(체크포인트) |
| `OPS_API_URL` | worker, approvals | 저장을 보낼 통합 API 주소 |
| `DB_IAM_AUTH`, `DB_POOL_MAX` | api, worker, migrate | `true`면 비밀번호 대신 IAM 토큰으로 접속한다. 프로세스 하나의 최대 연결 수(기본 4) |
| `OPENAI_API_KEY` | worker | LLM 호출 |
| `LIGHT_MODEL`, `HEAVY_MODEL` | worker | `openai:<모델>` 형식. 기본값은 쓰기 전에 OpenAI 모델 목록에서 확인한다 |
| `MODEL_PRICES` | worker | 100만 토큰당 [입력, 출력] USD. 비용 기록과 예산 상한의 근거 |
| `INCIDENT_BUDGET_USD` | worker | 장애 하나(또는 보안 보고 하루)의 LLM 비용 상한 |
| `LOKI_URL` | api, worker | 스택트레이스와 Pod 로그 조회 |
| `PROMETHEUS_URL` | api | 장애의 5xx 통계 `GET /api/v1/incidents/{id}/metrics`. 비우면 503 을 준다 |
| `DISCORD_BOT_TOKEN` | worker, approvals | 메시지 게시와 버튼 수신을 같은 봇이 한다 |
| `DISCORD_INCIDENT_CHANNEL_ID`, `DISCORD_SECURITY_CHANNEL_ID` | worker | 장애 채널, 보안 채널 |
| `CLI_APPROVAL_ENABLED` | api, approvals | `true`면 `python -m app.approvals approve`로 Discord 없이 승인할 수 있다. 기본 `false`, 로컬 데모만 켠다 |
| `DISCORD_APPROVER_ROLE_IDS` | approvals | 승인 역할 ID, 쉼표로 나눈다. 하나라도 가진 사람이 승인한다. 처음에는 풀스택, 인프라, 보안팀 셋이고 나중에 줄인다. 비우면 아무도 승인하지 못한다 |
| `GITHUB_APP_ID`, `GITHUB_APP_INSTALLATION_ID`, `GITHUB_APP_PRIVATE_KEY` | approvals | 롤백 App. 승인된 롤백 PR을 열고 merge한다. 비우면 승인해도 되돌리지 못한다고 답한다. CI의 이미지 PR App과 다른 App이다. 배포 이력은 api가 키 없이 읽는다(INFRA는 공개 저장소) |
| `CODE_APP_ID`, `CODE_APP_INSTALLATION_ID`, `CODE_APP_PRIVATE_KEY` | worker | 코드 읽기 App. SERVICE 레포 Contents 읽기만. 비우면 코드 없이 원인 분석에서 끝난다 |
| `SERVICE_SOURCE_DIRS`, `SERVICE_REF` | worker | 수정안을 만들 앱과 SERVICE 안 소스 디렉터리(기본 `{"api": "backend"}`), 읽을 ref(기본 `main`) |
| `INFRA_REPO_BACKEND` | api, worker, approvals | `github`(기본) 또는 `local-git`. `local-git`은 `INFRA_LOCAL_GIT_DIR`의 bare git 저장소를 INFRA 레포로 쓴다. 로컬 데모 전용 |
| `ROLLBACK_APPS`, `ROLLBACK_WINDOW_MIN` | worker | 롤백을 제안할 앱과 배포 뒤 시간 범위(기본 web, api와 30분) |
| `SECURITY_SCAN_BUCKET`, `AWS_REGION` | worker | CI 스캔 결과 버킷(INFRA output `security_scan_bucket`). 비우면 가져오지 않는다. 자격은 Pod Identity |

## 지키는 것

- `infra_incident`, `security` 스키마에 쓰는 것은 api 뿐입니다. worker 는 읽기만 하는 계정으로 접속하고, 승인 봇은 DB 에 접속하지 않습니다.
- api 가 멈추면 worker 는 저장할 수 있을 때까지 기다립니다. 저장하지 못한 채 다음 AI 호출을 하지 않습니다. 승인 봇은 승인을 저장하지 못하면 merge 하지 않고 다시 눌러 달라고 답합니다.
- 장애 히스토리 이벤트는 저장에 실패해도 하던 일을 멈추지 않습니다. 같은 줄이 로그로 Loki 에 있고, worker 가 1분마다 최근 30분을 읽어 빠진 것을 다시 보냅니다.
- 같은 장애는 한 번만 분석합니다. 지문 중복 제거(Redis, 10분)와 열린 알림 확인(같은 Alertmanager fingerprint가 해소 전이면 새 장애를 만들지 않음)이 함께 막습니다.
- 같은 장애의 롤백은 한 번만 merge합니다. `inf_action (incident_id, action_type)` unique 제약이 동시 클릭도 막습니다.
- merge 직전에 다시 확인합니다. `images.yaml`의 그 앱 이미지가 제안 때와 다르거나 PR에 커밋이 더해졌으면 merge하지 않습니다.
- 롤백 App은 리뷰 없이 merge하므로 PR 모양도 확인합니다. base가 `main`이 아니거나, `images.yaml` 말고 다른 파일이 바뀌었거나, 그 앱 한 줄 말고 다른 줄이 바뀌었으면 merge하지 않고 메시지에 거부 사유를 답니다.
- 봇이 되돌린 배포 뒤의 장애에는 롤백을 다시 제안하지 않습니다. 직전 이미지가 방금 되돌린 문제가 있는 이미지이기 때문입니다.
- 워커가 죽으면 다른 워커가 메시지를 회수하고 체크포인트에서 이어서 처리합니다. 메시지는 한 번만 올라갑니다.
- 수정안은 SERVICE에 적용하거나 실행하지 않습니다. 코드 읽기 App은 쓰기 권한이 없고, LLM이 준 경로는 받은 소스 디렉터리 밖을 읽지 못합니다.
- gitleaks와 Trivy가 찾은 비밀값은 저장하지 않습니다. 규칙 ID와 위치만 남깁니다. gitleaks 결과는 모두 CRITICAL입니다.
- S3의 같은 스캔 객체는 한 번만 넣습니다. 가져온 키를 security 스키마에 unique로 남깁니다.
- LLM에 닿지 않아도(NAT, OpenAI, LiteLLM 장애) 장애는 실패로 끝나지 않습니다. openai 클라이언트가 3번까지 다시 보낸 뒤에도 안 되면 분석을 멈추고, 분류 없이 경보 이름과 메시지로 런북을 찾아 `llm_unavailable`(📡)로 보고합니다. 롤백 제안은 배포 이력만 보므로 그대로 나갑니다.
- Discord와 GitHub 호출은 잠깐 끊기면 몇 초 안에서 다시 보냅니다(`app/core/retry.py`). 같은 메시지가 두 번 올라가면 안 되는 게시와 PR 쓰기는 요청이 닿지 않은 게 확실할 때(연결 실패, 429, 502~504)만 다시 보내고, 읽기와 메시지 고치기는 응답이 끊겨도 다시 보냅니다. 끝내 못 보내도 장애 기록은 DB에 남습니다.
- 워커 강제 종료, Redis 끊김, GitHub 오류, 동시 승인을 주입해 위 약속을 확인하는 TLA+ 모델과 장애 주입 테스트는 [verify/incident-pipeline/README.md](verify/incident-pipeline/README.md)에 있습니다. 지금 코드에서 깨지는 약속도 거기에 적었습니다.
- Redis는 클러스터 안 Pod라 클러스터를 내리면 큐가 비워집니다. 받아들인 결정이고 영향은 [docs/infra-requirements.md](docs/infra-requirements.md#redis)에 있습니다.
