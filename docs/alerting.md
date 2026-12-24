# 감지와 전달 규칙

이 문서는 INFRA 레포 `gitops/`에 넣을 알림 규칙과 Alertmanager 설정의 기준입니다. OPS는 여기 적은 알림 이름과 라벨을 `app/alerts.py`의 `ALERT_KINDS` 표로 읽습니다. 이름이나 라벨을 바꾸면 그 표도 같이 바꿉니다.

## 라벨 계약

| 라벨 | 값 | OPS가 쓰는 곳 |
| --- | --- | --- |
| `alertname` | 아래 표의 이름 | 알림 종류(근거 수집, 롤백 여부) |
| `namespace` | `maemusae` | Loki 조회, Pod 이벤트 조회. ops-api 지표로 만든 규칙은 이 라벨을 규칙에서 직접 붙인다 |
| `app` | `images.yaml`의 앱 이름(`web`, `api`) | 대상 앱, 배포 이력, 롤백 |
| `container` | 컨테이너 이름. Deployment의 컨테이너 이름을 앱 이름과 같게 둔다 | Pod 알림의 대상 앱, Loki 조회 |
| `pod` | Pod 이름 | Pod 로그와 이벤트 |
| `severity` | `critical`, `warning` | 메시지 표시 |

## 알림

| 이름 | 원천 | 조건 | OPS가 붙이는 근거 | 롤백 제안 |
| --- | --- | --- | --- | --- |
| `MaemusaeUnhandledException` | Prometheus 규칙(ops-api 지표) | 매무새 api 가 보낸 `app.exception.unhandled` 이벤트가 5분에 1건 이상 | 최근 `exc_info`, `request_id` | 배포 30분 안이면 |
| `MaemusaeHighErrorRate` | Prometheus 규칙(ops-api 지표) | 매무새 api 가 보낸 1분 요약의 5xx 비율이 5분 동안 5% 초과 | 최근 `exc_info`가 있으면 | 배포 30분 안이면 |
| `KubePodCrashLooping` | kube-prometheus-stack 기본 규칙 | CrashLoopBackOff | Pod 마지막 로그, Pod 이벤트 | 배포 30분 안이면 |
| `KubePodOOMKilled` | 직접 추가 | 마지막 종료 사유가 OOMKilled이고 재시작이 늘었다 | Pod 마지막 로그, Pod 이벤트 | 없음 |
| `MaemusaeApiNotReady` | 직접 추가 | api `/health/ready`(DB `SELECT 1`) 탐침 실패 | 최근 `exc_info`가 있으면 | 없음. 이미지를 되돌려도 낫지 않는다 |

매무새 api 는 통합 API(`http://ops-api.watchnyang.svc.cluster.local:8000`)를 매무새 전용 Bearer 토큰으로 직접 부릅니다. Loki 를 거치지 않습니다.

- 처리하지 못한 예외 하나마다 공통 이벤트 `app.exception.unhandled`(category `application`, `error.code`는 예외 클래스 UPPER_SNAKE, `infra.target`은 매무새 api Pod)를 `POST /api/v1/events`로 보냅니다. 스택트레이스는 이벤트에 넣지 않습니다. 근거의 `exc_info`는 지금처럼 Loki 에서 찾습니다.
- 1분마다 요청 수와 5xx 수를 `POST /api/v1/ingest/http-summary`로 보냅니다. `/health`, `/health/ready`, `/metrics` 요청은 세지 않습니다.
- 보안 이벤트(`auth.login_failed`, `auth.refresh_reused` 등)도 같은 주소로 보냅니다. 한 건으로 판단하는 규칙(A-01, A-03)은 통합 API 가 받는 순간 보안 사건을 엽니다.

통합 API 는 받은 이벤트를 ops DB(`sec_event`, `inf_service_event`)에 넣고, 처음 받은 것만 지표 `ingest_events_total{service,category,event_name}`를 올립니다. 1분 요약은 저장하지 않고 `service_http_requests_total{service}`, `service_http_server_errors_total{service}`만 올립니다. 닫히지 않은 보안 사건 수는 `security_incidents_open{service,severity}`이고 수집할 때 DB 에서 셉니다. ops-api 지표의 `namespace`는 `watchnyang`이라 아래 규칙은 라벨을 직접 붙입니다. web(Next.js)은 1차 범위에서 Pod 알림만 받습니다.

### Prometheus 규칙

```yaml
- alert: MaemusaeUnhandledException
  expr: sum by (service) (increase(ingest_events_total{job="ops-api", service="maemusae-api", event_name="app.exception.unhandled"}[5m])) > 0
  labels:
    severity: critical
    namespace: maemusae
    app: api
    container: api
  annotations:
    summary: "api에서 처리하지 못한 예외가 5분 동안 {{ $value }}건 났습니다"
- alert: MaemusaeHighErrorRate
  expr: |
    sum by (service) (increase(service_http_server_errors_total{job="ops-api", service="maemusae-api"}[5m]))
    / sum by (service) (increase(service_http_requests_total{job="ops-api", service="maemusae-api"}[5m])) > 0.05
  for: 2m
  labels:
    severity: warning
    namespace: maemusae
    app: api
    container: api
  annotations:
    summary: "api 5xx 비율이 5분 동안 {{ $value | humanizePercentage }}입니다"
- alert: KubePodOOMKilled
  expr: |
    increase(kube_pod_container_status_restarts_total{namespace="maemusae"}[10m]) > 0
    and on (namespace, pod, container)
    kube_pod_container_status_last_terminated_reason{namespace="maemusae", reason="OOMKilled"} == 1
  labels:
    severity: warning
  annotations:
    summary: "{{ $labels.container }} 컨테이너가 메모리 한도를 넘어 종료됐습니다"
```

`KubePodCrashLooping`은 kube-prometheus-stack 기본 규칙을 씁니다.

통합 API 가 멈추거나 매무새가 죽으면 이벤트와 요약도 멈춰 `MaemusaeUnhandledException`, `MaemusaeHighErrorRate`가 비어 있습니다. 그때는 준비 상태, Pod 상태 알림이 잡습니다. 통합 API 가 멈춘 동안의 매무새 이벤트는 다시 보내지 않습니다.

`MaemusaeApiNotReady`는 blackbox exporter로 api Service의 `/health/ready`를 탐침합니다. 라벨 `namespace`, `app`, `container`는 탐침 대상에 붙입니다. 롤링 업데이트 중에는 준비된 Pod가 Service 뒤에 남아 있어 탐침이 실패하지 않습니다. `for`는 아래 inhibit이 듣도록 `group_wait`(30s)보다 짧게 둡니다. 로컬 데모(`demo/config/prometheus-rules.yml`)는 10s입니다.

```yaml
- alert: MaemusaeApiNotReady
  expr: probe_success{job="api-ready", namespace="maemusae"} == 0
  for: 15s
  # 예외, 5xx 규칙의 창(5m)만큼 더 떠 있어야 DB가 돌아온 뒤 남은 예외 알림이 inhibit에서 풀려 나가지 않는다
  keep_firing_for: 5m
  labels:
    severity: critical
  annotations:
    summary: "api 준비 상태 확인(/health/ready)이 실패합니다. DB 연결을 확인하세요"
```

### 보안 경보

`kind: security` 라벨을 붙이고 OPS 웹훅이 아니라 Discord 수신자로 보냅니다(보안 채널 웹훅은 아직 없음). `namespace` 라벨이 없어 위 `ops-maemusae` 경로로 가지 않습니다.

```yaml
- alert: SecurityIncidentOpen
  expr: max by (service, severity) (security_incidents_open{job="ops-api", severity=~"P1|P2"}) > 0
  labels: { severity: critical, kind: security }
- alert: SecurityLoginFailureSurge
  expr: sum by (service) (increase(ingest_events_total{job="ops-api", event_name="auth.login_failed"}[5m])) > 50
  labels: { severity: warning, kind: security }
```

## Alertmanager

같은 장애는 한 묶음으로 보내고, 예외 알림이 떠 있으면 같은 앱의 5xx 알림은 막습니다. 해소 알림도 보내야 메시지에 해소 확인이 달립니다.

```yaml
route:
  routes:
    - receiver: ops-maemusae
      matchers: ['namespace="maemusae"']
      group_by: [alertname, namespace, app, container]
      group_wait: 30s
      group_interval: 5m
      repeat_interval: 4h
receivers:
  - name: ops-maemusae
    webhook_configs:
      - url: http://ops-api.ops.svc:8000/api/v1/alerts/alertmanager
        send_resolved: true
        http_config:
          authorization:
            type: Bearer
            credentials_file: /etc/alertmanager/secrets/ops-alertmanager-token/token
inhibit_rules:
  - source_matchers: ['alertname="MaemusaeUnhandledException"']
    target_matchers: ['alertname="MaemusaeHighErrorRate"']
    equal: [namespace, app]
  # DB가 원인이면 예외와 5xx 알림은 결과다. 준비 상태 알림 하나만 보낸다
  - source_matchers: ['alertname="MaemusaeApiNotReady"']
    target_matchers: ['alertname="MaemusaeUnhandledException"']
    equal: [namespace, app]
  - source_matchers: ['alertname="MaemusaeApiNotReady"']
    target_matchers: ['alertname="MaemusaeHighErrorRate"']
    equal: [namespace, app]
```

준비 상태 알림이 예외 알림을 막으려면 예외 알림 묶음이 나가기 전(`group_wait` 안)에 준비 상태 알림이 Alertmanager에 와 있어야 합니다. 준비 상태 알림의 `for`를 `group_wait`보다 짧게 둡니다. 거꾸로 해소는 `keep_firing_for`만큼 늦어집니다.

`ops-api.ops.svc`는 예시입니다. OPS를 올리는 namespace와 Service 이름에 맞춥니다. 토큰 값은 OPS의 `ALERTMANAGER_TOKEN`과 같습니다.

## 경보 이력

Alertmanager 가 Discord 로 보내는 경보는 모두 `POST /api/v1/alerts/history`(토큰은 `ALERTMANAGER_TOKEN`)로도 보내 `inf_alert` 에 남깁니다. `/api/v1/alerts/alertmanager` 로 보내면 모르는 경보도 장애로 접수해 AI 분석까지 하므로 주소를 나눕니다.

- `continue: true` 를 붙인 경로를 보안 경로보다 앞에 둡니다. 뒤에 두면 보안 경보가 빠집니다.
- `Watchdog`, `InfoInhibitor`, `severity="info"`, 다른 경보에 막힌 경보는 Discord 처럼 남지 않습니다.
- 지문과 시작 시각이 같으면 한 행입니다. 해소되면 그 행의 `alert_resolved_at` 을 채웁니다.
- RDS 이벤트와 CloudWatch 경보는 Lambda 가 Discord 로 바로 보내서 이 표에 없습니다.
- 통합 API 가 멈춘 동안의 경보는 Alertmanager 가 다시 보낼 때 저장됩니다. 복구 전에 해소된 경보는 빠질 수 있습니다.

장애와는 지문과 시작 시각으로 잇습니다.

```sql
SELECT a.alert_fired_at, a.alert_name, a.alert_message, a.alert_resolved_at, i.display_id
FROM infra_incident.inf_alert a
LEFT JOIN infra_incident.inf_incident_info i
  ON i.alert_fingerprint = a.alert_fingerprint AND i.alert_started_at = a.alert_fired_at
ORDER BY a.alert_fired_at DESC;
```
