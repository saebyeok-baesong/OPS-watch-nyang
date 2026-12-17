#!/usr/bin/env bash
# 클러스터 안 maemusae 네임스페이스에서 send_maemusae_events.py 를 한 번 돌리고 Pod 를 지운다.
# 매무새 api 와 같은 경로(maemusae → ops-api NetworkPolicy, 매무새 토큰)를 탄다. maemusae 에 Pod 를 만들 권한이 필요하다.
set -euo pipefail
cd "$(dirname "$0")"

# NetworkPolicy 가 app.kubernetes.io/name=api 만 받는다. 이 라벨이면 매무새 Service 도 이 Pod 를 고르므로
# readiness 를 늘 실패시켜 손님 요청이 오지 않게 한다
overrides='{"spec":{"containers":[{"name":"send","image":"python:3.12-alpine","stdin":true,"stdinOnce":true,
  "command":["python","-"],
  "env":[{"name":"OPS_INGEST_URL","valueFrom":{"configMapKeyRef":{"name":"api-config","key":"OPS_INGEST_URL"}}},
         {"name":"OPS_INGEST_TOKEN","valueFrom":{"secretKeyRef":{"name":"api-secrets","key":"OPS_INGEST_TOKEN"}}}],
  "readinessProbe":{"exec":{"command":["false"]}},
  "securityContext":{"runAsNonRoot":true,"runAsUser":65534,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}'

kubectl -n maemusae run "maemusae-send-demo-$(date +%s)" --rm -i --restart=Never --quiet \
  --image=python:3.12-alpine --labels=app.kubernetes.io/name=api,watchnyang/demo=maemusae-send \
  --overrides="$overrides" < send_maemusae_events.py
