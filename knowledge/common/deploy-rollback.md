---
service: common
category: general
doc_type: runbook
updated_at: 2026-12-08
---
# 배포 롤백

## 언제

배포 직후(30분 안) 시작된 장애는 원인 분석보다 롤백을 먼저 한다. 장애 알림에 롤백 버튼이 붙는 조건이 이것이다.

## 절차

1. 장애 대응 봇이 INFRA 레포에 `gitops/apps/images.yaml`의 그 앱 줄을 직전 digest로 되돌리는 PR을 연다.
2. 인프라팀이 Discord 메시지의 롤백 승인 버튼을 누르면 봇이 그 PR을 merge한다. 제안 뒤 이미지나 PR이 바뀌었으면 merge하지 않는다.
3. Argo CD가 sync한다. self-heal은 켠 채로 둔다. `kubectl`로 직접 되돌리지 않는다.
4. 알림이 해소되면 메시지에 해소 확인과 걸린 시간이 달린다.

봇이 되돌린 뒤 같은 앱에서 또 장애가 나면 봇은 다시 롤백을 제안하지 않는다. 사람이 판단한다.

## 롤백 전에 DB 마이그레이션 확인

롤백은 `images.yaml`만 되돌리고 DB 스키마는 되돌리지 않는다. 직전 배포에 SERVICE의 새 Alembic 리비전이 있었으면 승인 전에 확인한다.

- 새 리비전이 테이블, NULL 허용 칸, 인덱스를 **추가만** 했으면 이전 앱과 호환된다. 롤백해도 된다.
- 칸 삭제, 이름 변경, NOT NULL 추가, 타입 변경이 있었으면 이전 앱이 새 스키마에서 깨진다. **이미지만 되돌리지 않는다.** 앞으로 고치기(새 이미지)가 먼저이고, DB를 되돌려야 하면 RDS 스냅샷을 만든 뒤 새 이미지로 `alembic downgrade`를 하고 나서 이미지를 되돌린다.
- migrate Job이 실패한 배포는 api, web이 바뀌지 않아 롤백할 대상이 없다. Alembic이 리비전을 한 트랜잭션으로 돌려 스키마도 보통 그대로다.

전체 절차: INFRA `docs/runbooks/migration-failure.md`

