"""실시간 보안 사건 Discord 알림 발송기.

워커가 큐를 기다리는 틈마다 tick() 을 부르면, 아직 초기 알림을 보내지 않은 보안 사건
(sec_incident_info.initial_notified_at IS NULL) 중 지정 등급(기본 P1·P2)을 Discord 보안 채널에 게시하고
통합 API 로 알림 완료 시각을 남긴다.

worker 는 여러 개가 함께 돈다. 게시하기 전에 Redis 에 사건 번호를 먼저 잡은 worker 만 보낸다.
게시가 실패하면 놓아서 다음 차례에 다시 보내고, 게시한 뒤에는 CLAIM_SEC 동안 쥐고 있어
완료 기록이 늦거나 실패해도 같은 카드를 다시 올리지 않는다.
"""
import logging
from collections.abc import Sequence
from datetime import datetime

from app.discord.cards import security_incident_card

log = logging.getLogger(__name__)

# 게시한 뒤 완료 기록을 남기지 못하면 이만큼 지나 한 번 더 보낸다
CLAIM_SEC = 3600


def _claim_key(incident_id: str) -> str:
    return f"sec-alert:claim:{incident_id}"


class SecurityIncidentNotifier:
    def __init__(self, store, discord, redis, channel_id: str, severities: Sequence[str] = ("P1", "P2")):
        self.store = store
        self.discord = discord
        self.redis = redis
        self.channel_id = channel_id
        self.severities = tuple(s.strip().upper() for s in severities if s and s.strip())

    def tick(self, now: datetime) -> list[str]:
        """이번 차례에 알림 완료로 기록한 사건 번호 목록."""
        if not self.severities:
            return []
        sent: list[str] = []
        for inc in self.store.unnotified(self.severities):
            incident_id = inc["incident_id"]
            key = _claim_key(incident_id)
            if not self.redis.set(key, "1", nx=True, ex=CLAIM_SEC):
                continue
            message_id = self.discord.post(self.channel_id, security_incident_card(inc))
            # 실제 Discord 가 켜져 있을 때 전송 실패하면 놓아서 다음 tick 에서 다시 시도한다
            if not message_id and self.discord.enabled:
                self.redis.delete(key)
                continue
            try:
                self.store.mark_notified(incident_id, now)
            except Exception:  # noqa: BLE001 - 잡은 채로 두어 다시 올리지 않고, 다음 사건은 계속 보낸다
                log.exception("security incident %s posted but not marked notified", incident_id)
                continue
            log.info("security incident %s alerted (%s %s)", incident_id, inc["rule_id"], inc["severity"])
            sent.append(incident_id)
        return sent
