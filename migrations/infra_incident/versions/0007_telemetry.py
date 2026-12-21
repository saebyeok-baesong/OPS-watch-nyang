"""매무새가 OTLP 로 보낸 로그, 트레이스, 지표(SPEC contracts/service-otlp.md).

inf_telemetry 는 기록 하나가 한 행이고 받은 날(UTC)로 나눈다. 파티션은 app.db.maintain_partitions 가 만들고 30일 뒤 지운다.
inf_telemetry_batch 는 Prometheus, Loki 로 넘길 원본을 넘길 때까지만 둔다. 넘기면 지우므로 나누지 않는다.

Revision ID: 0007
Revises: 0006
"""
from alembic import op

revision = "0007"
down_revision = "0006"


def upgrade() -> None:
    op.execute("""
CREATE TABLE inf_telemetry_batch (
  batch_id    bigserial PRIMARY KEY,
  signal      text NOT NULL CHECK (signal IN ('logs', 'metrics')),
  payload     bytea NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  tries       int NOT NULL DEFAULT 0,
  last_error  text
);

CREATE TABLE inf_telemetry (
  telemetry_id bigserial,
  type         text NOT NULL CHECK (type IN ('log', 'span', 'metric')),
  time         timestamptz NOT NULL,
  received_at  timestamptz NOT NULL DEFAULT now(),
  data         jsonb NOT NULL,
  PRIMARY KEY (telemetry_id, received_at)
) PARTITION BY RANGE (received_at);
CREATE INDEX idx_inf_telemetry_source ON inf_telemetry ((data->>'service'), (data->>'instance'), type, time);
CREATE INDEX idx_inf_telemetry_trace ON inf_telemetry ((data->>'trace_id')) WHERE data ? 'trace_id';
""")


def downgrade() -> None:
    op.execute("DROP TABLE inf_telemetry; DROP TABLE inf_telemetry_batch")
