"""보안 사건 번호를 INC- 에서 SEC- 로 바꾼다(SPEC contracts/common-event-format.md).

와치냥 웹은 INC- 를 인프라 장애에 써서 같은 번호가 다른 뜻이었다. 날짜와 순번은 그대로다.
배포 중에는 옛 api 가 INC- 로 사건을 만들 수 있어 제약은 둘 다 받는다. INC- 가 남지 않은 것을 확인한 뒤 좁힌다.

Revision ID: s0005
Revises: s0004
"""
from alembic import op

revision = "s0005"
down_revision = "s0004"

RENAME = """
ALTER TABLE sec_incident_summary DROP CONSTRAINT sec_incident_summary_incident_id_fkey;
ALTER TABLE sec_incident_history DROP CONSTRAINT sec_incident_history_incident_id_fkey;
ALTER TABLE sec_incident_info DROP CONSTRAINT sec_incident_info_incident_id_check;
UPDATE sec_incident_info SET incident_id = '{new}' || substr(incident_id, 4) WHERE incident_id LIKE '{old}-%';
UPDATE sec_incident_summary SET incident_id = '{new}' || substr(incident_id, 4) WHERE incident_id LIKE '{old}-%';
UPDATE sec_incident_history SET incident_id = '{new}' || substr(incident_id, 4) WHERE incident_id LIKE '{old}-%';
ALTER TABLE sec_incident_info ADD CONSTRAINT sec_incident_info_incident_id_check CHECK (incident_id ~ '^{allowed}-[0-9]{{8}}-[0-9]{{3}}$');
ALTER TABLE sec_incident_summary ADD CONSTRAINT sec_incident_summary_incident_id_fkey
  FOREIGN KEY (incident_id) REFERENCES sec_incident_info(incident_id);
ALTER TABLE sec_incident_history ADD CONSTRAINT sec_incident_history_incident_id_fkey
  FOREIGN KEY (incident_id) REFERENCES sec_incident_info(incident_id);
"""


def upgrade() -> None:
    op.get_bind().exec_driver_sql(RENAME.format(old="INC", new="SEC", allowed="(INC|SEC)").replace("%", "%%"))


def downgrade() -> None:
    op.get_bind().exec_driver_sql(RENAME.format(old="SEC", new="INC", allowed="INC").replace("%", "%%"))
