"""Only attribute heartbeats observed after migration to the authenticated key."""
from alembic import op
import sqlalchemy as sa

revision = "0014"
down_revision = "0013"
branch_labels = depends_on = None


def upgrade():
    op.add_column("api_keys", sa.Column("last_heartbeat", sa.DateTime(timezone=True), nullable=True))


def downgrade():
    op.drop_column("api_keys", "last_heartbeat")
