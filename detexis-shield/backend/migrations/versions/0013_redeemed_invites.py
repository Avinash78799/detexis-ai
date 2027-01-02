"""Keep a single-use marker for an invitation until its expiry."""
from alembic import op
import sqlalchemy as sa

revision = "0013"
down_revision = "0012"
branch_labels = depends_on = None


def upgrade():
    op.create_table("redeemed_invites",
                    sa.Column("code_hash", sa.String(64), primary_key=True),
                    sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_redeemed_invites_expires_at", "redeemed_invites", ["expires_at"])


def downgrade():
    op.drop_table("redeemed_invites")
