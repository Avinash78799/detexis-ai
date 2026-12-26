"""Index pending events by site for sensor connection diagnostics."""

from contextlib import nullcontext

from alembic import op
from sqlalchemy import text


revision = "0012"
down_revision = "0011"
branch_labels = depends_on = None
INDEX_NAME = "ix_events_site_unprocessed"


def upgrade():
    postgres = op.get_bind().dialect.name == "postgresql"
    predicate = text("processed_at IS NULL")
    options = ({"postgresql_where": predicate, "postgresql_concurrently": True}
               if postgres else {"sqlite_where": predicate})
    with op.get_context().autocommit_block() if postgres else nullcontext():
        op.create_index(INDEX_NAME, "events", ["site_id", "received_at"], **options)


def downgrade():
    postgres = op.get_bind().dialect.name == "postgresql"
    options = {"postgresql_concurrently": True} if postgres else {}
    with op.get_context().autocommit_block() if postgres else nullcontext():
        op.drop_index(INDEX_NAME, table_name="events", **options)
