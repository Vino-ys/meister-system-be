"""Add an optimistic lock for point corrections."""

from sqlalchemy import inspect

from alembic import context, op

revision = "0008_partc_point_version"
down_revision = "0007_partd_search"


def _has_version():
    return any(column["name"] == "version" for column in inspect(op.get_bind()).get_columns("merits"))


def upgrade():
    if context.is_offline_mode() or not _has_version():
        op.execute("ALTER TABLE merits ADD COLUMN version INT NOT NULL DEFAULT 1")


def downgrade():
    if context.is_offline_mode() or _has_version():
        op.execute("ALTER TABLE merits DROP COLUMN version")
