"""Bound Part D account list and graduation range lookups."""

from sqlalchemy import text

from alembic import context, op

revision = "0007_partd_search"
down_revision = "0006_certification_awards"


def _exists(table, name):
    return (
        op.get_bind()
        .execute(
            text(
                "SELECT 1 FROM information_schema.statistics WHERE table_schema=DATABASE() "
                "AND table_name=:table AND index_name=:name LIMIT 1"
            ),
            {"table": table, "name": name},
        )
        .scalar()
    )


def upgrade():
    if context.is_offline_mode() or not _exists("students", "idx_partd_graduates"):
        op.execute("CREATE INDEX idx_partd_graduates ON students (enrollment_status, graduated_at)")
    if context.is_offline_mode() or not _exists("students", "idx_partd_student_name"):
        op.execute("CREATE INDEX idx_partd_student_name ON students (name)")
    if context.is_offline_mode() or not _exists("teachers", "idx_partd_teacher_name"):
        op.execute("CREATE INDEX idx_partd_teacher_name ON teachers (name)")
    if context.is_offline_mode() or not _exists("users", "idx_partd_user_list"):
        op.execute("CREATE INDEX idx_partd_user_list ON users (is_deleted, created_at DESC, uuid)")


def downgrade():
    if context.is_offline_mode() or _exists("users", "idx_partd_user_list"):
        op.drop_index("idx_partd_user_list", table_name="users")
    if context.is_offline_mode() or _exists("teachers", "idx_partd_teacher_name"):
        op.drop_index("idx_partd_teacher_name", table_name="teachers")
    if context.is_offline_mode() or _exists("students", "idx_partd_student_name"):
        op.drop_index("idx_partd_student_name", table_name="students")
    if context.is_offline_mode() or _exists("students", "idx_partd_graduates"):
        op.drop_index("idx_partd_graduates", table_name="students")
