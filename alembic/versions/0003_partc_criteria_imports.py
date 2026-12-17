"""Part C 봉사 기준·Excel 중복 반영 방지. 기존 DB upgrade / 최신 DDL bootstrap 모두 지원."""

from sqlalchemy import text

from alembic import context, op

revision = "0003_partc_criteria_imports"
down_revision = "0002_years"


def upgrade():
    offline = context.is_offline_mode()
    has_description = (
        False
        if offline
        else op.get_bind()
        .execute(
            text(
                "SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() "
                "AND TABLE_NAME='merit_rules' AND COLUMN_NAME='description'"
            )
        )
        .scalar()
    )
    if not has_description:
        op.execute("ALTER TABLE merit_rules ADD COLUMN description TEXT NULL")
    op.execute("""CREATE TABLE IF NOT EXISTS volunteer_criteria
(
 year_id INT NOT NULL PRIMARY KEY,
 graduation_goal_hours DECIMAL(5,2) NOT NULL DEFAULT 85.00,
 weekday_daily_cap_hours DECIMAL(5,2) NOT NULL DEFAULT 2.00,
 weekday_max_special_cap_hours DECIMAL(5,2) NOT NULL DEFAULT 8.00,
 holiday_daily_cap_hours DECIMAL(5,2) NOT NULL DEFAULT 8.00,
 assistant_semester_cap_hours DECIMAL(5,2) NOT NULL DEFAULT 20.00,
 CONSTRAINT fk_volunteer_criteria_year FOREIGN KEY(year_id) REFERENCES academic_years(year_id) ON DELETE CASCADE,
 CONSTRAINT ck_volunteer_criteria_bounds CHECK (
 graduation_goal_hours=85 AND weekday_daily_cap_hours>0 AND weekday_daily_cap_hours<=2
 AND weekday_max_special_cap_hours>=weekday_daily_cap_hours AND weekday_max_special_cap_hours<=8
 AND holiday_daily_cap_hours>=weekday_daily_cap_hours AND holiday_daily_cap_hours<=8
 AND assistant_semester_cap_hours>0 AND assistant_semester_cap_hours<=20)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;""")
    op.execute("""CREATE TABLE IF NOT EXISTS volunteer_import_entries
(
 fingerprint CHAR(64) NOT NULL PRIMARY KEY,
 year_id INT NOT NULL,
 volunteer_id INT NULL,
 CONSTRAINT fk_volunteer_import_year FOREIGN KEY(year_id) REFERENCES academic_years(year_id),
 CONSTRAINT fk_volunteer_import_record FOREIGN KEY(volunteer_id) REFERENCES volunteer_records(volunteer_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;""")


def downgrade():
    op.execute("DROP TABLE volunteer_import_entries")
    op.execute("DROP TABLE volunteer_criteria")
    op.execute("ALTER TABLE merit_rules DROP COLUMN description")
