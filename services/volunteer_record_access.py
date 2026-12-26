"""실적 SQL 범위: count/page 동일 조건, 행별 재조회 없음."""

from typing import Any

from asyncmy.cursors import DictCursor

from core.authorization import Actor
from core.exceptions import AppException, ErrorCode


async def fetch_visible_record(conn: Any, actor: Actor, volunteer_id: int) -> dict:
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT vr.volunteer_id, vr.student_id, vr.year_id, vr.semester, vr.plan_id,
               vr.title, vr.location_type, vr.category, vr.assistant_type, vr.organization,
               vr.activity_date, vr.applied_hours, vr.approved_hours, vr.is_holiday, vr.has_no_classes,
               vr.special_reason, vr.activity_content, vr.file_path, vr.source, vr.status,
               vr.is_counted_as_volunteer, vr.is_disciplinary, vr.review_comment, vr.reviewed_at,
               vr.version, vr.created_at, vr.updated_at
               FROM volunteer_records vr JOIN students s ON s.student_id = vr.student_id
               JOIN users u ON u.uuid = s.uuid
               WHERE vr.volunteer_id = %s AND vr.is_deleted = FALSE
               AND COALESCE(s.is_deleted, FALSE) = FALSE
                  AND (s.retention_until IS NULL OR s.retention_until>=DATE(UTC_TIMESTAMP() + INTERVAL 9 HOUR)) AND u.is_deleted = FALSE
               AND (%s = 'admin' OR (%s = 'student' AND vr.student_id = %s)
                    OR (%s = 'teacher' AND EXISTS (
                      SELECT 1 FROM student_academic_records sar
                      JOIN teacher_yearly_assignments tya
                        ON tya.year_id = sar.year_id AND tya.grade = sar.grade AND tya.`class` = sar.`class`
                      WHERE sar.student_id = vr.student_id AND sar.year_id = vr.year_id
                      AND tya.teacher_id = %s AND tya.is_active = TRUE
                      AND tya.position IN ('정담임', '부담임'))))""",
            (volunteer_id, actor.role, actor.role, actor.student_id, actor.role, actor.teachers_id),
        )
        row = await cur.fetchone()
    # 미존재/삭제/타인/타 학급의 응답을 동일하게 하여 존재 열거를 막습니다.
    if row is None:
        raise AppException(ErrorCode.NOT_FOUND)
    return row


async def fetch_record_page(
    conn: Any,
    actor: Actor,
    *,
    student_id: int | None,
    status: str | None,
    year: int | None,
    source: str | None,
    semester: int | None,
    size: int,
    offset: int,
) -> tuple[int, list[dict]]:
    params = (
        student_id,
        student_id,
        status,
        status,
        year,
        year,
        source,
        source,
        semester,
        semester,
        actor.role,
        actor.role,
        actor.student_id,
        actor.role,
        actor.teachers_id,
    )
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT COUNT(*) AS total FROM volunteer_records vr
               JOIN students s ON s.student_id = vr.student_id JOIN users u ON u.uuid = s.uuid
               JOIN academic_years ay ON ay.year_id = vr.year_id
               WHERE vr.is_deleted = FALSE AND COALESCE(s.is_deleted, FALSE) = FALSE
                  AND (s.retention_until IS NULL OR s.retention_until>=DATE(UTC_TIMESTAMP() + INTERVAL 9 HOUR)) AND u.is_deleted = FALSE
               AND (%s IS NULL OR vr.student_id = %s) AND (%s IS NULL OR vr.status = %s)
               AND (%s IS NULL OR ay.year = %s)
               AND (%s IS NULL OR vr.source = %s) AND (%s IS NULL OR vr.semester = %s)
               AND (%s = 'admin' OR (%s = 'student' AND vr.student_id = %s)
                    OR (%s = 'teacher' AND EXISTS (
                      SELECT 1 FROM student_academic_records sar
                      JOIN teacher_yearly_assignments tya
                        ON tya.year_id = sar.year_id AND tya.grade = sar.grade AND tya.`class` = sar.`class`
                      WHERE sar.student_id = vr.student_id AND sar.year_id = vr.year_id
                      AND tya.teacher_id = %s AND tya.is_active = TRUE
                      AND tya.position IN ('정담임', '부담임'))))""",
            params,
        )
        total = int((await cur.fetchone())["total"])
        await cur.execute(
            """SELECT vr.volunteer_id, vr.student_id, vr.year_id, vr.semester, vr.plan_id,
               vr.title, vr.location_type, vr.category, vr.assistant_type, vr.organization,
               vr.activity_date, vr.applied_hours, vr.approved_hours, vr.is_holiday, vr.has_no_classes,
               vr.special_reason, vr.activity_content, vr.file_path, vr.source, vr.status,
               vr.is_counted_as_volunteer, vr.is_disciplinary, vr.review_comment, vr.reviewed_at,
               vr.version, vr.created_at, vr.updated_at
               FROM volunteer_records vr JOIN students s ON s.student_id = vr.student_id
               JOIN users u ON u.uuid = s.uuid JOIN academic_years ay ON ay.year_id = vr.year_id
               WHERE vr.is_deleted = FALSE AND COALESCE(s.is_deleted, FALSE) = FALSE
                  AND (s.retention_until IS NULL OR s.retention_until>=DATE(UTC_TIMESTAMP() + INTERVAL 9 HOUR)) AND u.is_deleted = FALSE
               AND (%s IS NULL OR vr.student_id = %s) AND (%s IS NULL OR vr.status = %s)
               AND (%s IS NULL OR ay.year = %s)
               AND (%s IS NULL OR vr.source = %s) AND (%s IS NULL OR vr.semester = %s)
               AND (%s = 'admin' OR (%s = 'student' AND vr.student_id = %s)
                    OR (%s = 'teacher' AND EXISTS (
                      SELECT 1 FROM student_academic_records sar
                      JOIN teacher_yearly_assignments tya
                        ON tya.year_id = sar.year_id AND tya.grade = sar.grade AND tya.`class` = sar.`class`
                      WHERE sar.student_id = vr.student_id AND sar.year_id = vr.year_id
                      AND tya.teacher_id = %s AND tya.is_active = TRUE
                      AND tya.position IN ('정담임', '부담임'))))
               ORDER BY vr.volunteer_id DESC LIMIT %s OFFSET %s""",
            (*params, size, offset),
        )
        return total, list(await cur.fetchall())
