"""통계·상벌점의 학년도/담임 스코프 공통 조회."""

from asyncmy.cursors import DictCursor

from core.authorization import resolve_teacher_scope
from core.exceptions import AppException, ErrorCode


async def academic_year(conn, year=None):
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT year_id,year,status FROM academic_years
            WHERE (%s IS NULL AND status='ACTIVE') OR year=%s ORDER BY year DESC LIMIT 1""",
            (year, year),
        )
        row = await cur.fetchone()
    if row is None:
        raise AppException(ErrorCode.NOT_FOUND)
    return row


async def class_scope(conn, actor, year_id, *, grade=None, class_no=None, request=None):
    effective = actor
    if actor.role == "teacher":
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                """SELECT position,grade,`class` AS class_no FROM teacher_yearly_assignments
                WHERE teacher_id=%s AND year_id=%s AND is_active=TRUE""",
                (actor.teachers_id, year_id),
            )
            row = await cur.fetchone()
        effective = actor.model_copy(update=row or {"position": "일반교사", "grade": None, "class_no": None})
    return await resolve_teacher_scope(
        effective, conn, requested_grade=grade, requested_class=class_no, request=request
    )
