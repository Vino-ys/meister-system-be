"""통계·상벌점의 학년도/담임 스코프 공통 조회."""

from functools import wraps

from asyncmy.cursors import DictCursor

from core.authorization import resolve_teacher_scope
from core.exceptions import AppException, ErrorCode
from services.volunteer_audit import audit_plan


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


def audit_scope_denials(function):
    """조회 트랜잭션 롤백으로 코어의 학급 위반 감사가 유실되지 않게 재기록합니다."""

    @wraps(function)
    async def guarded(conn, actor, *args, **kwargs):
        try:
            return await function(conn, actor, *args, **kwargs)
        except AppException as exc:
            if exc.error_code == ErrorCode.FORBIDDEN_CLASS_ACCESS:
                # 도메인 read 함수의 plan_transaction이 rollback/복구를 끝낸 뒤입니다.
                await audit_plan(
                    conn,
                    actor,
                    "CLASS_SCOPE_VIOLATION",
                    None,
                    request=kwargs.get("request"),
                    target_type="CLASS_SCOPE",
                    details={"operation": function.__name__, "denied": True},
                )
            raise

    return guarded
