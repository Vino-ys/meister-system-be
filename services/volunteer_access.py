"""계획서 접근 정책. 리소스 조회 전에 역할을 검사하고 SQL 범위와 코어 인가를 함께 사용합니다."""

from collections.abc import Awaitable, Callable
from typing import Any

from asyncmy.cursors import DictCursor
from fastapi import Request

from core.authorization import Actor, authorize_student_access, resolve_teacher_scope
from core.exceptions import AppException, ErrorCode

PlanAuthorizer = Callable[[int, int], Awaitable[int]]


async def precheck_reader(
    conn: Any,
    actor: Actor,
    *,
    year: int | None = None,
    for_resource: bool = False,
    request: Request | None = None,
) -> None:
    if actor.role == "admin":
        return
    if actor.role == "student":
        if actor.student_id is None:
            raise AppException(ErrorCode.FORBIDDEN)
        return
    if actor.role != "teacher" or actor.teachers_id is None:
        raise AppException(ErrorCode.FORBIDDEN)
    async with conn.cursor(cursor=DictCursor) as cur:
        if for_resource:
            # 단건의 실제 연도/학급은 뒤의 범위 SQL과 코어 행 인가가 검사합니다.
            # 현재 ACTIVE에서 일반교사여도 GRACE_PERIOD 담임이면 선행 가드를 통과합니다.
            await cur.execute(
                """SELECT tya.year_id, tya.position, tya.grade, tya.`class` AS class_no
                   FROM teacher_yearly_assignments tya
                   JOIN academic_years ay ON ay.year_id = tya.year_id
                   JOIN teachers t ON t.teachers_id = tya.teacher_id
                   WHERE tya.teacher_id = %s AND tya.is_active = TRUE
                   AND COALESCE(t.is_deleted, FALSE) = FALSE
                   AND ay.status IN ('ACTIVE', 'GRACE_PERIOD', 'CLOSED')
                   AND tya.position IN ('정담임', '부담임')
                   ORDER BY (ay.status = 'ACTIVE') DESC, ay.year DESC LIMIT 1""",
                (actor.teachers_id,),
            )
        else:
            await cur.execute(
                """SELECT tya.year_id, tya.position, tya.grade, tya.`class` AS class_no
                   FROM teacher_yearly_assignments tya
                   JOIN academic_years ay ON ay.year_id = tya.year_id
                   JOIN teachers t ON t.teachers_id = tya.teacher_id
                   WHERE tya.teacher_id = %s AND tya.is_active = TRUE
                   AND COALESCE(t.is_deleted, FALSE) = FALSE
                   AND ay.year = COALESCE(%s, (
                       SELECT year FROM academic_years
                       ORDER BY (status = 'ACTIVE') DESC, (status = 'GRACE_PERIOD') DESC, year DESC LIMIT 1))
                   LIMIT 1""",
                (actor.teachers_id, year),
            )
        assignment = await cur.fetchone()
    effective = actor.model_copy(update=assignment or {"position": "일반교사", "grade": None, "class_no": None})
    await resolve_teacher_scope(effective, conn, request=request)


async def authorize_visible_plan(
    conn: Any,
    actor: Actor,
    row: dict,
    authorizer: PlanAuthorizer | None = None,
    *,
    request: Request | None = None,
) -> None:
    try:
        if authorizer is not None:
            await authorizer(row["student_id"], row["year_id"])
        else:
            # 로그인 시점의 배정 캐시 대신 계획서 학년도 실제 DB 배정을 검사합니다.
            await authorize_student_access(
                actor.model_copy(update={"year_id": None}),
                row["student_id"],
                conn,
                year_id=row["year_id"],
                request=request,
            )
    except AppException as exc:
        if exc.error_code in {ErrorCode.FORBIDDEN, ErrorCode.FORBIDDEN_CLASS_ACCESS, ErrorCode.USER_NOT_FOUND}:
            raise AppException(ErrorCode.NOT_FOUND) from exc
        raise


async def fetch_visible_plan(conn: Any, actor: Actor, plan_id: int) -> dict:
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT vp.plan_id, vp.student_id, vp.year_id, vp.title, vp.location_type,
               vp.category, vp.organization, vp.start_date, vp.end_date, vp.estimated_hours,
               vp.is_holiday, vp.has_no_classes, vp.special_reason, vp.plan_content,
               vp.file_path, vp.status, vp.review_comment, vp.reviewed_at, vp.version,
               vp.created_at, vp.updated_at
               FROM volunteer_plans vp JOIN students s ON s.student_id = vp.student_id
               JOIN users u ON u.uuid = s.uuid
               WHERE vp.plan_id = %s AND vp.is_deleted = FALSE
               AND COALESCE(s.is_deleted, FALSE) = FALSE
                  AND (s.retention_until IS NULL OR s.retention_until>=DATE(UTC_TIMESTAMP() + INTERVAL 9 HOUR)) AND u.is_deleted = FALSE
               AND (%s = 'admin' OR (%s = 'student' AND vp.student_id = %s)
                    OR (%s = 'teacher' AND EXISTS (
                      SELECT 1 FROM student_academic_records sar
                      JOIN teacher_yearly_assignments tya
                        ON tya.year_id = sar.year_id AND tya.grade = sar.grade AND tya.`class` = sar.`class`
                      WHERE sar.student_id = vp.student_id AND sar.year_id = vp.year_id
                      AND tya.teacher_id = %s AND tya.is_active = TRUE
                      AND tya.position IN ('정담임', '부담임'))))""",
            (plan_id, actor.role, actor.role, actor.student_id, actor.role, actor.teachers_id),
        )
        row = await cur.fetchone()
    # 미존재/삭제/타인/타 학급의 응답을 동일하게 하여 존재 열거를 막습니다.
    if row is None:
        raise AppException(ErrorCode.NOT_FOUND)
    return row


async def fetch_plan_page(
    conn: Any,
    actor: Actor,
    *,
    student_id: int | None,
    status: str | None,
    year: int | None,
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
        actor.role,
        actor.role,
        actor.student_id,
        actor.role,
        actor.teachers_id,
    )
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT COUNT(*) AS total FROM volunteer_plans vp
               JOIN students s ON s.student_id = vp.student_id JOIN users u ON u.uuid = s.uuid
               JOIN academic_years ay ON ay.year_id = vp.year_id
               WHERE vp.is_deleted = FALSE AND COALESCE(s.is_deleted, FALSE) = FALSE
                  AND (s.retention_until IS NULL OR s.retention_until>=DATE(UTC_TIMESTAMP() + INTERVAL 9 HOUR)) AND u.is_deleted = FALSE
               AND (%s IS NULL OR vp.student_id = %s) AND (%s IS NULL OR vp.status = %s)
               AND (%s IS NULL OR ay.year = %s)
               AND (%s = 'admin' OR (%s = 'student' AND vp.student_id = %s)
                    OR (%s = 'teacher' AND EXISTS (
                      SELECT 1 FROM student_academic_records sar
                      JOIN teacher_yearly_assignments tya
                        ON tya.year_id = sar.year_id AND tya.grade = sar.grade AND tya.`class` = sar.`class`
                      WHERE sar.student_id = vp.student_id AND sar.year_id = vp.year_id
                      AND tya.teacher_id = %s AND tya.is_active = TRUE
                      AND tya.position IN ('정담임', '부담임'))))""",
            params,
        )
        total = int((await cur.fetchone())["total"])
        await cur.execute(
            """SELECT vp.plan_id, vp.student_id, vp.year_id, vp.title, vp.location_type,
               vp.category, vp.organization, vp.start_date, vp.end_date, vp.estimated_hours,
               vp.is_holiday, vp.has_no_classes, vp.special_reason, vp.plan_content,
               vp.file_path, vp.status, vp.review_comment, vp.reviewed_at, vp.version,
               vp.created_at, vp.updated_at
               FROM volunteer_plans vp JOIN students s ON s.student_id = vp.student_id
               JOIN users u ON u.uuid = s.uuid JOIN academic_years ay ON ay.year_id = vp.year_id
               WHERE vp.is_deleted = FALSE AND COALESCE(s.is_deleted, FALSE) = FALSE
                  AND (s.retention_until IS NULL OR s.retention_until>=DATE(UTC_TIMESTAMP() + INTERVAL 9 HOUR)) AND u.is_deleted = FALSE
               AND (%s IS NULL OR vp.student_id = %s) AND (%s IS NULL OR vp.status = %s)
               AND (%s IS NULL OR ay.year = %s)
               AND (%s = 'admin' OR (%s = 'student' AND vp.student_id = %s)
                    OR (%s = 'teacher' AND EXISTS (
                      SELECT 1 FROM student_academic_records sar
                      JOIN teacher_yearly_assignments tya
                        ON tya.year_id = sar.year_id AND tya.grade = sar.grade AND tya.`class` = sar.`class`
                      WHERE sar.student_id = vp.student_id AND sar.year_id = vp.year_id
                      AND tya.teacher_id = %s AND tya.is_active = TRUE
                      AND tya.position IN ('정담임', '부담임'))))
               ORDER BY vp.plan_id DESC LIMIT %s OFFSET %s""",
            (*params, size, offset),
        )
        return total, list(await cur.fetchall())


async def lock_actor(conn: Any, actor: Actor) -> None:
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            "SELECT uuid, role, must_change_password, is_deleted FROM users WHERE uuid = %s FOR SHARE",
            (actor.uuid,),
        )
        live = await cur.fetchone()
    expected = {"student": 0, "teacher": 1, "admin": 2}.get(actor.role)
    if live is None or live["is_deleted"] or live["role"] != expected:
        raise AppException(ErrorCode.FORBIDDEN)
    if live["must_change_password"]:
        raise AppException(ErrorCode.MUST_CHANGE_PASSWORD)


async def lock_mutation_scope(conn: Any, actor: Actor, visible: dict, *, review: bool, delete: bool) -> None:
    # Part B와 동일하게 연도 -> 사용자/학적/배정 -> 계획서 순서로 짧게 잠급니다.
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            "SELECT year_id, status FROM academic_years WHERE year_id = %s FOR SHARE",
            (visible["year_id"],),
        )
        year = await cur.fetchone()
        allowed = {"ACTIVE", "GRACE_PERIOD"} if review else {"ACTIVE"}
        if not (delete and actor.role == "admin") and (year is None or year["status"] not in allowed):
            raise AppException(ErrorCode.INACTIVE_YEAR)
        if year is None:
            raise AppException(ErrorCode.NOT_FOUND)
    await lock_actor(conn, actor)
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT s.student_id, s.enrollment_status, sar.record_status, sar.grade, sar.`class` AS class_no
               FROM students s JOIN users u ON u.uuid = s.uuid
               JOIN student_academic_records sar ON sar.student_id = s.student_id
               WHERE s.student_id = %s AND sar.year_id = %s
               AND COALESCE(s.is_deleted, FALSE) = FALSE
                  AND (s.retention_until IS NULL OR s.retention_until>=DATE(UTC_TIMESTAMP() + INTERVAL 9 HOUR)) AND u.is_deleted = FALSE FOR SHARE""",
            (visible["student_id"], visible["year_id"]),
        )
        student = await cur.fetchone()
        if student is None:
            raise AppException(ErrorCode.NOT_FOUND)
        eligible_records = {"ACTIVE", "RETAINED", "TRANSFERRED_IN"}
        if review and year["status"] == "GRACE_PERIOD":
            eligible_records.add("PROMOTED")
        if not (delete and actor.role == "admin") and (
            student["enrollment_status"] not in {"ENROLLED", "RETAINED"}
            or student["record_status"] not in eligible_records
        ):
            raise AppException(ErrorCode.FORBIDDEN)
        if actor.role == "teacher":
            await cur.execute(
                """SELECT tya.position, tya.grade, tya.`class` AS class_no FROM teacher_yearly_assignments tya
                   JOIN teachers t ON t.teachers_id = tya.teacher_id
                   WHERE tya.teacher_id = %s AND tya.year_id = %s AND tya.is_active = TRUE
                   AND COALESCE(t.is_deleted, FALSE) = FALSE FOR SHARE""",
                (actor.teachers_id, visible["year_id"]),
            )
            assignment = await cur.fetchone()
            if (
                assignment is None
                or assignment["position"] not in {"정담임", "부담임"}
                or assignment["grade"] != student["grade"]
                or assignment["class_no"] != student["class_no"]
            ):
                raise AppException(ErrorCode.NOT_FOUND)
