"""VOL-01~06: 소유권/학급 격리, 트랜잭션, 감사 로그 및 버전 갱신."""

from datetime import date
from typing import Any

from asyncmy.cursors import DictCursor
from fastapi import Request

from core.authorization import Actor, authenticate_bearer_token, authorize_student_access
from core.circuit_breaker import StrictRedisWrapper
from core.exceptions import AppException, ErrorCode
from core.optimistic_lock import assert_optimistic_lock
from core.pagination import PaginationParams
from schemas.volunteer_plans import PlanCreate, PlanDeleted, PlanList, PlanReview, PlanUpdate, PlanView
from services.volunteer_access import (
    PlanAuthorizer,
    authorize_visible_plan,
    fetch_plan_page,
    fetch_visible_plan,
    lock_actor,
    lock_mutation_scope,
    precheck_reader,
)
from services.volunteer_audit import audit_plan as _audit
from services.volunteer_criteria import read_limits
from services.volunteer_db import PlanDatabase, PlanTransactionOutcome
from services.volunteer_db import plan_transaction as _transaction
from services.volunteer_uploads import discard_plan_attachment, save_plan_attachment
from services.volunteer_validation import validate_plan_hours


async def _fetch(conn: Any, plan_id: int, *, lock: bool = False) -> dict:
    async with conn.cursor(cursor=DictCursor) as cur:
        # 정적 쿼리 2종: 동적 SQL 보간을 사용하지 않습니다.
        if lock:
            await cur.execute(
                """SELECT plan_id, student_id, year_id, title, location_type, category,
                   organization, start_date, end_date, estimated_hours, is_holiday,
                   has_no_classes, special_reason, plan_content, file_path,
                   status, review_comment, reviewed_at, version, created_at, updated_at
                   FROM volunteer_plans WHERE plan_id = %s AND is_deleted = FALSE FOR UPDATE""",
                (plan_id,),
            )
        else:
            await cur.execute(
                """SELECT plan_id, student_id, year_id, title, location_type, category,
                   organization, start_date, end_date, estimated_hours, is_holiday,
                   has_no_classes, special_reason, plan_content, file_path,
                   status, review_comment, reviewed_at, version, created_at, updated_at
                   FROM volunteer_plans WHERE plan_id = %s AND is_deleted = FALSE""",
                (plan_id,),
            )
        row = await cur.fetchone()
    if row is None:
        raise AppException(ErrorCode.NOT_FOUND)
    return row


def _view(row: dict) -> PlanView:
    return PlanView.model_validate(
        {
            **{key: value for key, value in row.items() if key in PlanView.model_fields},
            "has_attachment": bool(row.get("file_path")),
            "attachment_path": row.get("file_path"),
        }
    )


def _validate(row: dict, limits: dict | None = None) -> None:
    validate_plan_hours(
        start_date=row["start_date"],
        end_date=row["end_date"],
        hours=row["estimated_hours"],
        is_holiday=bool(row["is_holiday"]),
        has_no_classes=bool(row["has_no_classes"]),
        special_reason=row.get("special_reason"),
        category=row["category"],
        limits=limits,
    )


async def _active_year(conn: Any, year_id: int | None = None, *, lock: bool = True) -> dict:
    async with conn.cursor(cursor=DictCursor) as cur:
        if lock:
            await cur.execute(
                """SELECT year_id, year FROM academic_years
                   WHERE status = 'ACTIVE' AND (%s IS NULL OR year_id = %s) FOR SHARE""",
                (year_id, year_id),
            )
        else:
            await cur.execute(
                """SELECT year_id, year FROM academic_years
                   WHERE status = 'ACTIVE' AND (%s IS NULL OR year_id = %s)""",
                (year_id, year_id),
            )
        rows = await cur.fetchall()
    if len(rows) != 1:
        raise AppException(ErrorCode.INACTIVE_YEAR)
    return rows[0]


async def _eligible_student(conn: Any, student_id: int, year_id: int) -> None:
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT s.student_id FROM students s
               JOIN student_academic_records sar ON sar.student_id = s.student_id
               WHERE s.student_id = %s AND sar.year_id = %s
               AND s.enrollment_status IN ('ENROLLED', 'RETAINED')
               AND sar.record_status IN ('ACTIVE', 'RETAINED', 'TRANSFERRED_IN')
               AND COALESCE(s.is_deleted, FALSE) = FALSE
                  AND (s.retention_until IS NULL OR s.retention_until>=DATE(UTC_TIMESTAMP() + INTERVAL 9 HOUR)) FOR SHARE""",
            (student_id, year_id),
        )
        if await cur.fetchone() is None:
            raise AppException(ErrorCode.FORBIDDEN)


async def create_plan(
    database: PlanDatabase,
    actor: Actor,
    payload: PlanCreate,
    redis: StrictRedisWrapper,
    *,
    request: Request | None = None,
) -> PlanView:
    if actor.role != "student" or actor.student_id is None:
        raise AppException(ErrorCode.FORBIDDEN)
    _validate(payload.model_dump())
    # 사전 검사도 비잠금 SELECT이며, 파일 처리 전 커넥션을 반환합니다.
    async with database() as conn:
        await authorize_student_access(actor, actor.student_id, conn, action="student_submit")
        expected_year = await _active_year(conn, lock=False)
    school_year = int(expected_year["year"])
    if not date(school_year, 3, 1) <= payload.start_date <= payload.end_date < date(school_year + 1, 3, 1):
        raise AppException(ErrorCode.VALIDATION_ERROR, "활동 기간은 활성 학년도 안에 있어야 합니다.")
    saved = None
    outcome = None
    try:
        if payload.file is not None:
            saved = await save_plan_attachment(payload.file, actor, redis)
        async with database() as conn:
            # 긴 파일 처리 중 세션이 폐기되거나 역할이 바뀌었을 수 있습니다.
            # Redis 및 인증 DB 재조회도 쓰기 트랜잭션 시작 전에 끝냅니다.
            if actor.token and saved is not None:
                actor = await authenticate_bearer_token(token=actor.token, conn=conn, redis=redis, request=request)
            if actor.role != "student" or actor.student_id is None:
                raise AppException(ErrorCode.FORBIDDEN)
            outcome = PlanTransactionOutcome()
            async with _transaction(conn, outcome):
                year = await _active_year(conn, expected_year["year_id"])
                _validate(payload.model_dump(), await read_limits(conn, year["year_id"]))
                await lock_actor(conn, actor)
                await _eligible_student(conn, actor.student_id, year["year_id"])
                async with conn.cursor(cursor=DictCursor) as cur:
                    await cur.execute(
                        """INSERT INTO volunteer_plans
                           (student_id, year_id, title, location_type, category, organization,
                            start_date, end_date, estimated_hours, is_holiday, has_no_classes,
                            special_reason, plan_content, file_path, original_filename)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                        (
                            actor.student_id,
                            year["year_id"],
                            payload.title,
                            payload.location_type,
                            payload.category,
                            payload.organization,
                            payload.start_date,
                            payload.end_date,
                            payload.estimated_hours,
                            payload.is_holiday,
                            payload.has_no_classes,
                            payload.special_reason,
                            payload.plan_content,
                            saved["file_path"] if saved else None,
                            saved["original_filename"] if saved else None,
                        ),
                    )
                    plan_id = int(cur.lastrowid)
                created = await _fetch(conn, plan_id)
                await _audit(conn, actor, "VOLUNTEER_PLAN_CREATE", plan_id, request=request, row=created)
                result = _view(created)
        return result
    except BaseException:
        # DB 세션/락을 먼저 반환하고 파일 삭제와 단회 쿼터 환급을 수행합니다.
        # 미확인 COMMIT/연결 정리 실패는 파일과 예약을 보존합니다.
        # 참조 확인 없이 삭제하면 이미 커밋된 계획서의 첨부가 유실됩니다.
        if saved is not None and (outcome is None or outcome.rollback_confirmed):
            await discard_plan_attachment(saved, actor, redis)
        raise


async def get_plan(
    conn: Any,
    actor: Actor,
    plan_id: int,
    *,
    authorizer: PlanAuthorizer | None = None,
    request: Request | None = None,
) -> PlanView:
    await precheck_reader(conn, actor, for_resource=True, request=request)
    async with _transaction(conn):
        row = await fetch_visible_plan(conn, actor, plan_id)
        await authorize_visible_plan(conn, actor, row, authorizer, request=request)
        await _audit(conn, actor, "VOLUNTEER_PLAN_READ", plan_id, request=request, row=row)
        return _view(row)


async def list_plans(
    conn: Any,
    actor: Actor,
    pagination: PaginationParams,
    *,
    student_id: int | None,
    status: str | None,
    year: int | None,
    scope: str = "mine",
    request: Request | None = None,
) -> PlanList:
    if scope not in {"mine", "all"}:
        raise AppException(ErrorCode.VALIDATION_ERROR)
    if actor.role == "student":
        if scope == "all":
            raise AppException(ErrorCode.FORBIDDEN)
        if student_id is not None and student_id != actor.student_id:
            # 대상 존재 조회 없이 입력 소유권만 검사하므로 임의 ID에 동일한 응답입니다.
            raise AppException(ErrorCode.FORBIDDEN)
        student_id = actor.student_id
    elif scope == "all" and actor.role == "teacher":
        if actor.teachers_id is None:
            raise AppException(ErrorCode.FORBIDDEN)
    else:
        await precheck_reader(conn, actor, year=year, request=request)
    query_actor = actor.model_copy(update={"role": "admin"}) if scope == "all" and actor.role == "teacher" else actor
    async with _transaction(conn):
        total, rows = await fetch_plan_page(
            conn,
            query_actor,
            student_id=student_id,
            status=status,
            year=year,
            size=pagination.size,
            offset=pagination.offset,
        )
        # SQL EXISTS가 각 행의 실제 연도별 배정을 검사합니다. 행별 재조회/N+1은 없습니다.
        await _audit(
            conn,
            actor,
            "VOLUNTEER_PLAN_LIST",
            request=request,
            details={
                "year": year,
                "student_id_filter": student_id,
                "status_filter": status,
                "page": pagination.page,
                "size": pagination.size,
                "returned_count": len(rows),
            },
        )
        return PlanList(total=total, items=[_view(row) for row in rows])


async def mutate_plan(
    conn: Any,
    actor: Actor,
    plan_id: int,
    *,
    version: int,
    update: PlanUpdate | None = None,
    review: PlanReview | None = None,
    delete: bool = False,
    authorizer: PlanAuthorizer | None = None,
    request: Request | None = None,
) -> PlanView | PlanDeleted:
    if review is not None:
        if actor.role not in {"teacher", "admin"}:
            raise AppException(ErrorCode.FORBIDDEN)
    elif actor.role != "student" and not (delete and actor.role == "admin"):
        raise AppException(ErrorCode.FORBIDDEN)
    await precheck_reader(conn, actor, for_resource=True, request=request)
    visible = await fetch_visible_plan(conn, actor, plan_id)
    async with _transaction(conn):
        await lock_mutation_scope(conn, actor, visible, review=review is not None, delete=delete)
        row = await _fetch(conn, plan_id, lock=True)
        if (row["student_id"], row["year_id"]) != (visible["student_id"], visible["year_id"]):
            raise AppException(ErrorCode.OPTIMISTIC_LOCK_CONFLICT)
        await authorize_visible_plan(conn, actor, row, authorizer, request=request)
        await assert_optimistic_lock(
            conn, "volunteer_plans", "plan_id", plan_id, version, 1 if row["version"] == version else 0
        )
        if review is not None:
            if row["status"] != "SUBMITTED":
                raise AppException(ErrorCode.VALIDATION_ERROR, "대기 중인 계획서만 심사할 수 있습니다.")
            if review.status == "APPROVED":
                _validate(row, await read_limits(conn, row["year_id"]))
        elif row["status"] not in {"SUBMITTED", "REJECTED"}:
            raise AppException(ErrorCode.CONFLICT if delete else ErrorCode.VALIDATION_ERROR)
        before = {"status": row["status"], "version": row["version"]}
        async with conn.cursor(cursor=DictCursor) as cur:
            if delete:
                await cur.execute(
                    "SELECT volunteer_id FROM volunteer_records WHERE plan_id = %s AND is_deleted = FALSE LIMIT 1",
                    (plan_id,),
                )
                if await cur.fetchone():
                    raise AppException(ErrorCode.CONFLICT)
                await cur.execute(
                    """UPDATE volunteer_plans SET status = 'CANCELLED', is_deleted = TRUE, version = version + 1
                       WHERE plan_id = %s AND version = %s AND is_deleted = FALSE""",
                    (plan_id, version),
                )
                action = "VOLUNTEER_PLAN_DELETE"
            elif review is not None:
                await cur.execute(
                    """UPDATE volunteer_plans SET status = %s, review_comment = %s, reviewer_id = %s,
                       reviewed_at = NOW(), version = version + 1
                       WHERE plan_id = %s AND version = %s AND is_deleted = FALSE""",
                    (review.status, review.review_comment, actor.teachers_id, plan_id, version),
                )
                action = "VOLUNTEER_PLAN_REVIEW"
            else:
                if update is None:
                    raise AppException(ErrorCode.VALIDATION_ERROR)
                row.update(update.model_dump(exclude_unset=True, exclude={"version"}))
                _validate(row, await read_limits(conn, row["year_id"]))
                await cur.execute(
                    """UPDATE volunteer_plans SET title = %s, organization = %s, estimated_hours = %s,
                       plan_content = %s, status = 'SUBMITTED', reviewer_id = NULL, review_comment = NULL,
                       reviewed_at = NULL, version = version + 1
                       WHERE plan_id = %s AND version = %s AND is_deleted = FALSE""",
                    (row["title"], row["organization"], row["estimated_hours"], row["plan_content"], plan_id, version),
                )
                action = "VOLUNTEER_PLAN_UPDATE"
            await assert_optimistic_lock(conn, "volunteer_plans", "plan_id", plan_id, version, cur.rowcount)
        await _audit(
            conn,
            actor,
            action,
            plan_id,
            request=request,
            row=row,
            details={
                "before": before,
                "after": {
                    "status": "CANCELLED" if delete else review.status if review else "SUBMITTED",
                    "version": version + 1,
                },
                "reviewer_uuid": actor.uuid if review else None,
            },
        )
        if delete:
            return PlanDeleted(plan_id=plan_id, version=version + 1)
        return _view(await _fetch(conn, plan_id))
