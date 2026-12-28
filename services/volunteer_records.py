"""VOL-07~11: 파일 I/O 밖 DB 수명, 학생별 합산 잠금, 버전 조건 변경과 감사."""

from typing import Any

from asyncmy.cursors import DictCursor
from fastapi import Request

from core.authorization import Actor, authenticate_bearer_token, authorize_student_access
from core.circuit_breaker import StrictRedisWrapper
from core.exceptions import AppException, ErrorCode
from core.optimistic_lock import assert_optimistic_lock
from core.pagination import PaginationParams
from schemas.volunteer_records import RecordCreate, RecordDeleted, RecordList, RecordUpdate, RecordView
from services.volunteer_access import authorize_visible_plan, lock_actor, lock_mutation_scope, precheck_reader
from services.volunteer_audit import audit_plan
from services.volunteer_db import PlanDatabase, PlanTransactionOutcome, plan_transaction
from services.volunteer_plans import _active_year, _eligible_student
from services.volunteer_record_access import fetch_record_page, fetch_visible_record
from services.volunteer_record_validation import semester_for, validate_linked_plan, validate_record_budget
from services.volunteer_uploads import discard_plan_attachment, save_plan_attachment


def view(row: dict) -> RecordView:
    return RecordView.model_validate(
        {
            **{key: value for key, value in row.items() if key in RecordView.model_fields},
            "attachment_path": row.get("file_path"),
        }
    )


async def audit(conn, actor, action, record_id=None, *, request=None, row=None, details=None):
    await audit_plan(
        conn, actor, action, record_id, request=request, row=row, details=details, target_type="VOLUNTEER_RECORD"
    )


async def lock_student_budget(conn: Any, student_id: int) -> None:
    # 모든 실적 쓰기가 이 잠금을 먼저 획득해야 동일 학생의 합산 상한 경쟁을 막습니다.
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute("SELECT student_id FROM students WHERE student_id = %s FOR UPDATE", (student_id,))
        if await cur.fetchone() is None:
            raise AppException(ErrorCode.NOT_FOUND)


async def fetch_locked(conn: Any, record_id: int) -> dict:
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT volunteer_id, student_id, year_id, semester, plan_id, title, location_type,
               category, assistant_type, organization, activity_date, applied_hours, approved_hours,
               is_holiday, has_no_classes, special_reason, activity_content, file_path, source, status,
               is_counted_as_volunteer, is_disciplinary, review_comment, reviewed_at, version, created_at, updated_at
               FROM volunteer_records WHERE volunteer_id = %s AND is_deleted = FALSE FOR UPDATE""",
            (record_id,),
        )
        row = await cur.fetchone()
    if row is None:
        raise AppException(ErrorCode.NOT_FOUND)
    return row


async def create_record(
    database: PlanDatabase,
    actor: Actor,
    payload: RecordCreate,
    redis: StrictRedisWrapper,
    *,
    request: Request | None = None,
) -> RecordView:
    if actor.role != "student" or actor.student_id is None:
        raise AppException(ErrorCode.FORBIDDEN)
    async with database() as conn:
        await authorize_student_access(actor, actor.student_id, conn, action="student_submit")
        expected = await _active_year(conn, lock=False)
    row = payload.model_dump(exclude={"file"})
    row.update(
        student_id=actor.student_id,
        year_id=expected["year_id"],
        semester=semester_for(payload.activity_date, expected["year"]),
    )
    saved = None
    outcome = None
    try:
        saved = await save_plan_attachment(payload.file, actor, redis, category="volunteer_records")
        async with database() as conn:
            if actor.token:
                actor = await authenticate_bearer_token(token=actor.token, conn=conn, redis=redis, request=request)
            if actor.role != "student" or actor.student_id != row["student_id"]:
                raise AppException(ErrorCode.FORBIDDEN)
            outcome = PlanTransactionOutcome()
            async with plan_transaction(conn, outcome):
                await _active_year(conn, row["year_id"])
                await lock_actor(conn, actor)
                await lock_student_budget(conn, actor.student_id)
                await _eligible_student(conn, actor.student_id, row["year_id"])
                await validate_linked_plan(conn, row)
                await validate_record_budget(conn, row)
                async with conn.cursor(cursor=DictCursor) as cur:
                    await cur.execute(
                        """INSERT INTO volunteer_records
                           (student_id, year_id, semester, plan_id, title, location_type, category,
                            assistant_type, organization, activity_date, applied_hours, is_holiday,
                            has_no_classes, special_reason, activity_content, confirmation_number,
                            file_path, original_filename, registered_by_uuid, source, status,
                            is_counted_as_volunteer, is_disciplinary)
                           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,
                                   'STUDENT','SUBMITTED',TRUE,FALSE)""",
                        (
                            row["student_id"],
                            row["year_id"],
                            row["semester"],
                            row["plan_id"],
                            row["title"],
                            row["location_type"],
                            row["category"],
                            row["assistant_type"],
                            row["organization"],
                            row["activity_date"],
                            row["applied_hours"],
                            row["is_holiday"],
                            row["has_no_classes"],
                            row["special_reason"],
                            row["activity_content"],
                            row["confirmation_number"],
                            saved["file_path"],
                            saved["original_filename"],
                            actor.uuid,
                        ),
                    )
                    record_id = int(cur.lastrowid)
                created = await fetch_locked(conn, record_id)
                await audit(conn, actor, "VOLUNTEER_RECORD_CREATE", record_id, request=request, row=created)
                result = view(created)
        return result
    except BaseException:
        if saved is not None and (outcome is None or outcome.rollback_confirmed):
            await discard_plan_attachment(saved, actor, redis)
        raise


async def list_records(
    conn: Any,
    actor: Actor,
    paging: PaginationParams,
    *,
    student_id: int | None = None,
    status: str | None = None,
    source: str | None = None,
    year: int | None = None,
    semester: int | None = None,
    scope: str = "mine",
    request: Request | None = None,
) -> RecordList:
    if scope not in {"mine", "all"}:
        raise AppException(ErrorCode.VALIDATION_ERROR)
    if actor.role == "student":
        if scope == "all":
            raise AppException(ErrorCode.FORBIDDEN)
        if student_id is not None and student_id != actor.student_id:
            raise AppException(ErrorCode.FORBIDDEN)
        student_id = actor.student_id
    elif scope == "all" and actor.role == "teacher":
        if actor.teachers_id is None:
            raise AppException(ErrorCode.FORBIDDEN)
    else:
        await precheck_reader(conn, actor, year=year, request=request)
    query_actor = actor.model_copy(update={"role": "admin"}) if scope == "all" and actor.role == "teacher" else actor
    async with plan_transaction(conn):
        total, rows = await fetch_record_page(
            conn,
            query_actor,
            student_id=student_id,
            status=status,
            source=source,
            year=year,
            semester=semester,
            size=paging.size,
            offset=paging.offset,
        )
        await audit(
            conn,
            actor,
            "VOLUNTEER_RECORD_LIST",
            request=request,
            details={
                "page": paging.page,
                "size": paging.size,
                "returned_count": len(rows),
                "student_id_filter": student_id,
                "status_filter": status,
                "source_filter": source,
                "year": year,
                "semester": semester,
            },
        )
        return RecordList(total=total, items=[view(row) for row in rows])


async def get_record(conn: Any, actor: Actor, record_id: int, *, request: Request | None = None) -> RecordView:
    await precheck_reader(conn, actor, for_resource=True, request=request)
    async with plan_transaction(conn):
        row = await fetch_visible_record(conn, actor, record_id)
        await authorize_visible_plan(conn, actor, row, request=request)
        await audit(conn, actor, "VOLUNTEER_RECORD_READ", record_id, request=request, row=row)
        return view(row)


async def mutate_record(
    conn: Any,
    actor: Actor,
    record_id: int,
    *,
    version: int,
    update: RecordUpdate | None = None,
    delete: bool = False,
    request: Request | None = None,
) -> RecordView | RecordDeleted:
    if actor.role != "student" and not (delete and actor.role == "admin"):
        raise AppException(ErrorCode.FORBIDDEN)
    await precheck_reader(conn, actor, for_resource=True, request=request)
    visible = await fetch_visible_record(conn, actor, record_id)
    async with plan_transaction(conn):
        # 연도 -> 행위자 -> 학생 독점 -> 학적 -> 실적. 공유 잠금 승격 교착을 피합니다.
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                "SELECT year_id, status FROM academic_years WHERE year_id = %s FOR SHARE", (visible["year_id"],)
            )
            year = await cur.fetchone()
        if year is None or (year["status"] != "ACTIVE" and not (delete and actor.role == "admin")):
            raise AppException(ErrorCode.INACTIVE_YEAR)
        await lock_actor(conn, actor)
        await lock_student_budget(conn, visible["student_id"])
        await lock_mutation_scope(conn, actor, visible, review=False, delete=delete)
        row = await fetch_locked(conn, record_id)
        if (row["student_id"], row["year_id"]) != (visible["student_id"], visible["year_id"]):
            raise AppException(ErrorCode.OPTIMISTIC_LOCK_CONFLICT)
        await authorize_visible_plan(conn, actor, row, request=request)
        await assert_optimistic_lock(
            conn, "volunteer_records", "volunteer_id", record_id, version, 1 if row["version"] == version else 0
        )
        if row["status"] not in {"SUBMITTED", "REJECTED"}:
            raise AppException(ErrorCode.CONFLICT if delete else ErrorCode.VALIDATION_ERROR)
        if actor.role == "student" and (row["source"] != "STUDENT" or row["is_disciplinary"]):
            raise AppException(ErrorCode.FORBIDDEN)
        before = {"status": row["status"], "version": row["version"]}
        async with conn.cursor(cursor=DictCursor) as cur:
            if delete:
                await cur.execute(
                    """UPDATE volunteer_records SET status='CANCELLED', is_deleted=TRUE, version=version+1
                       WHERE volunteer_id=%s AND version=%s AND is_deleted=FALSE""",
                    (record_id, version),
                )
            else:
                if update is None:
                    raise AppException(ErrorCode.VALIDATION_ERROR)
                row.update(update.model_dump(exclude_unset=True, exclude={"version"}))
                await validate_linked_plan(conn, row)
                await validate_record_budget(conn, row, exclude_id=record_id)
                await cur.execute(
                    """UPDATE volunteer_records SET title=%s, organization=%s, applied_hours=%s,
                       activity_content=%s, status='SUBMITTED', approved_hours=NULL, reviewer_id=NULL,
                       review_comment=NULL, reviewed_at=NULL, version=version+1
                       WHERE volunteer_id=%s AND version=%s AND is_deleted=FALSE""",
                    (
                        row["title"],
                        row["organization"],
                        row["applied_hours"],
                        row["activity_content"],
                        record_id,
                        version,
                    ),
                )
            await assert_optimistic_lock(conn, "volunteer_records", "volunteer_id", record_id, version, cur.rowcount)
        await audit(
            conn,
            actor,
            "VOLUNTEER_RECORD_DELETE" if delete else "VOLUNTEER_RECORD_UPDATE",
            record_id,
            request=request,
            row=row,
            details={
                "before": before,
                "after": {"status": "CANCELLED" if delete else "SUBMITTED", "version": version + 1},
            },
        )
        if delete:
            return RecordDeleted(volunteer_id=record_id, version=version + 1)
        return view(await fetch_locked(conn, record_id))
