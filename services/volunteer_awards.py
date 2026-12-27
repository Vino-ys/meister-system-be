"""실적 심사·교사 직접 부여·징계 이수. 승인과 알림/감사는 같은 트랜잭션입니다."""

from typing import Any

from asyncmy.cursors import DictCursor
from fastapi import Request

from core.authorization import Actor, authorize_student_access
from core.exceptions import AppException, ErrorCode
from core.optimistic_lock import assert_optimistic_lock
from schemas.volunteer_actions import (
    GrantActivity,
    PenaltyBatchCreate,
    PenaltyCreate,
    RecordReview,
    RecordReviewView,
)
from schemas.volunteer_records import RecordView
from services.volunteer_access import authorize_visible_plan, lock_actor, lock_mutation_scope, precheck_reader
from services.volunteer_db import plan_transaction
from services.volunteer_plans import _active_year
from services.volunteer_record_access import fetch_visible_record
from services.volunteer_record_validation import semester_for, validate_linked_plan, validate_reviewed_record_budget
from services.volunteer_records import audit, fetch_locked, lock_student_budget, view


async def notify_student(conn: Any, row: dict) -> None:
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """INSERT INTO notifications (recipient_uuid,category,title,message,target_type,target_id)
               SELECT uuid,'VOLUNTEER','봉사활동 처리 결과','봉사활동 처리 결과를 확인해 주세요.',
                      'VOLUNTEER_RECORD',%s FROM students WHERE student_id=%s""",
            (str(row["volunteer_id"]), row["student_id"]),
        )
        if cur.rowcount != 1:
            raise AppException(ErrorCode.NOT_FOUND)


async def review_record(
    conn: Any, actor: Actor, record_id: int, payload: RecordReview, *, request: Request | None = None
) -> RecordReviewView:
    if actor.role not in {"teacher", "admin"}:
        raise AppException(ErrorCode.FORBIDDEN)
    await precheck_reader(conn, actor, for_resource=True, request=request)
    visible = await fetch_visible_record(conn, actor, record_id)
    async with plan_transaction(conn):
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                "SELECT year_id, status FROM academic_years WHERE year_id=%s FOR SHARE", (visible["year_id"],)
            )
            year = await cur.fetchone()
        if year is None or year["status"] not in {"ACTIVE", "GRACE_PERIOD"}:
            raise AppException(ErrorCode.INACTIVE_YEAR)
        await lock_actor(conn, actor)
        await lock_student_budget(conn, visible["student_id"])
        await lock_mutation_scope(conn, actor, visible, review=True, delete=False)
        row = await fetch_locked(conn, record_id)
        if (row["student_id"], row["year_id"]) != (visible["student_id"], visible["year_id"]):
            raise AppException(ErrorCode.OPTIMISTIC_LOCK_CONFLICT)
        await authorize_visible_plan(conn, actor, row, request=request)
        await assert_optimistic_lock(
            conn,
            "volunteer_records",
            "volunteer_id",
            record_id,
            payload.version,
            1 if row["version"] == payload.version else 0,
        )
        if row["status"] != "SUBMITTED" or row["is_disciplinary"]:
            raise AppException(ErrorCode.INVALID_PLAN_STATE)
        if payload.status == "APPROVED":
            await validate_linked_plan(conn, row)
            await validate_reviewed_record_budget(
                conn,
                actor,
                row,
                approved_hours=payload.approved_hours,
                verified_is_holiday=payload.verified_is_holiday,
                verified_has_no_classes=payload.verified_has_no_classes,
                verified_special_reason=payload.verified_special_reason,
            )
        async with conn.cursor(cursor=DictCursor) as cur:
            if payload.status == "APPROVED":
                await cur.execute(
                    """UPDATE volunteer_records SET status=%s,approved_hours=%s,review_comment=%s,reviewer_id=%s,
                       is_holiday=%s,has_no_classes=%s,special_reason=%s,reviewed_at=NOW(),version=version+1
                       WHERE volunteer_id=%s AND version=%s AND is_deleted=FALSE""",
                    (
                        payload.status,
                        payload.approved_hours,
                        payload.review_comment,
                        actor.teachers_id,
                        payload.verified_is_holiday,
                        payload.verified_has_no_classes,
                        payload.verified_special_reason,
                        record_id,
                        payload.version,
                    ),
                )
            else:
                await cur.execute(
                    """UPDATE volunteer_records SET status='REJECTED',approved_hours=NULL,
                       review_comment=%s,reviewer_id=%s,reviewed_at=NOW(),version=version+1
                       WHERE volunteer_id=%s AND version=%s AND is_deleted=FALSE""",
                    (payload.review_comment, actor.teachers_id, record_id, payload.version),
                )
            await assert_optimistic_lock(
                conn, "volunteer_records", "volunteer_id", record_id, payload.version, cur.rowcount
            )
        after = await fetch_locked(conn, record_id)
        await notify_student(conn, after)
        await audit(
            conn,
            actor,
            "VOLUNTEER_RECORD_REVIEW",
            record_id,
            request=request,
            row=after,
            details={
                "before": {"status": row["status"], "version": row["version"], "approved_hours": row["approved_hours"]},
                "after": {
                    "status": after["status"],
                    "version": after["version"],
                    "approved_hours": after["approved_hours"],
                    "is_holiday": after["is_holiday"],
                    "has_no_classes": after["has_no_classes"],
                    "has_special_reason": bool((after["special_reason"] or "").strip()),
                },
            },
        )
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                """SELECT COALESCE(SUM(approved_hours),0) AS hours FROM volunteer_records
                   WHERE student_id=%s AND status='APPROVED' AND is_deleted=FALSE
                   AND is_disciplinary=FALSE AND is_counted_as_volunteer=TRUE""",
                (row["student_id"],),
            )
            cumulative = (await cur.fetchone())["hours"]
        return RecordReviewView(**view(after).model_dump(), student_cumulative_hours=cumulative)


async def lock_eligible_target(
    conn: Any, actor: Actor, sid: int, year_id: int, *, disciplinary: bool, request: Request | None
) -> None:
    await lock_student_budget(conn, sid)
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT s.student_id FROM students s JOIN users u ON u.uuid=s.uuid
               JOIN student_academic_records sar ON sar.student_id=s.student_id
               WHERE s.student_id=%s AND sar.year_id=%s AND COALESCE(s.is_deleted,FALSE)=FALSE
                  AND (s.retention_until IS NULL OR s.retention_until>=DATE(UTC_TIMESTAMP() + INTERVAL 9 HOUR))
               AND u.is_deleted=FALSE AND u.role=0 AND s.enrollment_status IN ('ENROLLED','RETAINED')
               AND sar.record_status IN ('ACTIVE','RETAINED','TRANSFERRED_IN') FOR SHARE""",
            (sid, year_id),
        )
        if await cur.fetchone() is None:
            raise AppException(ErrorCode.NOT_FOUND)
    await authorize_student_access(
        actor.model_copy(update={"year_id": None}),
        sid,
        conn,
        year_id=year_id,
        action="read" if disciplinary else "teacher_direct_grant",
        request=request,
    )


async def insert_award(
    conn: Any, actor: Actor, row: dict, *, disciplinary: bool, source: str = "TEACHER", request: Request | None = None
) -> RecordView:
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """INSERT INTO volunteer_records
               (student_id,year_id,semester,title,location_type,category,assistant_type,organization,
                activity_date,applied_hours,approved_hours,is_holiday,has_no_classes,special_reason,
                activity_content,source,status,is_counted_as_volunteer,is_disciplinary,
                reviewer_id,reviewed_at,registered_by_uuid,confirmation_number)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'APPROVED',%s,%s,%s,NOW(),%s,%s)""",
            (
                row["student_id"],
                row["year_id"],
                row["semester"],
                row["title"],
                row["location_type"],
                row["category"],
                row.get("assistant_type"),
                row["organization"],
                row["activity_date"],
                row["approved_hours"],
                row["approved_hours"],
                row.get("verified_is_holiday", False),
                row.get("verified_has_no_classes", False),
                row.get("verified_special_reason"),
                row["activity_content"],
                source,
                not disciplinary,
                disciplinary,
                actor.teachers_id,
                actor.uuid,
                row.get("confirmation_number"),
            ),
        )
        record_id = int(cur.lastrowid)
    after = await fetch_locked(conn, record_id)
    await notify_student(conn, after)
    await audit(
        conn,
        actor,
        "VOLUNTEER_DISCIPLINARY_CREATE" if disciplinary else "VOLUNTEER_DIRECT_GRANT",
        record_id,
        request=request,
        row=after,
        details={
            "approved_hours": after["approved_hours"],
            "is_disciplinary": disciplinary,
            "is_counted_as_volunteer": not disciplinary,
            "source": source,
        },
    )
    return view(after)


async def grant_records(
    conn: Any, actor: Actor, student_ids: list[int], payload: GrantActivity, *, request: Request | None = None
) -> list[RecordView]:
    if actor.role not in {"teacher", "admin"}:
        raise AppException(ErrorCode.FORBIDDEN)
    if not student_ids or len(student_ids) > 100 or len(set(student_ids)) != len(student_ids):
        raise AppException(ErrorCode.VALIDATION_ERROR)
    async with plan_transaction(conn):
        year = await _active_year(conn)
        semester = semester_for(payload.activity_date, year["year"])
        await lock_actor(conn, actor)
        for sid in sorted(student_ids):
            await lock_eligible_target(conn, actor, sid, year["year_id"], disciplinary=False, request=request)
        results = []
        for sid in sorted(student_ids):
            row = {**payload.model_dump(), "student_id": sid, "year_id": year["year_id"], "semester": semester}
            await validate_reviewed_record_budget(
                conn,
                actor,
                row,
                approved_hours=payload.approved_hours,
                verified_is_holiday=payload.verified_is_holiday,
                verified_has_no_classes=payload.verified_has_no_classes,
                verified_special_reason=payload.verified_special_reason,
            )
            results.append(await insert_award(conn, actor, row, disciplinary=False, request=request))
        return results


async def register_disciplinary(
    conn: Any, actor: Actor, payload: PenaltyCreate, *, request: Request | None = None
) -> RecordView:
    if actor.role not in {"teacher", "admin"}:
        raise AppException(ErrorCode.FORBIDDEN)
    await precheck_reader(conn, actor, request=request)
    async with plan_transaction(conn):
        year = await _active_year(conn)
        semester = semester_for(payload.activity_date, year["year"])
        await lock_actor(conn, actor)
        await lock_eligible_target(conn, actor, payload.student_id, year["year_id"], disciplinary=True, request=request)
        row = {
            "student_id": payload.student_id,
            "year_id": year["year_id"],
            "semester": semester,
            "title": "징계 봉사 이수",
            "location_type": "INSCHOOL",
            "category": "GENERAL",
            "organization": "학교",
            "activity_date": payload.activity_date,
            "approved_hours": payload.volunteer_hours,
            "activity_content": payload.reason,
        }
        return await insert_award(conn, actor, row, disciplinary=True, request=request)


async def register_disciplinary_batch(
    conn: Any, actor: Actor, payload: PenaltyBatchCreate, *, request: Request | None = None
) -> list[RecordView]:
    if actor.role not in {"teacher", "admin"}:
        raise AppException(ErrorCode.FORBIDDEN)
    if (
        not payload.student_ids
        or len(payload.student_ids) > 100
        or len(set(payload.student_ids)) != len(payload.student_ids)
    ):
        raise AppException(ErrorCode.VALIDATION_ERROR)
    await precheck_reader(conn, actor, request=request)
    async with plan_transaction(conn):
        year = await _active_year(conn)
        semester = semester_for(payload.activity_date, year["year"])
        await lock_actor(conn, actor)
        ordered_ids = sorted(payload.student_ids)
        for sid in ordered_ids:
            await lock_eligible_target(conn, actor, sid, year["year_id"], disciplinary=True, request=request)
        results = []
        for sid in ordered_ids:
            row = {
                "student_id": sid,
                "year_id": year["year_id"],
                "semester": semester,
                "title": "징계 봉사 이수",
                "location_type": "INSCHOOL",
                "category": "GENERAL",
                "organization": "학교",
                "activity_date": payload.activity_date,
                "approved_hours": payload.volunteer_hours,
                "activity_content": payload.reason,
            }
            results.append(await insert_award(conn, actor, row, disciplinary=True, request=request))
        return results
