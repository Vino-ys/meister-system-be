"""실적 합산 상한. 반드시 학생 FOR UPDATE 직렬화 아래에서 호출합니다."""

from datetime import date
from decimal import Decimal
from typing import Any

from asyncmy.cursors import DictCursor

from core.authorization import Actor, require_roles
from core.exceptions import AppException, ErrorCode
from services.volunteer_criteria import read_limits
from services.volunteer_validation import validate_plan_hours


def semester_for(day: date, school_year: int) -> int:
    if not date(school_year, 3, 1) <= day < date(school_year + 1, 3, 1):
        raise AppException(ErrorCode.VALIDATION_ERROR, "활동 일자는 대상 학년도 안에 있어야 합니다.")
    return 1 if 3 <= day.month <= 8 else 2


async def validate_record_budget(
    conn: Any, row: dict, *, exclude_id: int = 0, pending_daily_hours: Decimal = Decimal(0)
) -> None:
    limits = await read_limits(conn, row.get("year_id"))
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT COALESCE(SUM(CASE WHEN status = 'APPROVED'
                 THEN COALESCE(approved_hours, applied_hours) ELSE applied_hours END), 0) AS hours
               FROM volunteer_records WHERE student_id = %s AND activity_date = %s
               AND volunteer_id <> %s AND is_deleted = FALSE AND is_disciplinary = FALSE
               AND is_counted_as_volunteer = TRUE AND status IN ('SUBMITTED', 'APPROVED')""",
            (row["student_id"], row["activity_date"], exclude_id),
        )
        daily = Decimal(str((await cur.fetchone())["hours"]))
        check_daily_limit(row, limits, daily, pending_daily_hours)
        if row["category"] == "ASSISTANT":
            await cur.execute(
                """SELECT COALESCE(SUM(CASE WHEN status = 'APPROVED'
                     THEN COALESCE(approved_hours, applied_hours) ELSE applied_hours END), 0) AS hours
                   FROM volunteer_records WHERE student_id = %s AND year_id = %s AND semester = %s
                   AND category = 'ASSISTANT' AND volunteer_id <> %s AND is_deleted = FALSE
                   AND is_disciplinary = FALSE AND is_counted_as_volunteer = TRUE
                   AND status IN ('SUBMITTED', 'APPROVED')""",
                (row["student_id"], row["year_id"], row["semester"], exclude_id),
            )
            if (
                Decimal(str((await cur.fetchone())["hours"])) + row["applied_hours"]
                > limits["assistant_semester_cap_hours"]
            ):
                raise AppException(ErrorCode.VOLUNTEER_ASSISTANT_SEMESTER_LIMIT_EXCEEDED)


async def validate_linked_plan(conn: Any, row: dict) -> None:
    if row.get("plan_id") is None:
        return  # DTO가 공식 확인번호를 필수로 요구. 증빙 진위는 후속 교사 심사에서 확인.
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT plan_id, start_date, end_date, location_type, category FROM volunteer_plans
               WHERE plan_id = %s AND student_id = %s AND year_id = %s
               AND status = 'APPROVED' AND is_deleted = FALSE FOR SHARE""",
            (row["plan_id"], row["student_id"], row["year_id"]),
        )
        plan = await cur.fetchone()
    if (
        plan is None
        or not plan["start_date"] <= row["activity_date"] <= plan["end_date"]
        or plan["location_type"] != row["location_type"]
        or plan["category"] != row["category"]
    ):
        raise AppException(ErrorCode.INVALID_PLAN_STATE)


async def validate_reviewed_record_budget(
    conn: Any,
    actor: Actor,
    row: dict,
    *,
    approved_hours: Decimal,
    verified_is_holiday: bool = False,
    verified_has_no_classes: bool = False,
    verified_special_reason: str | None = None,
    pending_daily_hours: Decimal = Decimal(0),
) -> None:
    """VOL-13~17 연동점: 학생 플래그 대신 담당 교사가 확인한 사유로 인정 시간을 재검사.

    역할/행 인가·학생 FOR UPDATE 아래 호출해야 합니다. 이 함수는 승인/점수 쓰기를
    수행하지 않으며, 미구현 심사 엔드포인트가 연결되었다고 간주하면 안 됩니다.
    """
    await require_roles("teacher", "admin")(actor=actor)
    if row.get("is_disciplinary") or not row.get("is_counted_as_volunteer", True):
        raise AppException(ErrorCode.VALIDATION_ERROR)
    reviewed = {
        **row,
        "applied_hours": approved_hours,
        "is_holiday": verified_is_holiday,
        "has_no_classes": verified_has_no_classes,
        "special_reason": verified_special_reason,
    }
    exclude_id = int(row.get("volunteer_id") or 0)
    await validate_record_budget(conn, reviewed, exclude_id=exclude_id, pending_daily_hours=pending_daily_hours)


def check_daily_limit(row, limits, daily, pending_daily_hours):
    validate_plan_hours(
        start_date=row["activity_date"],
        end_date=row["activity_date"],
        hours=row["applied_hours"],
        is_holiday=row["is_holiday"],
        has_no_classes=row["has_no_classes"],
        special_reason=row.get("special_reason"),
        category=row["category"],
        limits=limits,
    )
    exceptional = (
        row["activity_date"].weekday() >= 5
        or row["is_holiday"]
        or row["has_no_classes"]
        or bool((row.get("special_reason") or "").strip())
    )
    cap = (
        limits["holiday_daily_cap_hours"]
        if row["activity_date"].weekday() >= 5 or row["is_holiday"]
        else (limits["weekday_max_special_cap_hours"] if exceptional else limits["weekday_daily_cap_hours"])
    )
    if daily + pending_daily_hours + row["applied_hours"] > cap:
        raise AppException(ErrorCode.VOLUNTEER_DAILY_LIMIT_EXCEEDED)
