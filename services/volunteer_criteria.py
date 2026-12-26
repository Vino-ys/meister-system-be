"""연도별 봉사 상한. DB가 SSOT이며 미설정 연도는 공식 기본값을 사용합니다."""

from decimal import Decimal

from asyncmy.cursors import DictCursor

from core.exceptions import AppException, ErrorCode
from schemas.volunteer_statistics import GRADUATION_HOURS, CriteriaUpdate, CriteriaView
from services.volunteer_access import lock_actor
from services.volunteer_audit import audit_plan
from services.volunteer_db import plan_transaction

DEFAULTS = {
    "graduation_goal_hours": GRADUATION_HOURS,
    "weekday_daily_cap_hours": Decimal(2),
    "weekday_max_special_cap_hours": Decimal(8),
    "holiday_daily_cap_hours": Decimal(8),
    "assistant_semester_cap_hours": Decimal(20),
}


async def read_limits(conn, year_id):
    if year_id is None:
        return dict(DEFAULTS)
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT graduation_goal_hours,weekday_daily_cap_hours,
            weekday_max_special_cap_hours,holiday_daily_cap_hours,assistant_semester_cap_hours
            FROM volunteer_criteria WHERE year_id=%s FOR SHARE""",
            (year_id,),
        )
        row = await cur.fetchone()
    return row or dict(DEFAULTS)


async def get_criteria(conn, actor, *, year=None, request=None):
    async with plan_transaction(conn):
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                """SELECT year_id,year FROM academic_years WHERE
                (%s IS NULL AND status='ACTIVE') OR year=%s ORDER BY year DESC LIMIT 1""",
                (year, year),
            )
            row = await cur.fetchone()
        if row is None:
            raise AppException(ErrorCode.NOT_FOUND)
        result = CriteriaView(year=row["year"], **await read_limits(conn, row["year_id"]))
        await audit_plan(conn, actor, "VOLUNTEER_CRITERIA_READ", row["year_id"], request=request)
        return result


async def set_criteria(conn, actor, payload: CriteriaUpdate, *, request=None):
    if actor.role != "admin":
        raise AppException(ErrorCode.FORBIDDEN)
    async with plan_transaction(conn):
        # 배타적 연도 잠금은 모든 봉사 쓰기의 연도 SHARE보다 먼저 획득합니다.
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                "SELECT year_id,year,status FROM academic_years WHERE year=%s FOR UPDATE", (payload.year,)
            )
            year = await cur.fetchone()
            if year is None:
                raise AppException(ErrorCode.NOT_FOUND)
            if year["status"] != "ACTIVE":
                raise AppException(ErrorCode.INACTIVE_YEAR)
            await lock_actor(conn, actor)
            before = await read_limits(conn, year["year_id"])
            values = (
                payload.total_target_hours,
                payload.weekday_max_hours,
                payload.weekday_reason_max_hours,
                payload.holiday_max_hours,
                payload.semester_assistant_max_hours,
            )
            await cur.execute(
                """INSERT INTO volunteer_criteria
                (year_id,graduation_goal_hours,weekday_daily_cap_hours,weekday_max_special_cap_hours,
                 holiday_daily_cap_hours,assistant_semester_cap_hours) VALUES (%s,%s,%s,%s,%s,%s)
                ON DUPLICATE KEY UPDATE graduation_goal_hours=VALUES(graduation_goal_hours),
                 weekday_daily_cap_hours=VALUES(weekday_daily_cap_hours),
                 weekday_max_special_cap_hours=VALUES(weekday_max_special_cap_hours),
                 holiday_daily_cap_hours=VALUES(holiday_daily_cap_hours),
                 assistant_semester_cap_hours=VALUES(assistant_semester_cap_hours)""",
                (year["year_id"], *values),
            )
        after = await read_limits(conn, year["year_id"])
        await audit_plan(
            conn,
            actor,
            "VOLUNTEER_CRITERIA_UPDATE",
            year["year_id"],
            request=request,
            details={"before": before, "after": after},
        )
        return CriteriaView(year=year["year"], **after)
