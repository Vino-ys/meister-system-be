"""승인 원장만 집계. 학급 요약은 한 번의 집계 질의로 N+1을 피합니다."""

from datetime import datetime
from decimal import ROUND_HALF_UP, Decimal

from asyncmy.cursors import DictCursor

from core.authorization import authorize_student_access
from core.exceptions import AppException, ErrorCode
from schemas.common import KST
from schemas.volunteer_statistics import SemesterHours, SummaryPage, SummaryRow, VolunteerStats
from services.calculator import calculate_cumulative_certification
from services.partc_scope import academic_year, audit_scope_denials, class_scope
from services.volunteer_audit import audit_plan
from services.volunteer_criteria import read_limits
from services.volunteer_db import plan_transaction


def completion(hours, goal):
    # SSOT 인증 엔진에서 봉사 충족 여부를 판단합니다.
    result = calculate_cumulative_certification(
        [],
        [],
        [],
        [{"approved_hours": hours, "status": "APPROVED", "is_counted_as_volunteer": True, "is_disciplinary": False}],
        required_volunteer_hours=goal,
    )
    return result["volunteerRequirementMet"]


@audit_scope_denials
async def student_stats(conn, actor, sid, *, year=None, request=None, authorizer=None, semester=None):
    async with plan_transaction(conn):
        ay = await academic_year(conn, year)
        goal = (await read_limits(conn, ay["year_id"]))["graduation_goal_hours"]
        if actor.role == "teacher":
            await class_scope(conn, actor, ay["year_id"], request=request)
        if authorizer is not None:
            await authorizer(sid, ay["year_id"])
        else:
            await authorize_student_access(
                actor.model_copy(update={"year_id": None}), sid, conn, year_id=ay["year_id"], request=request
            )
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                """SELECT s.student_id FROM students s JOIN users u ON u.uuid=s.uuid
                WHERE s.student_id=%s AND COALESCE(s.is_deleted,FALSE)=FALSE
                  AND (s.retention_until IS NULL OR s.retention_until>=DATE(UTC_TIMESTAMP() + INTERVAL 9 HOUR)) AND u.is_deleted=FALSE""",
                (sid,),
            )
            if await cur.fetchone() is None:
                raise AppException(ErrorCode.NOT_FOUND)
            await cur.execute(
                """SELECT ay.year,vr.semester,vr.source,vr.category,vr.is_disciplinary,
                vr.is_counted_as_volunteer,COALESCE(SUM(vr.approved_hours),0) AS hours
                FROM volunteer_records vr JOIN academic_years ay ON ay.year_id=vr.year_id
                WHERE vr.student_id=%s AND vr.status='APPROVED' AND vr.is_deleted=FALSE
                GROUP BY ay.year,vr.semester,vr.source,vr.category,vr.is_disciplinary,vr.is_counted_as_volunteer""",
                (sid,),
            )
            rows = await cur.fetchall()
        current_semester = semester or (1 if 3 <= datetime.now(KST).month <= 8 else 2)
        total, disciplinary, assistant = Decimal(0), Decimal(0), Decimal(0)
        sources = {
            "portal_1365": Decimal(0),
            "portal_neis": Decimal(0),
            "school_direct": Decimal(0),
            "individual_approved": Decimal(0),
        }
        years, semesters = {}, {}
        for r in rows:
            h = r["hours"]
            if r["is_disciplinary"]:
                disciplinary += h
                continue
            if not r["is_counted_as_volunteer"]:
                continue
            total += h
            key = {
                "EXCEL_1365": "portal_1365",
                "EXCEL_NEIS": "portal_neis",
                "TEACHER": "school_direct",
                "STUDENT": "individual_approved",
            }[r["source"]]
            sources[key] += h
            years[str(r["year"])] = years.get(str(r["year"]), Decimal(0)) + h
            k = (r["year"], r["semester"])
            semesters[k] = semesters.get(k, Decimal(0)) + h
            if r["year"] == ay["year"] and r["semester"] == current_semester and r["category"] == "ASSISTANT":
                assistant += h
        await audit_plan(conn, actor, "VOLUNTEER_STATS_READ", sid, request=request)
        return VolunteerStats(
            student_id=sid,
            goal_hours=goal,
            cumulative_hours=total,
            achievement_percentage=(total * 100 / goal).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP),
            is_satisfied=completion(total, goal),
            hours_needed=max(Decimal(0), goal - total),
            by_source=sources,
            by_semester=[
                SemesterHours(year=k[0], semester=k[1], hours=h)
                for k, h in sorted(semesters.items(), key=lambda x: (x[0][0], x[0][1] or 0))
            ],
            hours_by_year=years,
            semester_assistant_hours=assistant,
            disciplinary_hours=disciplinary,
        )


@audit_scope_denials
async def summary(conn, actor, paging, *, year=None, grade=None, class_no=None, unmet_only=False, request=None):
    async with plan_transaction(conn):
        ay = await academic_year(conn, year)
        goal = (await read_limits(conn, ay["year_id"]))["graduation_goal_hours"]
        scope = await class_scope(conn, actor, ay["year_id"], grade=grade, class_no=class_no, request=request)
        params = (ay["year_id"], scope["grade"], scope["grade"], scope["class_no"], scope["class_no"], unmet_only, goal)
        # 집계 후 필터/총계/페이지를 적용하므로 페이지 밖 학생은 로드하지 않습니다.
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                """SELECT COUNT(*) OVER() AS total,s.student_id,s.name,
                (sar.grade*1000+sar.`class`*100+sar.number) AS student_number,
                COALESCE(SUM(CASE WHEN vr.status='APPROVED' AND vr.is_deleted=FALSE
                  AND vr.is_disciplinary=FALSE AND vr.is_counted_as_volunteer=TRUE
                  THEN vr.approved_hours ELSE 0 END),0) AS cumulative_hours
                FROM students s JOIN users u ON u.uuid=s.uuid
                JOIN student_academic_records sar ON sar.student_id=s.student_id AND sar.year_id=%s
                LEFT JOIN volunteer_records vr ON vr.student_id=s.student_id
                WHERE COALESCE(s.is_deleted,FALSE)=FALSE
                  AND (s.retention_until IS NULL OR s.retention_until>=DATE(UTC_TIMESTAMP() + INTERVAL 9 HOUR)) AND u.is_deleted=FALSE
                  AND (%s IS NULL OR sar.grade=%s) AND (%s IS NULL OR sar.`class`=%s)
                GROUP BY s.student_id,s.name,sar.grade,sar.`class`,sar.number
                HAVING (%s=FALSE OR cumulative_hours<%s)
                ORDER BY s.student_id LIMIT %s OFFSET %s""",
                (*params, paging.size, paging.offset),
            )
            rows = await cur.fetchall()
            if not rows:
                await cur.execute(
                    """SELECT COUNT(*) AS total FROM (
                    SELECT s.student_id,COALESCE(SUM(CASE WHEN vr.status='APPROVED' AND vr.is_deleted=FALSE
                      AND vr.is_disciplinary=FALSE AND vr.is_counted_as_volunteer=TRUE THEN vr.approved_hours ELSE 0 END),0) AS hours
                    FROM students s JOIN users u ON u.uuid=s.uuid JOIN student_academic_records sar
                      ON sar.student_id=s.student_id AND sar.year_id=%s
                    LEFT JOIN volunteer_records vr ON vr.student_id=s.student_id
                    WHERE COALESCE(s.is_deleted,FALSE)=FALSE
                  AND (s.retention_until IS NULL OR s.retention_until>=DATE(UTC_TIMESTAMP() + INTERVAL 9 HOUR)) AND u.is_deleted=FALSE
                      AND (%s IS NULL OR sar.grade=%s) AND (%s IS NULL OR sar.`class`=%s)
                    GROUP BY s.student_id HAVING (%s=FALSE OR hours<%s)) scoped""",
                    params,
                )
                empty_total = int((await cur.fetchone())["total"])
        await audit_plan(conn, actor, "VOLUNTEER_SUMMARY_READ", None, request=request, details={"count": len(rows)})
        return SummaryPage(
            total=int(rows[0]["total"]) if rows else empty_total,
            items=[
                SummaryRow(
                    student_id=r["student_id"],
                    name=r["name"],
                    student_number=r["student_number"],
                    cumulative_hours=r["cumulative_hours"],
                    is_satisfied=completion(r["cumulative_hours"], goal),
                    hours_needed=max(Decimal(0), goal - r["cumulative_hours"]),
                )
                for r in rows
            ],
        )
