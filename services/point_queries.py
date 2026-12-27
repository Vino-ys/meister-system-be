"""학급 격리된 내역/임계 패널. 목록 SQL에서 삭제 계정과 타 학급을 제외합니다."""

from asyncmy.cursors import DictCursor

from core.authorization import HOMEROOM_POSITIONS, authorize_student_access, resolve_teacher_scope
from core.exceptions import AppException, ErrorCode
from schemas.points import PointPage, ThresholdStudent
from services.calculator import calculate_merit_totals
from services.partc_scope import academic_year, audit_scope_denials, class_scope, teacher_for_year
from services.points import point_view
from services.volunteer_audit import audit_plan
from services.volunteer_db import plan_transaction


@audit_scope_denials
async def list_points(
    conn, actor, paging, *, student_id=None, year=None, kind=None, grade=None, class_no=None, request=None
):
    async with plan_transaction(conn):
        ay = await academic_year(conn, year)
        scope = {"grade": None, "class_no": None}
        effective = await teacher_for_year(conn, actor, ay["year_id"])
        own_teacher_id = None
        if actor.role == "student":
            if student_id is not None and student_id != actor.student_id:
                raise AppException(ErrorCode.FORBIDDEN)
            student_id = actor.student_id
        elif effective.role == "teacher" and effective.position not in HOMEROOM_POSITIONS:
            own_teacher_id = effective.teachers_id
            if own_teacher_id is None:
                raise AppException(ErrorCode.FORBIDDEN)
            scope = {"grade": grade, "class_no": class_no}
        else:
            scope = await resolve_teacher_scope(
                effective, conn, requested_grade=grade, requested_class=class_no, request=request
            )
            if actor.role == "admin":
                scope = {"grade": grade, "class_no": class_no}
        if student_id is not None and own_teacher_id is None:
            await authorize_student_access(
                actor.model_copy(update={"year_id": None}), student_id, conn, year_id=ay["year_id"], request=request
            )
        sign = None if kind is None else ("+" if kind == "MERIT" else "-")
        params = (
            ay["year_id"],
            student_id,
            student_id,
            sign,
            sign,
            scope["grade"],
            scope["grade"],
            scope["class_no"],
            scope["class_no"],
            own_teacher_id,
            own_teacher_id,
        )
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                """SELECT COUNT(*) AS total FROM merits m JOIN students s ON s.student_id=m.student_id
                JOIN users u ON u.uuid=s.uuid JOIN student_academic_records sar
                ON sar.student_id=s.student_id AND sar.year_id=m.year_id
                WHERE m.year_id=%s AND COALESCE(m.is_deleted,FALSE)=FALSE
                AND COALESCE(s.is_deleted,FALSE)=FALSE
                  AND (s.retention_until IS NULL OR s.retention_until>=DATE(UTC_TIMESTAMP() + INTERVAL 9 HOUR)) AND u.is_deleted=FALSE
                AND (%s IS NULL OR m.student_id=%s) AND (%s IS NULL OR m.type=%s)
                AND (%s IS NULL OR sar.grade=%s) AND (%s IS NULL OR sar.`class`=%s)
                AND (%s IS NULL OR m.teachers_id=%s)""",
                params,
            )
            total = int((await cur.fetchone())["total"])
            await cur.execute(
                """SELECT m.merits_point_id,m.version,m.student_id,m.type,m.points,m.occurred_at,m.reason,
                r.title AS rule_name,t.name AS assigned_by_name FROM merits m
                JOIN students s ON s.student_id=m.student_id JOIN users u ON u.uuid=s.uuid
                JOIN student_academic_records sar ON sar.student_id=s.student_id AND sar.year_id=m.year_id
                LEFT JOIN merit_rules r ON r.rule_id=m.rule_id LEFT JOIN teachers t ON t.teachers_id=m.teachers_id
                WHERE m.year_id=%s AND COALESCE(m.is_deleted,FALSE)=FALSE
                AND COALESCE(s.is_deleted,FALSE)=FALSE
                  AND (s.retention_until IS NULL OR s.retention_until>=DATE(UTC_TIMESTAMP() + INTERVAL 9 HOUR)) AND u.is_deleted=FALSE
                AND (%s IS NULL OR m.student_id=%s) AND (%s IS NULL OR m.type=%s)
                AND (%s IS NULL OR sar.grade=%s) AND (%s IS NULL OR sar.`class`=%s)
                AND (%s IS NULL OR m.teachers_id=%s)
                ORDER BY m.occurred_at DESC,m.merits_point_id DESC LIMIT %s OFFSET %s""",
                (*params, paging.size, paging.offset),
            )
            rows = await cur.fetchall()
        await audit_plan(
            conn, actor, "POINT_LIST", None, request=request, target_type="MERIT", details={"count": len(rows)}
        )
        return PointPage(
            total=total, items=[point_view(r, name=r["rule_name"], teacher=r["assigned_by_name"]) for r in rows]
        )


@audit_scope_denials
async def threshold_panel(conn, actor, paging, *, level, grade=None, class_no=None, year=None, request=None):
    if level not in {10, 20}:
        raise AppException(ErrorCode.VALIDATION_ERROR)
    if actor.role not in {"teacher", "admin"}:
        raise AppException(ErrorCode.FORBIDDEN)
    async with plan_transaction(conn):
        ay = await academic_year(conn, year)
        delegated = False
        assignment = await teacher_for_year(conn, actor, ay["year_id"])
        if actor.role == "teacher":
            async with conn.cursor(cursor=DictCursor) as cur:
                await cur.execute(
                    """SELECT t.teachers_id FROM teachers t JOIN users u ON u.uuid=t.uuid
                    JOIN teacher_delegated_permissions dp ON dp.teacher_id=t.teachers_id
                    WHERE t.teachers_id=%s AND t.uuid=%s AND COALESCE(t.is_deleted,FALSE)=FALSE
                    AND u.is_deleted=FALSE AND u.role=1 AND dp.permission_code='DEMERIT_ALERT_RECEIVER' FOR SHARE""",
                    (actor.teachers_id, actor.uuid),
                )
                delegated = await cur.fetchone() is not None
        if actor.role == "admin" or delegated:
            scope = {"grade": grade, "class_no": class_no}
        else:
            scope = await class_scope(conn, actor, ay["year_id"], grade=grade, class_no=class_no, request=request)
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                """SELECT s.student_id,s.name,sar.grade,sar.`class` AS class_no,
                (sar.grade*1000+sar.`class`*100+sar.number) AS student_number,
                SUM(CASE WHEN COALESCE(m.type,'-')='-' THEN ABS(COALESCE(m.points,0)) ELSE 0 END) AS demerit_points,
                SUM(CASE WHEN COALESCE(m.type,'-')<>'-' THEN ABS(COALESCE(m.points,0)) ELSE 0 END) AS merit_points,
                MAX(CASE WHEN COALESCE(m.type,'-')='-' THEN m.occurred_at ELSE NULL END) AS last_demerit_date,
                EXISTS(SELECT 1 FROM notifications n WHERE n.recipient_uuid=%s
                  AND n.target_type='MERIT_THRESHOLD' AND n.target_id=CONCAT(s.student_id,':',%s,':',
                    (SELECT threshold_id FROM merit_alert_thresholds WHERE year_id=%s AND threshold_points=%s))) AS homeroom_notified
                FROM merits m JOIN students s ON s.student_id=m.student_id JOIN users u ON u.uuid=s.uuid
                JOIN student_academic_records sar ON sar.student_id=s.student_id AND sar.year_id=m.year_id
                WHERE m.year_id=%s AND COALESCE(m.is_deleted,FALSE)=FALSE AND m.is_reflected=TRUE
                  AND COALESCE(s.is_deleted,FALSE)=FALSE
                  AND (s.retention_until IS NULL OR s.retention_until>=DATE(UTC_TIMESTAMP() + INTERVAL 9 HOUR)) AND u.is_deleted=FALSE AND u.role=0
                  AND (%s IS NULL OR sar.grade=%s) AND (%s IS NULL OR sar.`class`=%s)
                  AND (%s=FALSE OR (sar.grade=%s AND sar.`class`=%s) OR EXISTS(SELECT 1 FROM notifications n WHERE n.recipient_uuid=%s
                    AND n.category='DEMERIT_ALERT' AND n.target_type='MERIT_THRESHOLD'
                    AND n.target_id=CONCAT(s.student_id,':',m.year_id,':',
                        (SELECT threshold_id FROM merit_alert_thresholds WHERE year_id=%s AND threshold_points=%s))))
                GROUP BY s.student_id,s.name,sar.grade,sar.`class`,sar.number
                HAVING demerit_points-merit_points>=%s
                ORDER BY demerit_points-merit_points DESC,s.student_id LIMIT %s OFFSET %s""",
                (
                    actor.uuid,
                    ay["year_id"],
                    ay["year_id"],
                    level,
                    ay["year_id"],
                    scope["grade"],
                    scope["grade"],
                    scope["class_no"],
                    scope["class_no"],
                    delegated,
                    assignment.grade if delegated and assignment.position in HOMEROOM_POSITIONS else None,
                    assignment.class_no if delegated and assignment.position in HOMEROOM_POSITIONS else None,
                    actor.uuid,
                    ay["year_id"],
                    level,
                    level,
                    paging.size,
                    paging.offset,
                ),
            )
            rows = await cur.fetchall()
        await audit_plan(
            conn,
            actor,
            "POINT_THRESHOLD_READ",
            None,
            request=request,
            target_type="MERIT",
            details={"level": level, "count": len(rows)},
        )
        result = []
        for row in rows:
            net = calculate_merit_totals(
                [
                    {"type": "-", "points": row.pop("demerit_points")},
                    {"type": "+", "points": row.pop("merit_points")},
                ]
            )["net"]
            result.append(ThresholdStudent(**row, net_demerit=net, threshold_level=level))
        return result
