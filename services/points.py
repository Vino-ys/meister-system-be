"""상벌점 쓰기: 연도→Actor→학생→부여 교사→내역 잠금, 감사/알림 원자 처리."""

from asyncmy.cursors import DictCursor

from core.authorization import authorize_point_mutation, authorize_student_access
from core.exceptions import AppException, ErrorCode
from schemas.points import PointBatchView, PointDeleted, PointView
from services.merit_rules import validate_sign
from services.partd_dates import kst_today
from services.point_alerts import send_thresholds
from services.volunteer_access import lock_actor
from services.volunteer_audit import audit_plan
from services.volunteer_awards import lock_eligible_target
from services.volunteer_db import plan_transaction
from services.volunteer_plans import _active_year
from services.volunteer_record_validation import semester_for
from services.volunteer_records import lock_student_budget


async def point_row(conn, pid, *, lock=False):
    async with conn.cursor(cursor=DictCursor) as cur:
        if lock:
            await cur.execute(
                """SELECT merits_point_id,student_id,teachers_id,year_id,grade,rule_id,type,points,
                reason,related_area,occurred_at,is_reflected,version FROM merits
                WHERE merits_point_id=%s AND COALESCE(is_deleted,FALSE)=FALSE FOR UPDATE""",
                (pid,),
            )
        else:
            await cur.execute(
                """SELECT merits_point_id,student_id,teachers_id,year_id,grade,rule_id,type,points,
                reason,related_area,occurred_at,is_reflected,version FROM merits
                WHERE merits_point_id=%s AND COALESCE(is_deleted,FALSE)=FALSE""",
                (pid,),
            )
        row = await cur.fetchone()
    if row is None:
        raise AppException(ErrorCode.NOT_FOUND)
    return row


def point_view(row, *, name=None, teacher=None, net=0, alert=False, level=None):
    return PointView(
        point_id=row["merits_point_id"],
        version=row["version"],
        student_id=row["student_id"],
        rule_name=name,
        type="MERIT" if row["type"] == "+" else "DEMERIT",
        points=abs(row["points"]) * (1 if row["type"] == "+" else -1),
        occurred_at=row["occurred_at"],
        assigned_by_name=teacher,
        reason=row["reason"],
        current_net_demerit=net,
        threshold_alert_triggered=alert,
        alert_level=level,
    )


async def log_change(conn, actor, pid, action, before, after, *, request=None):
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """INSERT INTO merits_log
            (merits_point_id,modifier_uuid,action_type,old_points,new_points,modify_reason)
            VALUES (%s,%s,%s,%s,%s,%s)""",
            (
                pid,
                actor.uuid,
                action,
                before["points"] if before else None,
                after["points"] if after else None,
                "API " + action,
            ),
        )
    await audit_plan(
        conn,
        actor,
        "POINT_" + action,
        pid,
        request=request,
        target_type="MERIT",
        row=after or before,
        details={
            "before": {"type": before["type"], "points": before["points"]} if before else None,
            "after": {"type": after["type"], "points": after["points"]} if after else None,
        },
    )


def _authorize_point_grant_or_admin(actor) -> None:
    if actor.role not in {"teacher", "admin"}:
        raise AppException(ErrorCode.FORBIDDEN, "상벌점 부여는 교사 또는 관리자만 가능합니다.")
    if actor.role == "teacher" and actor.teachers_id is None:
        raise AppException(ErrorCode.FORBIDDEN)


async def _load_grant_rule_and_verify_teacher(conn, actor, year_id, payload):
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT rule_id,type,default_points,title,related_area FROM merit_rules
            WHERE year_id=%s AND rule_code=%s AND is_active=TRUE FOR SHARE""",
            (year_id, payload.rule_code),
        )
        rule = await cur.fetchone()
        if rule is None:
            raise AppException(ErrorCode.NOT_FOUND)
        validate_sign(rule["type"], rule["default_points"])
        if actor.role == "teacher":
            await cur.execute(
                "SELECT teachers_id FROM teachers WHERE teachers_id=%s AND COALESCE(is_deleted,FALSE)=FALSE FOR SHARE",
                (actor.teachers_id,),
            )
            if await cur.fetchone() is None:
                raise AppException(ErrorCode.FORBIDDEN)
        return rule


async def _insert_point_for_student(conn, actor, year_id, student_id, rule, payload, *, request=None):
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            "SELECT grade FROM student_academic_records WHERE student_id=%s AND year_id=%s FOR SHARE",
            (student_id, year_id),
        )
        grade = (await cur.fetchone())["grade"]
        if payload.related_area is not None and payload.related_area != rule["related_area"]:
            raise AppException(ErrorCode.VALIDATION_ERROR)
        await cur.execute(
            """INSERT INTO merits
            (student_id,teachers_id,year_id,grade,rule_id,type,points,reason,related_area,occurred_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (
                student_id,
                None if actor.role == "admin" else actor.teachers_id,
                year_id,
                grade,
                rule["rule_id"],
                "+" if rule["type"] == "MERIT" else "-",
                abs(rule["default_points"]),
                payload.reason,
                rule["related_area"],
                payload.occurred_at,
            ),
        )
        pid = int(cur.lastrowid)
    after = await point_row(conn, pid, lock=True)
    net, alert, level = await send_thresholds(conn, student_id, year_id)
    await log_change(conn, actor, pid, "CREATE", None, after, request=request)
    return point_view(after, name=rule["title"], teacher=actor.name, net=net, alert=alert, level=level)


async def create_point(conn, actor, payload, *, request=None):
    _authorize_point_grant_or_admin(actor)
    async with plan_transaction(conn):
        year = await _active_year(conn)
        if payload.occurred_at > kst_today():
            raise AppException(ErrorCode.VALIDATION_ERROR)
        semester_for(payload.occurred_at, year["year"])
        await lock_actor(conn, actor)
        await lock_eligible_target(
            conn, actor, payload.student_id, year["year_id"], disciplinary=False, request=request
        )
        await authorize_student_access(
            actor, payload.student_id, conn, year_id=year["year_id"], action="manage_points", request=request
        )
        rule = await _load_grant_rule_and_verify_teacher(conn, actor, year["year_id"], payload)
        return await _insert_point_for_student(
            conn, actor, year["year_id"], payload.student_id, rule, payload, request=request
        )


async def create_points_batch(conn, actor, payload, *, request=None):
    _authorize_point_grant_or_admin(actor)
    if (
        not payload.student_ids
        or len(payload.student_ids) > 100
        or len(set(payload.student_ids)) != len(payload.student_ids)
    ):
        raise AppException(ErrorCode.VALIDATION_ERROR)
    async with plan_transaction(conn):
        year = await _active_year(conn)
        if payload.occurred_at > kst_today():
            raise AppException(ErrorCode.VALIDATION_ERROR)
        semester_for(payload.occurred_at, year["year"])
        await lock_actor(conn, actor)
        ordered_ids = sorted(payload.student_ids)
        for sid in ordered_ids:
            await lock_eligible_target(conn, actor, sid, year["year_id"], disciplinary=False, request=request)
            await authorize_student_access(
                actor, sid, conn, year_id=year["year_id"], action="manage_points", request=request
            )
        rule = await _load_grant_rule_and_verify_teacher(conn, actor, year["year_id"], payload)
        if payload.related_area is not None and payload.related_area != rule["related_area"]:
            raise AppException(ErrorCode.VALIDATION_ERROR)
        items = [
            await _insert_point_for_student(conn, actor, year["year_id"], sid, rule, payload, request=request)
            for sid in ordered_ids
        ]
        return PointBatchView(total_count=len(items), success_count=len(items), items=items)


async def mutate_point(conn, actor, pid, *, payload=None, delete=False, request=None, authorizer=None):
    if actor.role not in {"teacher", "admin"}:
        raise AppException(ErrorCode.FORBIDDEN)
    visible = await point_row(conn, pid)
    if actor.role == "teacher" and (actor.teachers_id is None or actor.teachers_id != visible["teachers_id"]):
        raise AppException(ErrorCode.NOT_FOUND)
    await authorize_point_mutation(actor, visible, conn)
    async with plan_transaction(conn):
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                "SELECT year_id,year,status FROM academic_years WHERE year_id=%s FOR SHARE", (visible["year_id"],)
            )
            year = await cur.fetchone()
        if year is None or year["status"] not in {"ACTIVE", "GRACE_PERIOD"}:
            raise AppException(ErrorCode.INACTIVE_YEAR)
        await lock_actor(conn, actor)
        await lock_student_budget(conn, visible["student_id"])
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                """SELECT s.student_id FROM students s JOIN users u ON u.uuid=s.uuid
                WHERE s.student_id=%s AND COALESCE(s.is_deleted,FALSE)=FALSE
                AND (s.retention_until IS NULL OR s.retention_until>=DATE(UTC_TIMESTAMP() + INTERVAL 9 HOUR))
                AND u.is_deleted=FALSE AND u.role=0 FOR SHARE""",
                (visible["student_id"],),
            )
            if await cur.fetchone() is None:
                raise AppException(ErrorCode.NOT_FOUND)
        # 관리자 이관 판단에 쓰는 부여 교사/계정의 삭제 상태를 잠금 아래 재검증합니다.
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                """SELECT t.teachers_id,u.uuid FROM teachers t JOIN users u ON u.uuid=t.uuid
                WHERE t.teachers_id=%s FOR SHARE""",
                (visible["teachers_id"],),
            )
            await cur.fetchone()
        before = await point_row(conn, pid, lock=True)
        if authorizer is not None:
            await authorizer(before)
        else:
            await authorize_point_mutation(actor, before, conn)
        if (before["student_id"], before["year_id"], before["teachers_id"]) != (
            visible["student_id"],
            visible["year_id"],
            visible["teachers_id"],
        ):
            raise AppException(ErrorCode.CONFLICT)
        after = dict(before)
        async with conn.cursor(cursor=DictCursor) as cur:
            if delete:
                await cur.execute("UPDATE merits SET is_deleted=TRUE,deleted_at=NOW() WHERE merits_point_id=%s", (pid,))
            else:
                changes = payload.model_dump(exclude_unset=True)
                version = changes.pop("version")
                if version != before["version"]:
                    raise AppException(ErrorCode.OPTIMISTIC_LOCK_CONFLICT)
                signed = changes.get("points", abs(before["points"]) * (1 if before["type"] == "+" else -1))
                validate_sign("MERIT" if before["type"] == "+" else "DEMERIT", signed)
                occurred = changes.get("occurred_at", before["occurred_at"])
                if "points" in changes:
                    await cur.execute(
                        """SELECT type,default_points FROM merit_rules
                        WHERE rule_id=%s AND year_id=%s AND is_active=TRUE FOR SHARE""",
                        (before["rule_id"], before["year_id"]),
                    )
                    rule = await cur.fetchone()
                    kind = "MERIT" if before["type"] == "+" else "DEMERIT"
                    if rule is None or rule["type"] != kind or abs(signed) > abs(rule["default_points"]):
                        raise AppException(ErrorCode.VALIDATION_ERROR)
                if occurred > kst_today():
                    raise AppException(ErrorCode.VALIDATION_ERROR)
                semester_for(occurred, year["year"])
                after.update(points=abs(signed), reason=changes.get("reason", before["reason"]), occurred_at=occurred)
                await cur.execute(
                    """UPDATE merits SET points=%s,reason=%s,occurred_at=%s,version=version+1
                    WHERE merits_point_id=%s AND version=%s""",
                    (after["points"], after["reason"], after["occurred_at"], pid, version),
                )
                if cur.rowcount != 1:
                    raise AppException(ErrorCode.OPTIMISTIC_LOCK_CONFLICT)
                after["version"] = version + 1
        net, alert, level = await send_thresholds(conn, before["student_id"], before["year_id"])
        await log_change(
            conn, actor, pid, "DELETE" if delete else "UPDATE", before, None if delete else after, request=request
        )
        return PointDeleted(point_id=pid) if delete else point_view(after, net=net, alert=alert, level=level)
