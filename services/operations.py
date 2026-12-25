"""Short-lived, audited database operations shared by the administration endpoints."""

from contextlib import asynccontextmanager
from typing import Any

from asyncmy.cursors import DictCursor
from asyncmy.errors import MySQLError
from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials

from core.audit import AuditAction, record_audit_log
from core.authorization import Actor, _require_access_credentials, get_current_user, require_roles
from core.database import get_redis
from core.exceptions import AppException, ErrorCode
from core.security import check_rate_limit
from services.operation_logs import protect_request_logs
from services.volunteer_access import lock_actor
from services.volunteer_db import plan_database, plan_transaction

protect_request_logs()


async def get_current_operator(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(_require_access_credentials),
    redis: Any = Depends(get_redis),
) -> Actor:
    async with plan_database() as conn:
        return await get_current_user(request=request, credentials=credentials, conn=conn, redis=redis)


def require_operator(*roles):
    check = require_roles(*roles)

    async def authorized(actor: Actor = Depends(get_current_operator)) -> Actor:
        return await check(actor=actor)

    return authorized


require_manager = require_operator("admin")
require_school_staff = require_operator("admin", "teacher")
require_pupil = require_operator("student")
require_educator = require_operator("teacher")


async def throttle(request: Request, actor: Actor, redis, limit=10):
    route = request.scope["route"].name
    await check_rate_limit(redis, f"rl:{route}:{actor.uuid}", limit=limit, window_seconds=60)


@asynccontextmanager
async def operation(actor, ip, action, kind, target=None, details=None):
    try:
        async with plan_database() as conn, plan_transaction(conn), conn.cursor(cursor=DictCursor) as cur:
            # The request may have spent time outside a DB session parsing a roster or waiting on an API.
            # Job completion must still be recorded if the initiating account was disabled.
            if action == "AI_CHAT_SAVE":
                # Serialize history retention per account, including concurrent new conversations.
                await cur.execute("SELECT uuid FROM users WHERE uuid=%s FOR UPDATE", (actor.uuid,))
                await cur.fetchone()
            if action not in {"TASK_SUCCESS", "TASK_FAILED"}:
                await lock_actor(conn, actor)
            if actor.role == "teacher" and action in {"AI_TEACHER_CHAT", "AI_CHAT_SAVE", "AI_RECOMMEND"}:
                await verify_assignment(cur, actor)
            yield conn, cur
            await record_audit_log(
                conn,
                actor=actor,
                action_type=action,
                target_type=kind,
                target_id=target,
                ip_address=ip,
                details=details,
                raise_on_error=True,
            )
    except AppException as exc:
        if exc.error_code == ErrorCode.FORBIDDEN_CLASS_ACCESS:
            async with plan_database() as log_conn, plan_transaction(log_conn):
                await record_audit_log(
                    log_conn,
                    actor=actor,
                    action_type=AuditAction.CLASS_SCOPE_VIOLATION.value,
                    target_type=kind,
                    target_id=target,
                    details={"operation": action},
                    ip_address=ip,
                    raise_on_error=True,
                )
        raise
    except MySQLError as exc:
        if exc.args and exc.args[0] == 1062:
            raise AppException(ErrorCode.CONFLICT) from exc
        raise AppException(ErrorCode.SERVICE_UNAVAILABLE) from exc


async def verify_assignment(cur, actor, *, export_year_id=None):
    """Lock the requested homeroom for exports. AI requires the original, still-current assignment."""
    year_id = actor.year_id if export_year_id is None else export_year_id
    await cur.execute(
        """SELECT a.year_id,a.grade,a.class AS class_no,a.position,y.status
        FROM teacher_yearly_assignments a JOIN academic_years y ON y.year_id=a.year_id
        JOIN teachers t ON t.teachers_id=a.teacher_id AND COALESCE(t.is_deleted,0)=0
        WHERE t.uuid=%s AND a.teacher_id=%s AND a.year_id=%s AND a.is_active=TRUE
          AND a.position IN ('정담임','부담임') AND a.grade IS NOT NULL AND a.class IS NOT NULL FOR SHARE""",
        (actor.uuid, actor.teachers_id, year_id),
    )
    assignment = await cur.fetchone()
    if not assignment:
        raise AppException(ErrorCode.FORBIDDEN_CLASS_ACCESS)
    status = assignment.pop("status")
    if export_year_id is None and (
        status != "ACTIVE" or assignment["grade"] != actor.grade or assignment["class_no"] != actor.class_no
    ):
        raise AppException(ErrorCode.FORBIDDEN_CLASS_ACCESS)
    return actor.model_copy(update=assignment)


async def school_year(cur, year=None, *, write=False):
    if write:
        await cur.execute("SELECT year_id,year,status FROM academic_years WHERE year=%s FOR UPDATE", (year,))
    elif year is None:
        await cur.execute("SELECT year_id,year,status FROM academic_years WHERE status='ACTIVE'")
    else:
        await cur.execute("SELECT year_id,year,status FROM academic_years WHERE year=%s", (year,))
    row = await cur.fetchone()
    if not row:
        raise AppException(ErrorCode.NOT_FOUND, "학년도를 찾을 수 없습니다.")
    if write and row["status"] != "ACTIVE":
        raise AppException(ErrorCode.INACTIVE_YEAR)
    return row
