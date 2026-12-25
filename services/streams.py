import asyncio
import json
import time
from uuid import uuid4

from asyncmy.cursors import DictCursor
from asyncmy.errors import MySQLError
from fastapi.responses import StreamingResponse

from core.exceptions import AppException, ErrorCode
from services.accounts import as_kst
from services.partd_dates import kst_today
from services.partd_sessions import alive
from services.tasks import RELEASE, status
from services.volunteer_db import plan_database


def event(name, payload, id_=None):
    prefix = f"id: {id_}\n" if id_ is not None else ""
    return f"{prefix}event: {name}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"


# Bound concurrent EventSource connections independently of the reconnect rate limit.
class LimitedStream(StreamingResponse):
    def __init__(self, events, actor, redis):
        super().__init__(
            events, media_type="text/event-stream", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"}
        )
        self.redis = redis
        self.owner = actor.uuid

    async def __call__(self, scope, receive, send):
        lease = str(uuid4())
        for index in range(4):
            key = f"partd:sse:{self.owner}:{index}"
            if await self.redis.set(key, lease, nx=True, ex=630):
                break
        else:
            raise AppException(ErrorCode.RATE_LIMIT_EXCEEDED)
        try:
            await super().__call__(scope, receive, send)
        finally:
            await self.redis.eval(RELEASE, 1, key, lease)


async def progress_events(request, actor, redis, row):
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline and not await request.is_disconnected() and await alive(actor, redis, request):
        task_id = row["task_id"]
        yield event(
            "progress",
            {
                "task_id": task_id,
                "progress": row["progress_pct"],
                "processed": row["processed_items"],
                "total": row["total_items"],
            },
        )
        if row["status"] in ("COMPLETED", "FAILED"):
            yield event("complete", {"task_id": task_id, "status": row["status"], "error_count": row["error_count"]})
            return
        await asyncio.sleep(2)
        row = await status(actor, redis, task_id)


async def notifications(actor, after, *, unread_only=None):
    if unread_only is None:
        unread_only = after is None
    try:
        async with plan_database() as conn, conn.cursor(cursor=DictCursor) as cur:
            # Most polls are empty or contain only plain notifications. Resolve alert scope only when needed.
            params = (actor.uuid, after or 0, unread_only, actor.role_code)
            await cur.execute(
                """SELECT n.notification_id id,n.category type,n.title,n.message,n.created_at,
                NULL AS alert_points,n.target_id
                FROM notifications n JOIN users u ON u.uuid=n.recipient_uuid
                WHERE n.recipient_uuid=%s AND n.notification_id>%s AND (%s=FALSE OR n.is_read=FALSE)
                  AND u.role=%s AND u.is_deleted=FALSE AND u.must_change_password=FALSE
                ORDER BY n.notification_id LIMIT 100""",
                params,
            )
            candidates = await cur.fetchall()
            if not any(row["type"] == "DEMERIT_ALERT" for row in candidates):
                return candidates
            await cur.execute(
                """SELECT n.notification_id id,n.category type,n.title,n.message,n.created_at,
                m.threshold_points AS alert_points,n.target_id
                FROM notifications n JOIN users u ON u.uuid=n.recipient_uuid
                LEFT JOIN merit_alert_thresholds m ON n.category='DEMERIT_ALERT'
                  AND n.target_type='MERIT_THRESHOLD' AND n.target_id REGEXP '^[0-9]+:[0-9]+:[0-9]+$'
                  AND CAST(SUBSTRING_INDEX(n.target_id,':',-1) AS UNSIGNED)=m.threshold_id
                  AND CAST(SUBSTRING_INDEX(SUBSTRING_INDEX(n.target_id,':',2),':',-1) AS UNSIGNED)=m.year_id
                WHERE n.recipient_uuid=%s AND n.notification_id>%s AND (%s=FALSE OR n.is_read=FALSE)
                  AND u.role=%s AND u.is_deleted=FALSE AND u.must_change_password=FALSE
                  AND (n.category<>'DEMERIT_ALERT' OR EXISTS (
                    SELECT 1 FROM teachers t
                    JOIN student_academic_records r ON r.year_id=m.year_id
                      AND r.student_id=CAST(SUBSTRING_INDEX(n.target_id,':',1) AS UNSIGNED)
                    JOIN students s ON s.student_id=r.student_id AND COALESCE(s.is_deleted,0)=0
                      AND (s.retention_until IS NULL OR s.retention_until>=%s)
                    WHERE u.role=1 AND t.uuid=u.uuid AND COALESCE(t.is_deleted,0)=0 AND (
                        EXISTS (SELECT 1 FROM teacher_yearly_assignments a
                            WHERE a.teacher_id=t.teachers_id AND a.is_active=TRUE AND a.year_id=r.year_id
                              AND a.position IN ('정담임','부담임') AND a.grade=r.grade AND a.class=r.class)
                        OR EXISTS (SELECT 1 FROM teacher_delegated_permissions dp WHERE dp.teacher_id=t.teachers_id
                            AND dp.permission_code='DEMERIT_ALERT_RECEIVER'))))
                ORDER BY n.notification_id LIMIT 100""",
                (*params, kst_today()),
            )
            rows = await cur.fetchall()
    except MySQLError as exc:
        raise AppException(ErrorCode.SERVICE_UNAVAILABLE) from exc
    return rows


async def notification_events(request, actor, redis, after, rows):
    unread_only = after is None
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline and not await request.is_disconnected() and await alive(actor, redis, request):
        if not rows:
            yield ": heartbeat\n\n"
        for row in rows:
            after = row["id"]
            row["created_at"] = as_kst(row["created_at"])
            level = row.pop("alert_points")
            target = row.pop("target_id")
            alert = row["type"] == "DEMERIT_ALERT"
            if alert and level is not None:
                row.update(type="DEMERIT_THRESHOLD", level=float(level), student_id=int(target.split(":")[0]))
            yield event("demerit_alert" if alert else "notification", row, after)
        await asyncio.sleep(3)
        rows = await notifications(actor, after, unread_only=unread_only)
