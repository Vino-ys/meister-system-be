"""알림 수신자 격리·페이지 제한·읽음 트랜잭션/감사."""

from typing import Any

from asyncmy.cursors import DictCursor
from fastapi import Request

from core.authorization import Actor
from core.exceptions import AppException, ErrorCode
from core.pagination import PaginationParams
from schemas.notifications import NotificationPage, NotificationsRead, NotificationView
from services.volunteer_access import lock_actor
from services.volunteer_audit import audit_plan
from services.volunteer_db import plan_transaction


async def audit(conn, actor, action, *, request=None, target_id=None, details=None):
    await audit_plan(conn, actor, action, target_id, request=request, details=details, target_type="NOTIFICATION")


async def list_notifications(
    conn: Any,
    actor: Actor,
    paging: PaginationParams,
    *,
    unread_only: bool = False,
    category: str | None = None,
    request: Request | None = None,
) -> NotificationPage:
    async with plan_transaction(conn):
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                """SELECT COUNT(*) AS total FROM notifications WHERE recipient_uuid=%s
                   AND (%s=FALSE OR is_read=FALSE) AND (%s IS NULL OR category=%s)""",
                (actor.uuid, unread_only, category, category),
            )
            total = int((await cur.fetchone())["total"])
            await cur.execute(
                """SELECT notification_id,category,title,message,target_type,target_id,is_read,created_at,read_at
                   FROM notifications WHERE recipient_uuid=%s AND (%s=FALSE OR is_read=FALSE)
                   AND (%s IS NULL OR category=%s) ORDER BY notification_id DESC LIMIT %s OFFSET %s""",
                (actor.uuid, unread_only, category, category, paging.size, paging.offset),
            )
            rows = await cur.fetchall()
        await audit(
            conn,
            actor,
            "NOTIFICATION_LIST",
            request=request,
            details={"page": paging.page, "size": paging.size, "count": len(rows)},
        )
        return NotificationPage(total=total, items=[NotificationView.model_validate(r) for r in rows])


async def mark_notification(
    conn: Any, actor: Actor, notification_id: int, *, request: Request | None = None
) -> NotificationView:
    async with plan_transaction(conn):
        await lock_actor(conn, actor)
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                """SELECT notification_id,category,title,message,target_type,target_id,is_read,created_at,read_at
                   FROM notifications WHERE notification_id=%s AND recipient_uuid=%s FOR UPDATE""",
                (notification_id, actor.uuid),
            )
            row = await cur.fetchone()
            if row is None:
                raise AppException(ErrorCode.NOT_FOUND)
            await cur.execute(
                """UPDATE notifications SET is_read=TRUE,read_at=COALESCE(read_at,NOW())
                   WHERE notification_id=%s AND recipient_uuid=%s""",
                (notification_id, actor.uuid),
            )
            await cur.execute(
                """SELECT notification_id,category,title,message,target_type,target_id,is_read,created_at,read_at
                   FROM notifications WHERE notification_id=%s AND recipient_uuid=%s""",
                (notification_id, actor.uuid),
            )
            after = await cur.fetchone()
        await audit(conn, actor, "NOTIFICATION_READ", request=request, target_id=notification_id)
        return NotificationView.model_validate(after)


async def mark_all(conn: Any, actor: Actor, *, request: Request | None = None) -> NotificationsRead:
    async with plan_transaction(conn):
        await lock_actor(conn, actor)
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                """UPDATE notifications SET is_read=TRUE,read_at=COALESCE(read_at,NOW())
                   WHERE recipient_uuid=%s AND is_read=FALSE""",
                (actor.uuid,),
            )
            count = cur.rowcount
        await audit(conn, actor, "NOTIFICATION_READ_ALL", request=request, details={"updated_count": count})
        return NotificationsRead(updated_count=count)
