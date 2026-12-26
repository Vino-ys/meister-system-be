"""알림 수신자 격리·페이지 제한·읽음 트랜잭션/감사."""

from typing import Any

from asyncmy.cursors import DictCursor
from fastapi import Request

from core.authorization import Actor
from core.exceptions import AppException, ErrorCode
from core.pagination import PaginationParams
from schemas.notifications import NotificationPage, NotificationsRead, NotificationView
from services.partd_dates import kst_today
from services.volunteer_access import lock_actor
from services.volunteer_audit import audit_plan
from services.volunteer_db import plan_transaction


async def audit(conn, actor, action, *, request=None, target_id=None, details=None):
    await audit_plan(conn, actor, action, target_id, request=request, details=details, target_type="NOTIFICATION")


async def visible_notifications(cur, actor, paging, *, unread_only=False, category=None, notification_id=None):
    await cur.execute(
        """WITH visible AS (
            SELECT n.notification_id,n.category,n.title,n.message,n.target_type,n.target_id,
                   n.is_read,n.created_at,n.read_at
            FROM notifications n
            JOIN users u ON u.uuid=n.recipient_uuid
            WHERE n.recipient_uuid=%s AND u.role=%s AND u.is_deleted=FALSE AND u.must_change_password=FALSE
              AND (%s=FALSE OR n.is_read=FALSE) AND (%s IS NULL OR n.category=%s)
              AND (%s IS NULL OR n.notification_id=%s)
              AND (n.category<>'DEMERIT_ALERT' OR EXISTS (
                SELECT 1 FROM teachers t
                JOIN merit_alert_thresholds m
                  ON n.target_type='MERIT_THRESHOLD' AND n.target_id REGEXP '^[0-9]+:[0-9]+:[0-9]+$'
                  AND CAST(SUBSTRING_INDEX(n.target_id,':',-1) AS UNSIGNED)=m.threshold_id
                  AND CAST(SUBSTRING_INDEX(SUBSTRING_INDEX(n.target_id,':',2),':',-1) AS UNSIGNED)=m.year_id
                JOIN student_academic_records r ON r.year_id=m.year_id
                  AND r.student_id=CAST(SUBSTRING_INDEX(n.target_id,':',1) AS UNSIGNED)
                JOIN students s ON s.student_id=r.student_id AND COALESCE(s.is_deleted,FALSE)=FALSE
                  AND (s.retention_until IS NULL OR s.retention_until>=%s)
                WHERE u.role=1 AND t.uuid=u.uuid AND COALESCE(t.is_deleted,FALSE)=FALSE AND (
                    EXISTS (SELECT 1 FROM teacher_yearly_assignments a
                        WHERE a.teacher_id=t.teachers_id AND a.is_active=TRUE AND a.year_id=r.year_id
                          AND a.position IN ('정담임','부담임') AND a.grade=r.grade AND a.class=r.class)
                    OR EXISTS (SELECT 1 FROM teacher_delegated_permissions dp
                        WHERE dp.teacher_id=t.teachers_id AND dp.permission_code='DEMERIT_ALERT_RECEIVER')
                )
              ))
        ), page AS (
            SELECT notification_id,category,title,message,target_type,target_id,is_read,created_at,read_at
            FROM visible ORDER BY notification_id DESC LIMIT %s OFFSET %s
        )
        SELECT totals.total,p.notification_id,p.category,p.title,p.message,p.target_type,
               p.target_id,p.is_read,p.created_at,p.read_at
        FROM (SELECT COUNT(*) AS total FROM visible) totals
        LEFT JOIN page p ON TRUE ORDER BY p.notification_id DESC""",
        (
            actor.uuid,
            actor.role_code,
            unread_only,
            category,
            category,
            notification_id,
            notification_id,
            kst_today(),
            paging.size,
            paging.offset,
        ),
    )
    rows = await cur.fetchall()
    total = int(rows[0]["total"])
    return total, [
        {key: value for key, value in row.items() if key != "total"}
        for row in rows
        if row["notification_id"] is not None
    ]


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
            total, rows = await visible_notifications(cur, actor, paging, unread_only=unread_only, category=category)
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
                "SELECT notification_id FROM notifications WHERE notification_id=%s AND recipient_uuid=%s FOR UPDATE",
                (notification_id, actor.uuid),
            )
            row = await cur.fetchone()
            if row is None:
                raise AppException(ErrorCode.NOT_FOUND)
            paging = PaginationParams(size=1)
            _, visible = await visible_notifications(cur, actor, paging, notification_id=notification_id)
            if not visible:
                raise AppException(ErrorCode.NOT_FOUND)
            await cur.execute(
                """UPDATE notifications SET is_read=TRUE,read_at=COALESCE(read_at,NOW())
                   WHERE notification_id=%s AND recipient_uuid=%s""",
                (notification_id, actor.uuid),
            )
            _, visible = await visible_notifications(cur, actor, paging, notification_id=notification_id)
            if not visible:
                raise AppException(ErrorCode.NOT_FOUND)
        await audit(conn, actor, "NOTIFICATION_READ", request=request, target_id=notification_id)
        return NotificationView.model_validate(visible[0])


async def mark_all(conn: Any, actor: Actor, *, request: Request | None = None) -> NotificationsRead:
    async with plan_transaction(conn):
        await lock_actor(conn, actor)
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                """UPDATE notifications n JOIN users u ON u.uuid=n.recipient_uuid
                   SET n.is_read=TRUE,n.read_at=COALESCE(n.read_at,NOW())
                   WHERE n.recipient_uuid=%s AND n.is_read=FALSE
                   AND u.role=%s AND u.is_deleted=FALSE AND u.must_change_password=FALSE
                   AND (n.category<>'DEMERIT_ALERT' OR EXISTS (
                SELECT 1 FROM teachers t
                JOIN merit_alert_thresholds m
                  ON n.target_type='MERIT_THRESHOLD' AND n.target_id REGEXP '^[0-9]+:[0-9]+:[0-9]+$'
                  AND CAST(SUBSTRING_INDEX(n.target_id,':',-1) AS UNSIGNED)=m.threshold_id
                  AND CAST(SUBSTRING_INDEX(SUBSTRING_INDEX(n.target_id,':',2),':',-1) AS UNSIGNED)=m.year_id
                JOIN student_academic_records r ON r.year_id=m.year_id
                  AND r.student_id=CAST(SUBSTRING_INDEX(n.target_id,':',1) AS UNSIGNED)
                JOIN students s ON s.student_id=r.student_id AND COALESCE(s.is_deleted,FALSE)=FALSE
                  AND (s.retention_until IS NULL OR s.retention_until>=%s)
                WHERE u.role=1 AND t.uuid=u.uuid AND COALESCE(t.is_deleted,FALSE)=FALSE AND (
                    EXISTS (SELECT 1 FROM teacher_yearly_assignments a
                        WHERE a.teacher_id=t.teachers_id AND a.is_active=TRUE AND a.year_id=r.year_id
                          AND a.position IN ('정담임','부담임') AND a.grade=r.grade AND a.class=r.class)
                    OR EXISTS (SELECT 1 FROM teacher_delegated_permissions dp
                        WHERE dp.teacher_id=t.teachers_id AND dp.permission_code='DEMERIT_ALERT_RECEIVER')
                )
              ))""",
                (actor.uuid, actor.role_code, kst_today()),
            )
            count = cur.rowcount
        await audit(conn, actor, "NOTIFICATION_READ_ALL", request=request, details={"updated_count": count})
        return NotificationsRead(updated_count=count)
