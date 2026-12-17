"""NOTI-01/03/04. NOTI-02는 기존 Part A /notifications/unread-count를 재사용합니다."""

from typing import Annotated

from fastapi import APIRouter, Depends, Path, Query, Request

from core.authorization import Actor
from core.pagination import PaginationParams, build_page_metadata
from routers.volunteer_guard import PlanGuardRoute
from routers.volunteer_plans import Db, Redis
from schemas.common import SrFormat
from schemas.notifications import Category, NotificationPage, NotificationsRead, NotificationView
from services import notifications as service
from services.volunteer_auth import require_roles

notifications_router = APIRouter(prefix="/notifications", tags=["Part C - Notifications"], route_class=PlanGuardRoute)


@notifications_router.get("", response_model=SrFormat[NotificationPage])
async def list_notifications(
    request: Request,
    actor: Annotated[Actor, Depends(require_roles("student", "teacher", "admin"))],
    conn: Db,
    redis: Redis,
    page: Annotated[int, Query(ge=1, le=10000)] = 1,
    size: Annotated[int, Query(ge=1, le=100)] = 20,
    unread_only: bool = False,
    category: Category | None = None,
):
    data = await service.list_notifications(
        conn, actor, PaginationParams(page=page, size=size), unread_only=unread_only, category=category, request=request
    )
    return SrFormat[NotificationPage].ok(data=data, metadata=build_page_metadata(page, size, data.total))


@notifications_router.patch("/read-all", response_model=SrFormat[NotificationsRead])
async def mark_all(
    request: Request,
    actor: Annotated[Actor, Depends(require_roles("student", "teacher", "admin"))],
    conn: Db,
    redis: Redis,
):
    return SrFormat[NotificationsRead].ok(data=await service.mark_all(conn, actor, request=request))


@notifications_router.patch("/{notification_id}/read", response_model=SrFormat[NotificationView])
async def mark_one(
    request: Request,
    notification_id: Annotated[int, Path(ge=1, le=9223372036854775807)],
    actor: Annotated[Actor, Depends(require_roles("student", "teacher", "admin"))],
    conn: Db,
    redis: Redis,
):
    return SrFormat[NotificationView].ok(
        data=await service.mark_notification(conn, actor, notification_id, request=request)
    )
