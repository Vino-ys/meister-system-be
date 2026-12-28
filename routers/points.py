"""PNT-01/A/B/C, 02~05, 07. 정적 패널 경로를 ID 경로보다 먼저 등록합니다."""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BeforeValidator

from core.authorization import Actor, authorize_point_mutation
from core.pagination import PaginationParams, build_page_metadata
from routers.volunteer_guard import PlanGuardRoute
from routers.volunteer_plans import Db, PlanId, Redis
from schemas.common import SrFormat
from schemas.points import (
    PointBatchCreate,
    PointBatchView,
    PointCreate,
    PointDeleted,
    PointPage,
    PointUpdate,
    PointView,
    RuleCreate,
    RuleUpdate,
    RuleView,
    ThresholdStudent,
)
from services import merit_rules, point_queries, points
from services.volunteer_auth import require_roles

points_router = APIRouter(tags=["Part C - Volunteer & Points"], route_class=PlanGuardRoute)
Year = Annotated[int | None, Query(ge=2000, le=2199)]
Kind = Annotated[Literal["MERIT", "DEMERIT"] | None, Query()]


@points_router.get("/merit/rules", response_model=SrFormat[list[RuleView]])
async def rules(
    request: Request,
    actor: Annotated[Actor, Depends(require_roles("student", "teacher", "admin"))],
    conn: Db,
    redis: Redis,
    type: Kind = None,
    is_active: bool = True,
    year: Year = None,
):
    return SrFormat[list[RuleView]].ok(
        data=await merit_rules.list_rules(conn, actor, year=year, kind=type, is_active=is_active, request=request)
    )


@points_router.post("/merit/rules", status_code=201, response_model=SrFormat[RuleView])
async def create_rule(
    request: Request,
    payload: RuleCreate,
    actor: Annotated[Actor, Depends(require_roles("admin"))],
    conn: Db,
    redis: Redis,
):
    return SrFormat[RuleView].ok(
        data=await merit_rules.mutate_rule(conn, actor, payload=payload, request=request), status_code=201
    )


@points_router.put("/merit/rules/{rule_id}", response_model=SrFormat[RuleView])
async def update_rule(
    request: Request,
    rule_id: PlanId,
    payload: RuleUpdate,
    actor: Annotated[Actor, Depends(require_roles("admin"))],
    conn: Db,
    redis: Redis,
):
    return SrFormat[RuleView].ok(
        data=await merit_rules.mutate_rule(conn, actor, rule_id=rule_id, payload=payload, request=request)
    )


@points_router.delete("/merit/rules/{rule_id}", response_model=SrFormat[RuleView])
async def delete_rule(
    request: Request, rule_id: PlanId, actor: Annotated[Actor, Depends(require_roles("admin"))], conn: Db, redis: Redis
):
    return SrFormat[RuleView].ok(
        data=await merit_rules.mutate_rule(conn, actor, rule_id=rule_id, delete=True, request=request)
    )


@points_router.post("/points", status_code=201, response_model=SrFormat[PointView])
async def create_point(
    request: Request,
    payload: PointCreate,
    actor: Annotated[Actor, Depends(require_roles("teacher", "admin"))],
    conn: Db,
    redis: Redis,
):
    return SrFormat[PointView].ok(
        data=await points.create_point(conn, actor, payload, request=request), status_code=201
    )


@points_router.post("/points/batch", status_code=201, response_model=SrFormat[PointBatchView])
async def create_points_batch(
    request: Request,
    payload: PointBatchCreate,
    actor: Annotated[Actor, Depends(require_roles("teacher", "admin"))],
    conn: Db,
    redis: Redis,
):
    return SrFormat[PointBatchView].ok(
        data=await points.create_points_batch(conn, actor, payload, request=request), status_code=201
    )


@points_router.get("/points", response_model=SrFormat[PointPage])
async def list_points(
    request: Request,
    actor: Annotated[Actor, Depends(require_roles("student", "teacher", "admin"))],
    conn: Db,
    redis: Redis,
    paging: Annotated[PaginationParams, Depends()],
    student_id: Annotated[int | None, Query(gt=0, le=2147483647)] = None,
    type: Kind = None,
    year: Year = None,
    grade: Annotated[int | None, Query(ge=1, le=3)] = None,
    class_no: Annotated[int | None, Query(ge=1, le=99)] = None,
):
    data = await point_queries.list_points(
        conn, actor, paging, student_id=student_id, kind=type, year=year, grade=grade, class_no=class_no, request=request
    )
    return SrFormat[PointPage].ok(data=data, metadata=build_page_metadata(paging.page, paging.size, data.total))


@points_router.get("/points/notifications/threshold", response_model=SrFormat[list[ThresholdStudent]])
async def thresholds(
    request: Request,
    actor: Annotated[Actor, Depends(require_roles("teacher", "admin"))],
    conn: Db,
    redis: Redis,
    paging: Annotated[PaginationParams, Depends()],
    level: Annotated[Literal[10, 20], BeforeValidator(int)] = 10,
    grade: Annotated[int | None, Query(ge=1, le=3)] = None,
    class_no: Annotated[int | None, Query(ge=1, le=99)] = None,
    year: Year = None,
):
    return SrFormat[list[ThresholdStudent]].ok(
        data=await point_queries.threshold_panel(
            conn, actor, paging, level=level, grade=grade, class_no=class_no, year=year, request=request
        )
    )


@points_router.patch("/points/{point_id}", response_model=SrFormat[PointView])
async def update_point(
    request: Request,
    point_id: PlanId,
    payload: PointUpdate,
    actor: Annotated[Actor, Depends(require_roles("teacher", "admin"))],
    conn: Db,
    redis: Redis,
):
    async def authorize(row):
        await authorize_point_mutation(actor, row, conn)

    return SrFormat[PointView].ok(
        data=await points.mutate_point(conn, actor, point_id, payload=payload, request=request, authorizer=authorize)
    )


@points_router.delete("/points/{point_id}", response_model=SrFormat[PointDeleted])
async def delete_point(
    request: Request,
    point_id: PlanId,
    actor: Annotated[Actor, Depends(require_roles("teacher", "admin"))],
    conn: Db,
    redis: Redis,
):
    async def authorize(row):
        await authorize_point_mutation(actor, row, conn)

    return SrFormat[PointDeleted].ok(
        data=await points.mutate_point(conn, actor, point_id, delete=True, request=request, authorizer=authorize)
    )
