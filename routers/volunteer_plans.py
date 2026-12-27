"""Part C 봉사 사전 계획서 HTTP/RBAC 계층."""

from contextlib import aclosing
from typing import Annotated, Any, Literal


from fastapi import APIRouter, Depends, Form, Path, Query, Request

from core.authorization import (
    Actor,
    authorize_student_access,
    require_student,
)
from core.circuit_breaker import StrictRedisWrapper
from core.database import get_db, get_redis
from core.pagination import PaginationParams, build_page_metadata
from routers.volunteer_guard import PlanGuardRoute
from schemas.common import SrFormat
from schemas.volunteer_plans import (
    PlanCreate,
    PlanDeleted,
    PlanList,
    PlanReview,
    PlanStatus,
    PlanUpdate,
    PlanView,
)
from services import volunteer_plans as service
from services.volunteer_auth import get_plan_actor, require_roles
from services.volunteer_db import PlanDatabase, get_plan_database

volunteer_plans_router = APIRouter(
    prefix="/volunteer/plans", tags=["Part C - Volunteer & Points"], route_class=PlanGuardRoute
)


async def guarded_db(request: Request):
    conn = getattr(request.state, "volunteer_connection", None)
    if conn is not None:
        yield conn
        return
    dependency = request.app.dependency_overrides.get(get_db, get_db)
    async with aclosing(dependency()) as stream:
        yield await anext(stream)


Db = Annotated[Any, Depends(guarded_db)]
Redis = Annotated[StrictRedisWrapper, Depends(get_redis)]
PlanId = Annotated[int, Path(ge=1, le=2147483647)]


async def require_plan_submitter(actor: Annotated[Actor, Depends(get_plan_actor)]) -> Actor:
    return await require_student(actor=actor)


def _authorizer(conn: Any, actor: Actor, request: Request):
    async def check(student_id: int, year_id: int) -> int:
        return await authorize_student_access(
            actor.model_copy(update={"year_id": None}),
            student_id,
            conn,
            year_id=year_id,
            request=request,
        )

    return check


@volunteer_plans_router.post("", status_code=201, response_model=SrFormat[PlanView])
async def create_plan(
    request: Request,
    actor: Annotated[Actor, Depends(require_plan_submitter)],
    database: Annotated[PlanDatabase, Depends(get_plan_database)],
    redis: Redis,
    payload: Annotated[PlanCreate, Form(media_type="multipart/form-data")],
) -> SrFormat[PlanView]:
    data = await service.create_plan(database, actor, payload, redis, request=request)
    return SrFormat[PlanView].ok(data=data, status_code=201, message="봉사활동 사전 계획서가 제출되었습니다.")


@volunteer_plans_router.get("", response_model=SrFormat[PlanList])
async def list_plans(
    request: Request,
    actor: Annotated[Actor, Depends(require_roles("student", "teacher", "admin"))],
    conn: Db,
    redis: Redis,
    student_id: Annotated[int | None, Query(ge=1, le=2147483647)] = None,
    status: Annotated[PlanStatus | None, Query()] = None,
    year: Annotated[int | None, Query(ge=1900, le=9998)] = None,
    scope: Annotated[Literal["mine", "all"], Query()] = "mine",
    page: Annotated[int, Query(ge=1, le=10000)] = 1,
    size: Annotated[int, Query(ge=1, le=100)] = 20,
) -> SrFormat[PlanList]:
    paging = PaginationParams(page=page, size=size)
    data = await service.list_plans(
        conn, actor, paging, student_id=student_id, status=status, year=year, scope=scope, request=request
    )
    return SrFormat[PlanList].ok(data=data, metadata=build_page_metadata(page, size, data.total))


@volunteer_plans_router.get("/{plan_id}", response_model=SrFormat[PlanView])
async def get_plan(
    request: Request,
    plan_id: PlanId,
    actor: Annotated[Actor, Depends(require_roles("student", "teacher", "admin"))],
    conn: Db,
    redis: Redis,
) -> SrFormat[PlanView]:
    return SrFormat[PlanView].ok(
        data=await service.get_plan(conn, actor, plan_id, authorizer=_authorizer(conn, actor, request), request=request)
    )


@volunteer_plans_router.patch("/{plan_id}", response_model=SrFormat[PlanView])
async def update_plan(
    request: Request,
    plan_id: PlanId,
    payload: PlanUpdate,
    actor: Annotated[Actor, Depends(require_roles("student"))],
    conn: Db,
    redis: Redis,
) -> SrFormat[PlanView]:
    data = await service.mutate_plan(
        conn,
        actor,
        plan_id,
        version=payload.version,
        update=payload,
        authorizer=_authorizer(conn, actor, request),
        request=request,
    )
    return SrFormat[PlanView].ok(data=data, message="사전 계획서가 수정되었습니다.")


@volunteer_plans_router.delete("/{plan_id}", response_model=SrFormat[PlanDeleted])
async def delete_plan(
    request: Request,
    plan_id: PlanId,
    actor: Annotated[Actor, Depends(require_roles("student", "admin"))],
    conn: Db,
    redis: Redis,
    version: Annotated[int, Query(ge=1, le=2147483647)],
) -> SrFormat[PlanDeleted]:
    data = await service.mutate_plan(
        conn,
        actor,
        plan_id,
        version=version,
        delete=True,
        authorizer=_authorizer(conn, actor, request),
        request=request,
    )
    return SrFormat[PlanDeleted].ok(data=data, message="사전 계획서가 취소/삭제되었습니다.")


@volunteer_plans_router.patch("/{plan_id}/review", response_model=SrFormat[PlanView])
async def review_plan(
    request: Request,
    plan_id: PlanId,
    payload: PlanReview,
    actor: Annotated[Actor, Depends(require_roles("teacher", "admin"))],
    conn: Db,
    redis: Redis,
) -> SrFormat[PlanView]:
    data = await service.mutate_plan(
        conn,
        actor,
        plan_id,
        version=payload.version,
        review=payload,
        authorizer=_authorizer(conn, actor, request),
        request=request,
    )
    return SrFormat[PlanView].ok(data=data, message="봉사 사전 계획서가 심사되었습니다.")
