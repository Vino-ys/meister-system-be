"""VOL-18~20/22~23 통계 및 기준 설정."""

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request

from core.authorization import Actor, authorize_student_access
from core.pagination import PaginationParams
from routers.volunteer_guard import PlanGuardRoute
from routers.volunteer_plans import Db, PlanId, Redis
from schemas.common import SrFormat
from schemas.volunteer_statistics import CriteriaUpdate, CriteriaView, SummaryPage, VolunteerStats
from services import volunteer_criteria, volunteer_statistics
from services.volunteer_auth import require_roles

volunteer_statistics_router = APIRouter(
    prefix="/volunteer", tags=["Part C - Volunteer & Points"], route_class=PlanGuardRoute
)
Year = Annotated[int | None, Query(ge=2000, le=2199)]


@volunteer_statistics_router.get("/stats/me", response_model=SrFormat[VolunteerStats])
async def my_stats(
    request: Request, actor: Annotated[Actor, Depends(require_roles("student"))], conn: Db, redis: Redis
):
    return SrFormat[VolunteerStats].ok(
        data=await volunteer_statistics.student_stats(conn, actor, actor.student_id, request=request)
    )


@volunteer_statistics_router.get("/stats/students/{student_id}", response_model=SrFormat[VolunteerStats])
async def student_stats(
    request: Request,
    student_id: PlanId,
    actor: Annotated[Actor, Depends(require_roles("teacher", "admin"))],
    conn: Db,
    redis: Redis,
    year: Year = None,
):
    async def authorize(sid, year_id):
        return await authorize_student_access(
            actor.model_copy(update={"year_id": None}), sid, conn, year_id=year_id, request=request
        )

    return SrFormat[VolunteerStats].ok(
        data=await volunteer_statistics.student_stats(
            conn, actor, student_id, year=year, request=request, authorizer=authorize
        )
    )


@volunteer_statistics_router.get("/stats/summary", response_model=SrFormat[SummaryPage])
async def summary(
    request: Request,
    actor: Annotated[Actor, Depends(require_roles("teacher", "admin"))],
    conn: Db,
    redis: Redis,
    paging: Annotated[PaginationParams, Depends()],
    year: Year = None,
    grade: Annotated[int | None, Query(ge=1, le=3)] = None,
    class_no: Annotated[int | None, Query(ge=1, le=99)] = None,
    unmet_only: bool = False,
):
    return SrFormat[SummaryPage].ok(
        data=await volunteer_statistics.summary(
            conn, actor, paging, year=year, grade=grade, class_no=class_no, unmet_only=unmet_only, request=request
        )
    )


@volunteer_statistics_router.get("/criteria", response_model=SrFormat[CriteriaView])
async def criteria(
    request: Request,
    actor: Annotated[Actor, Depends(require_roles("student", "teacher", "admin"))],
    conn: Db,
    redis: Redis,
    year: Year = None,
):
    return SrFormat[CriteriaView].ok(
        data=await volunteer_criteria.get_criteria(conn, actor, year=year, request=request)
    )


@volunteer_statistics_router.put("/criteria", response_model=SrFormat[CriteriaView])
async def update_criteria(
    request: Request,
    payload: CriteriaUpdate,
    actor: Annotated[Actor, Depends(require_roles("admin"))],
    conn: Db,
    redis: Redis,
):
    return SrFormat[CriteriaView].ok(data=await volunteer_criteria.set_criteria(conn, actor, payload, request=request))
