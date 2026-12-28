"""VOL-07~11 HTTP/RBAC. 실적 신청은 짧은 DB 세션을 사용합니다."""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Form, Query, Request

from core.authorization import Actor
from core.pagination import PaginationParams, build_page_metadata
from routers.volunteer_guard import PlanGuardRoute
from routers.volunteer_plans import Db, PlanId, Redis, require_plan_submitter
from schemas.common import SrFormat
from schemas.volunteer_records import RecordCreate, RecordDeleted, RecordList, RecordSource, RecordUpdate, RecordView
from services import volunteer_records as service
from services.volunteer_auth import require_roles
from services.volunteer_db import PlanDatabase, get_plan_database

volunteer_records_router = APIRouter(
    prefix="/volunteer/records", tags=["Part C - Volunteer & Points"], route_class=PlanGuardRoute
)


@volunteer_records_router.post("", status_code=201, response_model=SrFormat[RecordView])
async def create_record(
    request: Request,
    actor: Annotated[Actor, Depends(require_plan_submitter)],
    database: Annotated[PlanDatabase, Depends(get_plan_database)],
    redis: Redis,
    payload: Annotated[RecordCreate, Form(media_type="multipart/form-data")],
) -> SrFormat[RecordView]:
    data = await service.create_record(database, actor, payload, redis, request=request)
    return SrFormat[RecordView].ok(data=data, status_code=201, message="봉사활동 확인서가 제출되었습니다.")


@volunteer_records_router.get("", response_model=SrFormat[RecordList])
async def list_records(
    request: Request,
    actor: Annotated[Actor, Depends(require_roles("student", "teacher", "admin"))],
    conn: Db,
    redis: Redis,
    student_id: Annotated[int | None, Query(ge=1, le=2147483647)] = None,
    status: Annotated[Literal["PENDING", "SUBMITTED", "APPROVED", "REJECTED", "CANCELLED"] | None, Query()] = None,
    source: RecordSource | None = None,
    year: Annotated[int | None, Query(ge=1900, le=9998)] = None,
    semester: Annotated[int | None, Query(ge=1, le=2)] = None,
    scope: Annotated[Literal["mine", "all"], Query()] = "mine",
    page: Annotated[int, Query(ge=1, le=10000)] = 1,
    size: Annotated[int, Query(ge=1, le=100)] = 20,
) -> SrFormat[RecordList]:
    data = await service.list_records(
        conn,
        actor,
        PaginationParams(page=page, size=size),
        student_id=student_id,
        status="SUBMITTED" if status == "PENDING" else status,
        source=source,
        year=year,
        semester=semester,
        scope=scope,
        request=request,
    )
    return SrFormat[RecordList].ok(data=data, metadata=build_page_metadata(page, size, data.total))


@volunteer_records_router.get("/{record_id}", response_model=SrFormat[RecordView])
async def get_record(
    request: Request,
    record_id: PlanId,
    actor: Annotated[Actor, Depends(require_roles("student", "teacher", "admin"))],
    conn: Db,
    redis: Redis,
) -> SrFormat[RecordView]:
    return SrFormat[RecordView].ok(data=await service.get_record(conn, actor, record_id, request=request))


@volunteer_records_router.patch("/{record_id}", response_model=SrFormat[RecordView])
async def update_record(
    request: Request,
    record_id: PlanId,
    payload: RecordUpdate,
    actor: Annotated[Actor, Depends(require_roles("student"))],
    conn: Db,
    redis: Redis,
) -> SrFormat[RecordView]:
    data = await service.mutate_record(conn, actor, record_id, version=payload.version, update=payload, request=request)
    return SrFormat[RecordView].ok(data=data, message="봉사 실적 신청 내용이 수정되었습니다.")


@volunteer_records_router.delete("/{record_id}", response_model=SrFormat[RecordDeleted])
async def delete_record(
    request: Request,
    record_id: PlanId,
    actor: Annotated[Actor, Depends(require_roles("student", "admin"))],
    conn: Db,
    redis: Redis,
    version: Annotated[int, Query(ge=1, le=2147483647)],
) -> SrFormat[RecordDeleted]:
    data = await service.mutate_record(conn, actor, record_id, version=version, delete=True, request=request)
    return SrFormat[RecordDeleted].ok(data=data, message="봉사 실적이 삭제되었습니다.")
