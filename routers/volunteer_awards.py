"""VOL-12~15/21 확인서 다운로드·심사·직접 부여·징계 등록."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request

from core.authorization import Actor, authorize_file_ownership
from core.exceptions import AppException, ErrorCode
from core.security import create_download_ticket
from routers.volunteer_guard import PlanGuardRoute
from routers.volunteer_plans import Db, PlanId, Redis
from schemas.auth import UploadTicketResponse
from schemas.common import SrFormat
from schemas.volunteer_actions import (
    BatchGrantView,
    PenaltyCreate,
    RecordBatchGrant,
    RecordGrant,
    RecordReview,
    RecordReviewView,
)
from schemas.volunteer_records import RecordView
from services import volunteer_awards as service
from services.volunteer_auth import require_roles
from services.volunteer_records import get_record

volunteer_awards_router = APIRouter(
    prefix="/volunteer", tags=["Part C - Volunteer & Points"], route_class=PlanGuardRoute
)


@volunteer_awards_router.patch("/records/{record_id}/review", response_model=SrFormat[RecordReviewView])
async def review_record(
    request: Request,
    record_id: PlanId,
    payload: RecordReview,
    actor: Annotated[Actor, Depends(require_roles("teacher", "admin"))],
    conn: Db,
    redis: Redis,
):
    return SrFormat[RecordReviewView].ok(
        data=await service.review_record(conn, actor, record_id, payload, request=request)
    )


@volunteer_awards_router.post("/records/grant", status_code=201, response_model=SrFormat[RecordView])
async def grant_record(
    request: Request,
    payload: RecordGrant,
    actor: Annotated[Actor, Depends(require_roles("teacher", "admin"))],
    conn: Db,
    redis: Redis,
):
    rows = await service.grant_records(conn, actor, [payload.student_id], payload, request=request)
    return SrFormat[RecordView].ok(data=rows[0], status_code=201)


@volunteer_awards_router.post("/records/batch-grant", response_model=SrFormat[BatchGrantView])
async def batch_grant(
    request: Request,
    payload: RecordBatchGrant,
    actor: Annotated[Actor, Depends(require_roles("teacher", "admin"))],
    conn: Db,
    redis: Redis,
):
    rows = await service.grant_records(conn, actor, payload.student_ids, payload, request=request)
    return SrFormat[BatchGrantView].ok(
        data=BatchGrantView(total_count=len(rows), success_count=len(rows), records=rows)
    )


@volunteer_awards_router.post("/penalty-offset", status_code=201, response_model=SrFormat[RecordView])
async def disciplinary(
    request: Request,
    payload: PenaltyCreate,
    actor: Annotated[Actor, Depends(require_roles("teacher", "admin"))],
    conn: Db,
    redis: Redis,
):
    return SrFormat[RecordView].ok(
        data=await service.register_disciplinary(conn, actor, payload, request=request), status_code=201
    )


@volunteer_awards_router.post("/records/{record_id}/download-ticket", response_model=SrFormat[UploadTicketResponse])
async def record_ticket(
    request: Request,
    record_id: PlanId,
    actor: Annotated[Actor, Depends(require_roles("student", "teacher", "admin"))],
    conn: Db,
    redis: Redis,
):
    row = await get_record(conn, actor, record_id, request=request)
    if not row.attachment_path:
        raise AppException(ErrorCode.NOT_FOUND)
    await authorize_file_ownership(
        actor.model_copy(update={"year_id": None}), row.attachment_path, conn, request=request
    )
    path = row.attachment_path.lstrip("/").removeprefix("uploads/")
    ticket = await create_download_ticket(redis, user_uuid=actor.uuid, role=actor.role, file_path=path, ttl_seconds=60)
    return SrFormat[UploadTicketResponse].ok(
        data=UploadTicketResponse(
            ticket=ticket, expires_in=60, download_url="/api/v2/uploads/" + path + "?ticket=" + ticket
        )
    )
