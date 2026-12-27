"""VOL-16/17. 파일 파싱 중 DB 세션을 획득하지 않습니다."""

from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile

from core.authorization import Actor, require_delegated_permission
from routers.volunteer_guard import PlanGuardRoute
from routers.volunteer_plans import Db, Redis
from schemas.common import SrFormat
from schemas.volunteer_imports import ImportConfirm, ImportPreview, ImportResult, SourceType
from services import volunteer_imports
from services.volunteer_auth import require_roles
from services.volunteer_db import PlanDatabase, get_plan_database

volunteer_imports_router = APIRouter(
    prefix="/volunteer/records", tags=["Part C - Volunteer & Points"], route_class=PlanGuardRoute
)


@volunteer_imports_router.post("/upload-excel", response_model=SrFormat[ImportPreview])
async def preview(
    request: Request,
    actor: Annotated[Actor, Depends(require_roles("teacher", "admin"))],
    database: Annotated[PlanDatabase, Depends(get_plan_database)],
    redis: Redis,
    file: Annotated[UploadFile, File()],
    source_type: Annotated[SourceType, Form()],
):
    await require_delegated_permission("EXCEL_UPLOAD")(actor=actor)
    return SrFormat[ImportPreview].ok(
        data=await volunteer_imports.preview(database, actor, file, source_type, redis, request=request)
    )


@volunteer_imports_router.post("/upload-excel/confirm", response_model=SrFormat[ImportResult])
async def confirm(
    request: Request,
    payload: ImportConfirm,
    actor: Annotated[Actor, Depends(require_roles("teacher", "admin"))],
    conn: Db,
    redis: Redis,
):
    await require_delegated_permission("EXCEL_UPLOAD")(actor=actor)
    return SrFormat[ImportResult].ok(data=await volunteer_imports.confirm(conn, actor, payload, redis, request=request))
