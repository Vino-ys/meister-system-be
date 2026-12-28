from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Path, Query, Request
from pydantic import TypeAdapter, ValidationError
from python_multipart.exceptions import FormParserError
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.formparsers import MultiPartException

from core.authorization import Actor
from core.database import get_redis
from core.exceptions import AppException, ErrorCode
from core.pagination import build_page_metadata
from core.security import get_client_ip
from schemas import accounts as views
from schemas.accounts import Deactivate, Invitation, InviteRole, Role, upload_schema
from schemas.common import SrFormat
from schemas.years import Year
from services import accounts
from services.account_imports import MAX_BYTES, import_accounts
from services.operations import operation, require_manager, throttle

router = APIRouter(prefix="/admin", tags=["Part D - Admin Ops & AI"])
Search = Annotated[str | None, Query(max_length=100)]


@router.get("/graduates")
async def graduates(
    request: Request,
    graduation_year: Year | None = None,
    search: Search = None,
    page: views.Page = Depends(),
    actor: Actor = Depends(require_manager),
    redis: Any = Depends(get_redis),
) -> SrFormat[list[views.Graduate]]:
    await throttle(request, actor, redis, 30)
    async with operation(actor, get_client_ip(request), "GRADUATES_LIST", "STUDENT", graduation_year) as (_, cur):
        total, items = await accounts.graduates(cur, graduation_year, search, page)
    return SrFormat.ok(
        data=items,
        message="졸업생 보관 목록을 조회했습니다.",
        metadata=build_page_metadata(page.page, page.size, total),
    )


@router.get("/users")
async def users(
    request: Request,
    role: Role | None = None,
    is_deleted: bool = False,
    search: Search = None,
    page: views.Page = Depends(),
    actor: Actor = Depends(require_manager),
    redis: Any = Depends(get_redis),
) -> SrFormat[views.UserPage]:
    await throttle(request, actor, redis, 30)
    async with operation(actor, get_client_ip(request), "USER_LIST", "USER") as (_, cur):
        total, items = await accounts.users(cur, role, is_deleted, search, page)
    return SrFormat.ok(
        data={"total": total, "items": items},
        message="사용자 목록을 조회했습니다.",
        metadata=build_page_metadata(page.page, page.size, total),
    )


async def upload(request, actor, redis, student):
    await throttle(request, actor, redis, 3)
    if request.headers.get("content-type", "").partition(";")[0].strip().lower() != "multipart/form-data":
        raise AppException(ErrorCode.VALIDATION_ERROR)
    try:
        async with request.form(max_fields=4, max_files=1, max_part_size=4096) as form:
            upload_file = form.get("file")
            if (
                not isinstance(upload_file, UploadFile)
                or not (upload_file.filename or "").lower().endswith(".xlsx")
                or set(form) != ({"file", "target_year"} if student else {"file"})
                or len(form.multi_items()) != len(form)
            ):
                raise AppException(ErrorCode.INVALID_FILE_TYPE)
            year = TypeAdapter(Year).validate_python(form.get("target_year")) if student else None
            data = await upload_file.read(MAX_BYTES + 1)
    except (StarletteHTTPException, MultiPartException, FormParserError, ValidationError) as exc:
        raise AppException(ErrorCode.VALIDATION_ERROR) from exc
    result = await import_accounts(actor, get_client_ip(request), data, year, redis=redis, request=request)
    return SrFormat.ok(data=result, message="명단 일괄 등록을 완료했습니다.")


@router.post("/users/students", status_code=201)
async def create_student(
    request: Request,
    body: views.StudentCreate,
    actor: Actor = Depends(require_manager),
    redis: Any = Depends(get_redis),
) -> SrFormat[views.CreatedStudent]:
    await throttle(request, actor, redis)
    data = await accounts.create_student(actor, get_client_ip(request), body)
    return SrFormat.ok(data=data, status_code=201, message="학생 계정을 등록했습니다.")


@router.post("/users/teachers", status_code=201)
async def create_teacher(
    request: Request,
    body: views.TeacherCreate,
    actor: Actor = Depends(require_manager),
    redis: Any = Depends(get_redis),
) -> SrFormat[views.CreatedTeacher]:
    await throttle(request, actor, redis)
    data = await accounts.create_teacher(actor, get_client_ip(request), body)
    return SrFormat.ok(data=data, status_code=201, message="교사 계정을 등록했습니다.")


@router.post("/users/batch/students", openapi_extra=upload_schema(True))
async def students_batch(
    request: Request, actor: Actor = Depends(require_manager), redis: Any = Depends(get_redis)
) -> SrFormat[views.StudentsImported]:
    return await upload(request, actor, redis, True)


@router.post("/users/batch/teachers", openapi_extra=upload_schema(False))
async def teachers_batch(
    request: Request, actor: Actor = Depends(require_manager), redis: Any = Depends(get_redis)
) -> SrFormat[views.Imported]:
    return await upload(request, actor, redis, False)


@router.patch("/users/{user_uuid}/soft-delete")
async def deactivate(
    request: Request,
    user_uuid: UUID,
    body: Deactivate,
    actor: Actor = Depends(require_manager),
    redis: Any = Depends(get_redis),
) -> SrFormat[views.Deactivated]:
    await throttle(request, actor, redis)
    data = await accounts.change_state(actor, get_client_ip(request), redis, str(user_uuid), body.reason)
    return SrFormat.ok(data=data, message="사용자 계정을 비활성화했습니다.")


@router.patch("/users/{user_uuid}/restore")
async def restore(
    request: Request, user_uuid: UUID, actor: Actor = Depends(require_manager), redis: Any = Depends(get_redis)
) -> SrFormat[views.AccountState]:
    await throttle(request, actor, redis)
    data = await accounts.change_state(actor, get_client_ip(request), redis, str(user_uuid))
    return SrFormat.ok(data=data, message="사용자 계정을 복구했습니다.")


@router.patch("/users/{user_uuid}/teacher-role")
async def update_teacher_role(
    request: Request,
    user_uuid: UUID,
    body: views.TeacherRoleUpdate,
    actor: Actor = Depends(require_manager),
    redis: Any = Depends(get_redis),
) -> SrFormat[views.TeacherRoleView]:
    await throttle(request, actor, redis)
    data = await accounts.update_teacher_role(actor, get_client_ip(request), str(user_uuid), body)
    return SrFormat.ok(data=data, message="교사 직책 및 위임 권한을 변경했습니다.")


@router.post("/users/invitations", status_code=201)
async def create_invitations(
    request: Request, body: Invitation, actor: Actor = Depends(require_manager), redis: Any = Depends(get_redis)
) -> SrFormat[list[views.Issued]]:
    await throttle(request, actor, redis)
    async with operation(
        actor,
        get_client_ip(request),
        "INVITATION_CREATE",
        "INVITATION",
        details={"count": body.count, "role": body.role},
    ) as (_, cur):
        data = await accounts.issue(cur, actor, body)
    return SrFormat.ok(data=data, status_code=201, message="초대 코드를 발급했습니다.")


@router.get("/users/invitations")
async def list_invitations(
    request: Request,
    role: InviteRole | None = None,
    page: views.Page = Depends(),
    actor: Actor = Depends(require_manager),
    redis: Any = Depends(get_redis),
) -> SrFormat[list[views.InvitationInfo]]:
    await throttle(request, actor, redis, 30)
    async with operation(actor, get_client_ip(request), "INVITATION_LIST", "INVITATION") as (_, cur):
        total, items = await accounts.invitations(cur, role, page)
    return SrFormat.ok(
        data=items, message="초대 코드를 조회했습니다.", metadata=build_page_metadata(page.page, page.size, total)
    )


@router.delete("/users/invitations/{code}")
async def revoke_invitation(
    request: Request,
    code: Annotated[str, Path(min_length=3, max_length=64)],
    actor: Actor = Depends(require_manager),
    redis: Any = Depends(get_redis),
) -> SrFormat[views.Revoked]:
    await throttle(request, actor, redis)
    async with operation(actor, get_client_ip(request), "INVITATION_REVOKE", "INVITATION") as (_, cur):
        data = await accounts.revoke(cur, code)
    return SrFormat.ok(data=data, message="초대 코드를 폐기했습니다.")
