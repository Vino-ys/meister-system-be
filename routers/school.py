from typing import Any

from fastapi import APIRouter, Depends, Request

from core.authorization import Actor, resolve_teacher_scope
from core.database import get_redis
from core.security import get_client_ip
from schemas import school as views
from schemas.common import SrFormat
from schemas.school import Format, Grade, NeisSync, Recalculate
from schemas.years import Year
from services import neis, school_exports, school_stats
from services.operations import (
    operation,
    require_manager,
    require_school_staff,
    school_year,
    throttle,
    verify_assignment,
)

router = APIRouter(prefix="/admin", tags=["Part D - Admin Ops & AI"])


@router.get("/neis/school-info")
async def school_info(
    request: Request, actor: Actor = Depends(require_manager), redis: Any = Depends(get_redis)
) -> SrFormat[views.SchoolInfo]:
    await throttle(request, actor, redis, 30)
    info = await neis.school_info(redis)
    async with operation(actor, get_client_ip(request), "NEIS_SCHOOL_INFO", "SCHOOL"):
        return SrFormat.ok(data=info, message="나이스 학교 기본 정보를 조회했습니다.")


@router.get("/neis/classes")
async def school_classes(
    request: Request,
    year: Year | None = None,
    grade: Grade | None = None,
    actor: Actor = Depends(require_manager),
    redis: Any = Depends(get_redis),
) -> SrFormat[list[views.SchoolClass]]:
    await throttle(request, actor, redis, 30)
    ip = get_client_ip(request)
    async with operation(actor, ip, "NEIS_CLASSES", "ACADEMIC_YEAR", year) as (_, cur):
        target = await school_year(cur, year)
    rows = await neis.classes(target["year"], grade, redis=redis)
    async with operation(actor, ip, "NEIS_CLASS_ROSTER", "ACADEMIC_YEAR", target["year"]) as (_, cur):
        await neis.enrich(cur, target["year_id"], rows)
    return SrFormat.ok(data=rows, message="나이스 학급 목록을 조회했습니다.")


@router.post("/neis/sync-students")
async def sync_students(
    request: Request, body: NeisSync, actor: Actor = Depends(require_manager), redis: Any = Depends(get_redis)
) -> SrFormat[views.Synced]:
    await throttle(request, actor, redis, 3)
    data = await neis.sync_students(actor, get_client_ip(request), body, redis=redis, request=request)
    return SrFormat.ok(data=data, message="학생 명렬을 동기화했습니다.")


@router.get("/neis/export-record")
async def export_record(
    request: Request,
    year: Year,
    grade: Grade | None = None,
    actor: Actor = Depends(require_school_staff),
    redis: Any = Depends(get_redis),
) -> SrFormat[views.RecordFile]:
    await throttle(request, actor, redis)
    async with operation(actor, get_client_ip(request), "NEIS_EXPORT", "ACADEMIC_YEAR", year) as (conn, cur):
        target = await school_year(cur, year)
        scoped_actor = actor
        if actor.role == "teacher":
            scoped_actor = await verify_assignment(cur, actor, export_year_id=target["year_id"])
        scope = await resolve_teacher_scope(scoped_actor, conn, requested_grade=grade, request=request)
        rows = await school_stats.cohort(conn, cur, target, scope["grade"], scope["class_no"])
        await school_exports.add_comments(cur, target["year_id"], scope["grade"], scope["class_no"], rows)
    data = await school_exports.export(actor, redis, year, grade, rows, neis=True, ip=get_client_ip(request))
    return SrFormat.ok(data=data, message="생기부 검토용 파일 다운로드 티켓을 발급했습니다.")


@router.get("/overview")
async def school_overview(
    request: Request, year: Year | None = None, actor: Actor = Depends(require_manager), redis: Any = Depends(get_redis)
) -> SrFormat[views.Overview]:
    await throttle(request, actor, redis, 30)
    async with operation(actor, get_client_ip(request), "SCHOOL_OVERVIEW", "ACADEMIC_YEAR", year) as (conn, cur):
        target = await school_year(cur, year)
        rows = await school_stats.cohort(conn, cur, target)
    return SrFormat.ok(data=school_stats.overview(target["year"], rows), message="학교 총괄 현황을 조회했습니다.")


@router.get("/export/stats")
async def export_stats(
    request: Request,
    year: Year,
    grade: Grade | None = None,
    format: Format = "xlsx",
    actor: Actor = Depends(require_manager),
    redis: Any = Depends(get_redis),
) -> SrFormat[views.StatsFile]:
    await throttle(request, actor, redis)
    async with operation(
        actor, get_client_ip(request), "STATS_EXPORT", "ACADEMIC_YEAR", year, {"grade": grade, "format": format}
    ) as (conn, cur):
        target = await school_year(cur, year)
        rows = await school_stats.cohort(conn, cur, target, grade)
    data = await school_exports.export(actor, redis, year, grade, rows, format, ip=get_client_ip(request))
    return SrFormat.ok(data=data, message="학년별 통계 파일을 생성했습니다.")


@router.post("/recalculate")
async def recalculate(
    request: Request, body: Recalculate, actor: Actor = Depends(require_manager), redis: Any = Depends(get_redis)
) -> SrFormat[views.Recalculated]:
    await throttle(request, actor, redis, 3)
    data = await school_stats.recalculate(actor, get_client_ip(request), body)
    return SrFormat.ok(data=data, message="점수를 재계산했습니다.")
