from typing import Any

from fastapi import APIRouter, Depends, Path, Query, Request

from core.authorization import Actor, require_roles
from core.circuit_breaker import StrictRedisWrapper
from core.database import get_db, get_redis
from core.security import check_rate_limit, get_client_ip
from schemas.common import SrFormat
from schemas.criteria_area_updates import (
    AreaCreate,
    AreaDeleteView,
    AreaUpdate,
    AreaUpdateView,
    AreaWeightBatch,
    AreaWeightBatchView,
)
from services.criteria_area_updates import create_area, delete_area, update_area, update_area_weights

router = APIRouter(tags=["Part B - Criteria"])


@router.post("/years/{year}/criteria/areas", status_code=201)
async def create(
    body: AreaCreate,
    request: Request,
    year: int = Path(ge=1000, le=9998),
    actor: Actor = Depends(require_roles("admin")),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> SrFormat[AreaUpdateView]:
    await check_rate_limit(redis, f"rl:area-create:{actor.uuid}", limit=60, window_seconds=60)
    return SrFormat.ok(
        data=await create_area(conn, actor, year, body, get_client_ip(request)),
        status_code=201,
        message="인증 영역이 추가되었습니다.",
    )


@router.delete("/criteria/areas/{area_id}")
async def remove(
    request: Request,
    area_id: int = Path(ge=1, le=2147483647),
    actor: Actor = Depends(require_roles("admin")),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> SrFormat[AreaDeleteView]:
    await check_rate_limit(redis, f"rl:area-delete:{actor.uuid}", limit=60, window_seconds=60)
    return SrFormat.ok(
        data=await delete_area(conn, actor, area_id, get_client_ip(request)),
        message="인증 영역이 삭제되었습니다.",
    )


@router.patch("/criteria/areas/{area_id}")
async def update(
    body: AreaUpdate,
    request: Request,
    area_id: int = Path(ge=1, le=2147483647),
    actor: Actor = Depends(require_roles("admin")),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> SrFormat[AreaUpdateView]:
    await check_rate_limit(redis, f"rl:area-update:{actor.uuid}", limit=60, window_seconds=60)
    return SrFormat.ok(data=await update_area(conn, actor, area_id, body, get_client_ip(request)),
                       message="인증 영역 정보가 수정되었습니다.")


@router.patch("/years/{year}/criteria/areas/weights")
async def update_weights(
    body: AreaWeightBatch,
    request: Request,
    year: int = Path(ge=1000, le=9998),
    grade: int = Query(default=0, ge=0, le=3),
    actor: Actor = Depends(require_roles("admin")),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> SrFormat[AreaWeightBatchView]:
    await check_rate_limit(redis, f"rl:area-weight-update:{actor.uuid}", limit=60, window_seconds=60)
    result = await update_area_weights(conn, actor, year, grade, body, get_client_ip(request))
    return SrFormat.ok(data=result, message="인증 영역 비율이 수정되었습니다.")
