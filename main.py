"""
main.py - 부산소프트웨어마이스터고등학교 마이스터 역량인증제 V2 FastAPI 엔트리포인트.
"""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI

import routers
from core.circuit_breaker import StrictRedisWrapper
from core.config import get_settings
from core.database import close_pools, get_db, get_redis, init_pools
from core.exceptions import AppException, ErrorCode
from core.middleware import RequestIdLogFilter, register_exception_handlers, register_middlewares
from routers import auth_router, system_router, uploads_router
from routers.notifications import notifications_router
from routers.points import points_router
from routers.volunteer_awards import volunteer_awards_router
from routers.volunteer_imports import volunteer_imports_router
from routers.volunteer_statistics import volunteer_statistics_router
from schemas.common import SrFormat, now_kst_iso

# isort: split
# Part B — 평가 기준 복제
from routers.criteria_copy import router as criteria_copy_router


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """애플리케이션 기동/종료 시 환경 검증 및 DB/Redis 풀을 관리합니다."""
    cfg = get_settings()
    cfg.validate_production_secrets()
    if os.getenv("TESTING", "").strip().lower() not in ("1", "true", "yes"):
        await init_pools()
    try:
        yield
    finally:
        if os.getenv("TESTING", "").strip().lower() not in ("1", "true", "yes"):
            await close_pools()


_startup_cfg = get_settings()
_is_prod = _startup_cfg.is_production

app = FastAPI(
    title="부산소프트웨어마이스터고 역량인증제 V2 백엔드 API",
    version="2.0.0",
    docs_url=None if _is_prod else "/api/v2/docs",
    redoc_url=None if _is_prod else "/api/v2/redoc",
    openapi_url=None if _is_prod else "/api/v2/openapi.json",
    lifespan=lifespan,
)

register_middlewares(app)
register_exception_handlers(app)
logging.getLogger("meister").addFilter(RequestIdLogFilter())


def _register_years_router() -> None:
    from routers.years import router

    app.include_router(router, prefix="/api/v2")


_register_years_router()


@app.get("/health", tags=["Platform"])
async def health_check() -> dict[str, Any]:
    """컨테이너 Liveness 헬스체크 엔드포인트."""
    return SrFormat.ok(
        data={"status": "UP", "version": "2.0.0"},
        message="서버가 정상 동작 중입니다.",
        metadata={"server_time": now_kst_iso()},
    ).model_dump()


def _register_thresholds_router() -> None:
    from routers.thresholds import router

    app.include_router(router, prefix="/api/v2")


_register_thresholds_router()


@app.get("/health/ready", tags=["Platform"])
async def readiness_check(
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """MySQL 및 Redis 연결을 실제 점검하는 Readiness Probe 엔드포인트."""
    try:
        async with conn.cursor() as cur:
            await cur.execute("SELECT 1")
            await cur.fetchone()
    except Exception as exc:
        raise AppException(ErrorCode.SERVICE_UNAVAILABLE, "데이터베이스 준비 상태 점검에 실패했습니다.") from exc

    pong = await redis.ping()
    if not pong:
        raise AppException(ErrorCode.SERVICE_UNAVAILABLE, "Redis 준비 상태 점검에 실패했습니다.")

    return SrFormat.ok(
        data={"status": "READY", "db": "UP", "redis": "UP", "version": "2.0.0"},
        message="서버 및 의존 인프라가 정상 동작 중입니다.",
        metadata={"server_time": now_kst_iso()},
    ).model_dump()


app.include_router(auth_router, prefix="/api/v2")
app.include_router(criteria_copy_router, prefix="/api/v2")
app.include_router(uploads_router, prefix="/api/v2")
app.include_router(system_router, prefix="/api/v2")
app.include_router(routers.volunteer_plans_router, prefix="/api/v2")

app.include_router(routers.volunteer_records_router, prefix="/api/v2")

app.include_router(volunteer_awards_router, prefix="/api/v2")
app.include_router(volunteer_statistics_router, prefix="/api/v2")
app.include_router(volunteer_imports_router, prefix="/api/v2")
app.include_router(points_router, prefix="/api/v2")

app.include_router(notifications_router, prefix="/api/v2")
