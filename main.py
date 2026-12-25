"""
main.py - 부산소프트웨어마이스터고등학교 마이스터 역량인증제 V2 FastAPI 엔트리포인트.
"""

from __future__ import annotations

import importlib
import logging
import os
import pkgutil
import time
from contextlib import asynccontextmanager
from typing import Any

from fastapi import APIRouter, Depends, FastAPI, Request

import routers
from core.circuit_breaker import StrictRedisWrapper
from core.config import get_settings
from core.database import acquire_db, close_pools, get_redis, init_pools
from core.exceptions import AppException, ErrorCode
from core.middleware import (
    RequestIdLogFilter,
    register_exception_handlers,
    register_middlewares,
    register_sensitive_log_filters,
)
from core.security import check_rate_limit, get_client_ip
from schemas.common import SrFormat, now_kst_iso

_HEALTH_RL_WINDOW_SEC = 60.0
_HEALTH_RL_LIMIT = 120
_HEALTH_RL_MAX_KEYS = 10_000
_health_rl_buckets: dict[str, tuple[int, float]] = {}


def _check_health_liveness_rate_limit(client_ip: str) -> None:
    """Redis 비의존 Liveness 프로브용 경량 메모리 IP Rate Limiter (120회/분, 상한 10,000 IP)."""
    now = time.monotonic()
    count, window_start = _health_rl_buckets.get(client_ip, (0, now))
    if now - window_start >= _HEALTH_RL_WINDOW_SEC:
        count = 0
        window_start = now
    if len(_health_rl_buckets) >= _HEALTH_RL_MAX_KEYS and client_ip not in _health_rl_buckets:
        expired = [ip for ip, (_, ts) in _health_rl_buckets.items() if now - ts >= _HEALTH_RL_WINDOW_SEC]
        for ip in expired:
            _health_rl_buckets.pop(ip, None)
        if len(_health_rl_buckets) >= _HEALTH_RL_MAX_KEYS:
            _health_rl_buckets.pop(next(iter(_health_rl_buckets)), None)
    count += 1
    _health_rl_buckets[client_ip] = (count, window_start)
    if count > _HEALTH_RL_LIMIT:
        raise AppException(ErrorCode.RATE_LIMIT_EXCEEDED)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """애플리케이션 기동/종료 시 환경 검증 및 DB/Redis 풀을 관리합니다."""
    cfg = get_settings()
    cfg.validate_production_secrets()
    register_sensitive_log_filters()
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
register_sensitive_log_filters()


def _register_api_routers(target_app: FastAPI) -> None:
    """`routers/` 패키지의 모든 APIRouter(`router`, `*_router`)를 자동 탐색해 등록합니다."""
    seen_ids: set[int] = set()
    for module_info in sorted(pkgutil.iter_modules(routers.__path__), key=lambda item: item.name):
        if module_info.name.startswith("_"):
            continue
        module = importlib.import_module(f"routers.{module_info.name}")
        for attr_name, attr_val in vars(module).items():
            if not (attr_name == "router" or attr_name.endswith("_router")):
                continue
            if not isinstance(attr_val, APIRouter) or id(attr_val) in seen_ids:
                continue
            seen_ids.add(id(attr_val))
            target_app.include_router(attr_val, prefix="/api/v2")


@app.get("/health", tags=["Platform"])
async def health_check(request: Request) -> dict[str, Any]:
    """컨테이너 Liveness 헬스체크 엔드포인트."""
    _check_health_liveness_rate_limit(get_client_ip(request))
    return SrFormat.ok(
        data={"status": "UP", "version": "2.0.0"},
        message="서버가 정상 동작 중입니다.",
        metadata={"server_time": now_kst_iso()},
    ).model_dump()


@app.get("/health/ready", tags=["Platform"])
async def readiness_check(
    request: Request,
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """MySQL 및 Redis 연결을 실제 점검하는 Readiness Probe 엔드포인트."""
    await check_rate_limit(redis, f"rate_limit:health_ready:{get_client_ip(request)}", limit=60, window_seconds=60)
    try:
        async with acquire_db(acquire_timeout=2.0, request=request) as conn, conn.cursor() as cur:
            await cur.execute("SELECT 1")
            await cur.fetchone()
    except Exception as exc:
        raise AppException(ErrorCode.SERVICE_UNAVAILABLE, "서비스 준비 상태 점검에 실패했습니다.") from exc

    pong = await redis.ping()
    if not pong:
        raise AppException(ErrorCode.SERVICE_UNAVAILABLE, "서비스 준비 상태 점검에 실패했습니다.")

    return SrFormat.ok(
        data={"status": "READY", "db": "UP", "redis": "UP", "version": "2.0.0"},
        message="서버 및 의존 인프라가 정상 동작 중입니다.",
        metadata={"server_time": now_kst_iso()},
    ).model_dump()


_register_api_routers(app)
