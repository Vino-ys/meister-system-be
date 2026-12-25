"""
core/database.py - asyncmy MySQL 8.0 커넥션 풀 및 Fail-Closed Redis 풀 관리 모듈.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import ssl
from collections.abc import AsyncGenerator
from typing import Any
from urllib.parse import urlparse

try:
    import asyncmy
    from asyncmy.cursors import DictCursor
except (ImportError, ModuleNotFoundError):  # pragma: no cover
    asyncmy = None  # type: ignore
    DictCursor = None  # type: ignore

import redis.asyncio as aioredis

from core.circuit_breaker import StrictRedisWrapper, redis_circuit_breaker
from core.config import get_settings
from core.exceptions import AppException, ErrorCode, RedisUnavailableError

logger = logging.getLogger("meister.database")

pool: Any | None = None
redis_pool: aioredis.ConnectionPool | None = None
redis_client: aioredis.Redis | None = None
_db_init_lock = asyncio.Lock()
_redis_init_lock = asyncio.Lock()


def _build_db_ssl_context(cfg: Any) -> ssl.SSLContext | None:
    """DATABASE_SSL_MODE/DATABASE_SSL_CA 설정에 따라 MySQL 전송구간 TLS 컨텍스트를 생성합니다."""
    mode = (getattr(cfg, "DATABASE_SSL_MODE", "disabled") or "disabled").strip().lower()
    if mode == "disabled":
        return None
    ca_path = (getattr(cfg, "DATABASE_SSL_CA", "") or "").strip()
    if mode in ("preferred", "required"):
        if mode == "required" and getattr(cfg, "is_production", False) and not ca_path:
            # 프로덕션 required 모드는 시스템 기본 CA 번들로 서버 인증서를 검증합니다.
            return ssl.create_default_context()
        ctx = ssl.create_default_context(cafile=ca_path) if ca_path else ssl.create_default_context()
        if not ca_path and mode == "preferred":
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if mode == "verify_ca":
        ctx = ssl.create_default_context(cafile=ca_path)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx
    if mode == "verify_identity":
        ctx = ssl.create_default_context(cafile=ca_path)
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx
    raise RuntimeError(f"[FATAL] 지원하지 않는 DATABASE_SSL_MODE: {mode!r}")


async def init_db_pool() -> Any:
    """MySQL 8.0 asyncmy 비동기 커넥션 풀을 초기화합니다."""
    global pool
    if asyncmy is None:
        raise RuntimeError("asyncmy 패키지가 설치되어 있지 않습니다.")

    cfg = get_settings()
    cfg.validate_production_secrets()

    pool_kwargs: dict[str, Any] = {
        "host": cfg.DATABASE_HOST,
        "port": cfg.DATABASE_PORT,
        "user": cfg.DATABASE_USER,
        "password": cfg.DATABASE_PASSWORD,
        "database": cfg.DATABASE_NAME,
        "charset": cfg.DATABASE_CHARSET,
        "autocommit": True,
        "minsize": cfg.DATABASE_POOL_MIN,
        "maxsize": cfg.DATABASE_POOL_MAX,
        "pool_recycle": 1800,
        "connect_timeout": 5,
        "read_timeout": 15,
        "init_command": "SET SESSION transaction_isolation = 'READ-COMMITTED', time_zone = '+00:00'",
    }
    ssl_ctx = _build_db_ssl_context(cfg)
    if ssl_ctx is not None:
        pool_kwargs["ssl"] = ssl_ctx

    pool = await asyncmy.create_pool(**pool_kwargs)
    return pool


async def close_db_pool() -> None:
    """MySQL 커넥션 풀을 안전하게 종료합니다."""
    global pool
    if pool is not None:
        pool.close()
        await pool.wait_closed()
        pool = None


async def init_redis_pool() -> aioredis.Redis:
    """Redis 7 비동기 커넥션 풀을 초기화합니다."""
    global redis_pool, redis_client
    cfg = get_settings()
    cfg.validate_production_secrets()

    pool_kwargs: dict[str, Any] = {
        "decode_responses": True,
        "max_connections": cfg.REDIS_POOL_MAX,
        "socket_timeout": cfg.REDIS_SOCKET_TIMEOUT,
        "socket_connect_timeout": cfg.REDIS_SOCKET_CONNECT_TIMEOUT,
    }
    parsed_url = urlparse(cfg.REDIS_URL)
    if not parsed_url.password and cfg.REDIS_PASSWORD:
        pool_kwargs["password"] = cfg.REDIS_PASSWORD
    if (parsed_url.scheme or "").strip().lower() == "rediss":
        redis_ssl_ca = (getattr(cfg, "REDIS_SSL_CA", "") or "").strip()
        if redis_ssl_ca:
            pool_kwargs["ssl_ca_certs"] = redis_ssl_ca
            pool_kwargs["ssl_cert_reqs"] = "required"

    redis_pool = aioredis.ConnectionPool.from_url(cfg.REDIS_URL, **pool_kwargs)
    redis_client = aioredis.Redis(connection_pool=redis_pool)
    return redis_client


async def close_redis_pool() -> None:
    """Redis 커넥션 풀을 안전하게 종료합니다."""
    global redis_pool, redis_client
    if redis_client is not None:
        await redis_client.aclose()
        redis_client = None
    if redis_pool is not None:
        await redis_pool.disconnect()
        redis_pool = None


async def init_pools() -> None:
    """DB 및 Redis 풀을 일괄 초기화합니다."""
    await init_db_pool()
    await init_redis_pool()


async def close_pools() -> None:
    """DB 및 Redis 풀을 일괄 종료합니다."""
    await close_db_pool()
    await close_redis_pool()


def safe_close_connection(conn: Any) -> None:
    """롤백 또는 autocommit 복구 실패로 손상된 DB 커넥션을 풀에 반환하지 않고 즉시 폐기합니다."""
    close = getattr(conn, "close", None)
    if callable(close):
        with contextlib.suppress(Exception):
            close()


async def rollback_or_close(conn: Any) -> None:
    """트랜잭션 롤백을 시도하고, 롤백 실패 시 손상 커넥션을 폐기합니다."""
    try:
        await conn.rollback()
    except Exception:  # noqa: BLE001
        safe_close_connection(conn)


async def restore_autocommit_or_close(conn: Any) -> None:
    """autocommit(True) 복구를 시도하고, 실패 시 손상 커넥션을 폐기합니다."""
    try:
        await conn.autocommit(True)
    except Exception:  # noqa: BLE001
        safe_close_connection(conn)


@contextlib.asynccontextmanager
async def acquire_db(
    acquire_timeout: float = 5.0,
    *,
    request: Any | None = None,
) -> AsyncGenerator[Any, None]:
    """공개 pool.acquire() CM 기반 타임아웃·취소·모든 FastAPI dependency_overrides 형태 호환 커넥션 획득."""
    if request is not None:
        override = request.app.dependency_overrides.get(get_db)
        if override is not None:
            res = override()
            if inspect.isasyncgen(res):
                async with contextlib.aclosing(res) as gen:
                    yield await anext(gen)
                return
            if inspect.isgenerator(res):
                with contextlib.closing(res) as gen:
                    yield next(gen)
                return
            if hasattr(res, "__aenter__"):
                async with res as conn:
                    yield conn
                return
            if inspect.isawaitable(res):
                yield await res
                return
            yield res
            return

    if pool is None:
        async with _db_init_lock:
            if pool is None:
                try:
                    await init_db_pool()
                except Exception as exc:
                    logger.error("DB 커넥션 풀 획득 실패: %s", type(exc).__name__)
                    raise AppException(ErrorCode.SERVICE_UNAVAILABLE, "데이터베이스 연결을 사용할 수 없습니다.") from exc

    cm = pool.acquire()
    try:
        async with asyncio.timeout(acquire_timeout):
            conn = await cm.__aenter__()
    except TimeoutError as exc:
        raise AppException(ErrorCode.SERVICE_UNAVAILABLE, "데이터베이스 연결 대기 시간이 초과되었습니다.") from exc

    exc_info: tuple[Any, Any, Any] = (None, None, None)
    try:
        try:
            yield conn
        except BaseException as exc:
            exc_info = (type(exc), exc, exc.__traceback__)
            raise
        finally:
            get_ac = getattr(conn, "get_autocommit", None)
            needs_reset = (not callable(get_ac)) or (not bool(get_ac()))
            if needs_reset:
                try:
                    await conn.rollback()
                    await conn.autocommit(True)
                except Exception:  # noqa: BLE001
                    safe_close_connection(conn)
    finally:
        await cm.__aexit__(*exc_info)


async def get_db() -> AsyncGenerator[Any, None]:
    """요청 단위 MySQL 커넥션 의존성 (종료 시 미완료 트랜잭션 롤백 및 autocommit 복구)."""
    async with acquire_db() as conn:
        yield conn


async def get_redis() -> AsyncGenerator[StrictRedisWrapper, None]:
    """요청 단위 Fail-Closed StrictRedisWrapper 의존성."""
    if redis_client is None:
        async with _redis_init_lock:
            if redis_client is None:
                try:
                    await init_redis_pool()
                except Exception as exc:
                    logger.error("Redis 커넥션 풀 초기화 실패: %s", type(exc).__name__)
                    raise RedisUnavailableError("Redis 연결을 초기화할 수 없습니다.") from exc

    yield StrictRedisWrapper(
        redis_client,
        breaker=redis_circuit_breaker,
        timeout_seconds=get_settings().REDIS_SOCKET_TIMEOUT,
    )
