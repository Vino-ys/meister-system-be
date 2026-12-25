"""
core/circuit_breaker.py - 100% Fail-Closed Redis 서킷 브레이커 및 StrictRedisWrapper.

- 슬라이딩 윈도우(5초 내 5회 실패 -> 30초 OPEN -> HALF_OPEN)를 `asyncio.Lock`으로 동기화합니다.
- 장애 또는 서킷 OPEN 시 절대 None/False로 은폐(Fail-Open)하지 않고
  즉시 `RedisUnavailableError` (HTTP 503 SERVICE_UNAVAILABLE)를 발생시킵니다.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from collections.abc import AsyncIterator
from enum import StrEnum
from typing import Any

from core.exceptions import RedisUnavailableError

logger = logging.getLogger("meister.circuit_breaker")


class CircuitState(StrEnum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class CircuitBreaker:
    """슬라이딩 윈도우 기반 비동기 서킷 브레이커."""

    def __init__(
        self,
        name: str = "redis_breaker",
        failure_threshold: int = 5,
        window_seconds: float = 5.0,
        recovery_timeout_sec: float = 30.0,
    ) -> None:
        self.name = name
        self.failure_threshold = failure_threshold
        self.window_seconds = window_seconds
        self.recovery_timeout_sec = recovery_timeout_sec

        self.state: CircuitState = CircuitState.CLOSED
        self._failures: deque[float] = deque()
        self._opened_at: float = 0.0
        self._half_open_in_flight: bool = False
        self._lock = asyncio.Lock()

    def _prune_window(self, now: float) -> None:
        cutoff = now - self.window_seconds
        while self._failures and self._failures[0] < cutoff:
            self._failures.popleft()

    async def ensure_available(self) -> None:
        """서킷 상태를 점검하고 OPEN 상태이면 RedisUnavailableError를 발생시킵니다."""
        async with self._lock:
            now = time.monotonic()
            if self.state == CircuitState.CLOSED:
                return
            if self.state == CircuitState.OPEN:
                if now - self._opened_at >= self.recovery_timeout_sec:
                    self.state = CircuitState.HALF_OPEN
                    self._half_open_in_flight = True
                    logger.info("[%s] 복구 대기시간 경과 -> HALF_OPEN 전이", self.name)
                    return
                raise RedisUnavailableError("Redis 서킷 브레이커가 OPEN 상태입니다.")
            # HALF_OPEN: 단일 시험 호출만 허용하여 Thundering Herd 방지
            if self._half_open_in_flight:
                raise RedisUnavailableError("Redis 서킷 브레이커 복구 시험 중입니다.")
            self._half_open_in_flight = True
            return

    async def release_half_open_probe(self) -> None:
        """HALF_OPEN 프로브가 CancelledError 등으로 중단될 때 영구 잠금을 방지합니다."""
        async with self._lock:
            if self.state == CircuitState.HALF_OPEN:
                self._half_open_in_flight = False

    async def record_success(self) -> None:
        async with self._lock:
            if self.state != CircuitState.CLOSED:
                logger.info("[%s] 서킷 브레이커 복구: %s -> CLOSED", self.name, self.state)
            self.state = CircuitState.CLOSED
            self._half_open_in_flight = False
            self._failures.clear()
            self._opened_at = 0.0

    async def record_failure(self, error: BaseException | None = None) -> None:
        async with self._lock:
            now = time.monotonic()
            if self.state == CircuitState.HALF_OPEN:
                self.state = CircuitState.OPEN
                self._half_open_in_flight = False
                self._opened_at = now
                self._failures.clear()
                logger.error("[%s] HALF_OPEN 시험 호출 실패 -> 즉시 OPEN 재전이 (%s)", self.name, type(error).__name__ if error else "unknown")
                return

            self._prune_window(now)
            self._failures.append(now)
            if len(self._failures) >= self.failure_threshold:
                if self.state != CircuitState.OPEN:
                    logger.error(
                        "[%s] %.1f초 내 %d회 실패 도달 -> OPEN 전이 (%s)",
                        self.name,
                        self.window_seconds,
                        len(self._failures),
                        type(error).__name__ if error else "unknown",
                    )
                self.state = CircuitState.OPEN
                self._opened_at = now


class StrictRedisWrapper:
    """100% Fail-Closed Redis 클라이언트 래퍼."""

    def __init__(
        self,
        raw_redis: Any,
        breaker: CircuitBreaker | None = None,
        timeout_seconds: float = 3.0,
    ) -> None:
        self._raw_redis = raw_redis
        self.breaker = breaker or redis_circuit_breaker
        self.timeout_seconds = timeout_seconds

    async def _execute(self, op_name: str, coro_factory: Any) -> Any:
        if self._raw_redis is None:
            raise RedisUnavailableError("Redis 클라이언트가 초기화되지 않았습니다.")
        await self.breaker.ensure_available()
        settled = False
        try:
            result = await asyncio.wait_for(coro_factory(), timeout=self.timeout_seconds)
            await self.breaker.record_success()
            settled = True
            return result
        except RedisUnavailableError:
            settled = True
            raise
        except Exception as exc:
            await self.breaker.record_failure(exc)
            settled = True
            raise RedisUnavailableError(
                f"Redis 연산({op_name}) 실패로 요청을 안전하게 차단합니다."
            ) from exc
        finally:
            if not settled:
                await self.breaker.release_half_open_probe()

    async def get(self, key: str) -> str | None:
        return await self._execute("get", lambda: self._raw_redis.get(key))

    async def mget(self, *keys: str) -> list[str | None]:
        if not keys:
            return []
        res = await self._execute("mget", lambda: self._raw_redis.mget(*keys))
        return list(res) if res is not None else [None] * len(keys)

    async def set(
        self,
        key: str,
        value: Any,
        nx: bool = False,
        ex: int | None = None,
        px: int | None = None,
    ) -> bool:
        kwargs: dict[str, Any] = {}
        if nx:
            kwargs["nx"] = True
        if ex is not None:
            kwargs["ex"] = ex
        if px is not None:
            kwargs["px"] = px
        res = await self._execute("set", lambda: self._raw_redis.set(key, value, **kwargs))
        return bool(res)

    async def setex(self, key: str, time_sec: int, value: Any) -> bool:
        res = await self._execute("setex", lambda: self._raw_redis.setex(key, time_sec, value))
        return bool(res)

    async def delete(self, *keys: str) -> int:
        if not keys:
            return 0
        res = await self._execute("delete", lambda: self._raw_redis.delete(*keys))
        return int(res or 0)

    async def ttl(self, key: str) -> int:
        res = await self._execute("ttl", lambda: self._raw_redis.ttl(key))
        return int(res)

    async def incr(self, key: str) -> int:
        res = await self._execute("incr", lambda: self._raw_redis.incr(key))
        return int(res)

    async def expire(self, key: str, time_sec: int) -> bool:
        res = await self._execute("expire", lambda: self._raw_redis.expire(key, time_sec))
        return bool(res)

    async def getdel(self, key: str) -> str | None:
        return await self._execute("getdel", lambda: self._raw_redis.getdel(key))

    async def eval(self, script: str, numkeys: int, *keys_and_args: Any) -> Any:
        return await self._execute(
            "eval",
            lambda: self._raw_redis.eval(script, numkeys, *keys_and_args),
        )

    async def keys(self, pattern: str = "*") -> list[str]:
        res = await self._execute("keys", lambda: self._raw_redis.keys(pattern))
        return list(res or [])

    async def scan_iter(
        self,
        match: str | None = None,
        count: int | None = None,
    ) -> AsyncIterator[str]:
        if self._raw_redis is None:
            raise RedisUnavailableError("Redis 클라이언트가 초기화되지 않았습니다.")
        await self.breaker.ensure_available()
        settled = False
        it = self._raw_redis.scan_iter(match=match, count=count).__aiter__()
        try:
            while True:
                try:
                    item = await asyncio.wait_for(it.__anext__(), timeout=self.timeout_seconds)
                except StopAsyncIteration:
                    break
                yield item
            await self.breaker.record_success()
            settled = True
        except RedisUnavailableError:
            settled = True
            raise
        except Exception as exc:
            await self.breaker.record_failure(exc)
            settled = True
            raise RedisUnavailableError("Redis SCAN_ITER 연산 실패") from exc
        finally:
            if not settled:
                await self.breaker.release_half_open_probe()

    async def sadd(self, key: str, *values: Any) -> int:
        if not values:
            return 0
        res = await self._execute("sadd", lambda: self._raw_redis.sadd(key, *values))
        return int(res or 0)

    async def srem(self, key: str, *values: Any) -> int:
        if not values:
            return 0
        res = await self._execute("srem", lambda: self._raw_redis.srem(key, *values))
        return int(res or 0)

    async def smembers(self, key: str) -> set[str]:
        res = await self._execute("smembers", lambda: self._raw_redis.smembers(key))
        out: set[str] = set()
        for item in res or ():
            out.add(item.decode("utf-8") if isinstance(item, bytes) else str(item))
        return out

    async def ping(self) -> bool:
        res = await self._execute("ping", lambda: self._raw_redis.ping())
        return bool(res)


redis_circuit_breaker = CircuitBreaker(
    name="redis_service",
    failure_threshold=5,
    window_seconds=5.0,
    recovery_timeout_sec=30.0,
)
