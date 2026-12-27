"""입력 검증 및 multipart 파싱 전에 요청 예산과 스트리밍 크기를 검사합니다."""

from contextlib import AsyncExitStack, aclosing

from fastapi import Request
from fastapi.routing import APIRoute
from starlette.formparsers import MultiPartException

from core.authorization import _require_access_credentials, get_current_user, http_bearer
from core.database import get_redis
from core.exceptions import AppException, ErrorCode
from core.security import check_rate_limit
from services.volunteer_db import get_plan_database

# 50 MiB 파일 + multipart/DTO 여유. 파일 자체의 50 MiB 검사는 core/storage가 유지합니다.
MAX_PLAN_BODY = 51 * 1024 * 1024


class PlanGuardRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()

        async def guarded(request: Request):
            credentials = await _require_access_credentials(credentials=await http_bearer(request))
            async with AsyncExitStack() as stack:
                overrides = request.app.dependency_overrides
                database_dependency = overrides.get(get_plan_database, get_plan_database)
                conn = await stack.enter_async_context(database_dependency()())
                async with aclosing(overrides.get(get_redis, get_redis)()) as stream:
                    redis = await anext(stream)
                    actor = await get_current_user(request=request, credentials=credentials, conn=conn, redis=redis)
                    request.state.volunteer_actor = actor
                    await check_rate_limit(redis, f"rl:volunteer:requests:{actor.uuid}", limit=60, window_seconds=60)
                    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
                        await check_rate_limit(redis, f"rl:volunteer:writes:{actor.uuid}", limit=20, window_seconds=60)
                # 파일 처리와 요청 본문 수신 중에는 인증 연결을 반환합니다.
                if self.body_field is None:
                    request.state.volunteer_connection = conn
                    return await dispatch(request)
            return await dispatch(request)

        async def dispatch(request: Request):
            length = request.headers.get("content-length")
            if length is not None:
                try:
                    size = int(length)
                except ValueError as exc:
                    raise AppException(ErrorCode.VALIDATION_ERROR) from exc
                if size < 0:
                    raise AppException(ErrorCode.VALIDATION_ERROR)
                if size > MAX_PLAN_BODY:
                    raise AppException(ErrorCode.FILE_TOO_LARGE)
            receive = request._receive
            received = 0

            async def bounded_receive():
                nonlocal received
                message = await receive()
                if message["type"] == "http.request":
                    received += len(message.get("body", b""))
                    if received > MAX_PLAN_BODY:
                        if request.headers.get("content-type", "").startswith("multipart/form-data"):
                            # 파서의 예외 정리 경로에서 열린 임시 파일도 닫습니다.
                            raise MultiPartException("Request body too large")
                        raise AppException(ErrorCode.FILE_TOO_LARGE)
                return message

            request._receive = bounded_receive
            try:
                return await handler(request)
            except Exception:
                # FastAPI가 파싱 예외를 400으로 변환해도 원래 크기 오류를 보존합니다.
                if received > MAX_PLAN_BODY:
                    raise AppException(ErrorCode.FILE_TOO_LARGE) from None
                raise

        return guarded
