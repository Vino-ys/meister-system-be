"""
core/middleware.py - 보안 응답 헤더 미들웨어, CORS 설정 및 전역 예외 핸들러.

- 5종 보안 헤더 강제:
  1. X-Content-Type-Options: nosniff
  2. X-Frame-Options: DENY
  3. Referrer-Policy: no-referrer
  4. Cache-Control: no-store
  5. X-Request-ID
- 전역 예외 핸들러(AppException, RedisUnavailableError, HTTPException,
  RequestValidationError -> 400 VALIDATION_ERROR, Exception -> 500 INTERNAL_SERVER_ERROR)
  모두 SrFormat.fail 표준 8필드 응답을 반환하며 원시 예외/트레이스백 노출을 차단합니다.
"""

from __future__ import annotations

import logging
import re
import uuid
from contextvars import ContextVar
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from core.config import get_settings
from core.exceptions import (
    ERROR_DEFAULT_MESSAGES,
    AppException,
    ErrorCode,
    RedisUnavailableError,
    error_json_response,
)
from core.security import TokenPurpose, decode_token, is_trusted_proxy

logger = logging.getLogger("meister.middleware")

_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_\-.]{1,64}$")
request_id_ctx: ContextVar[str] = ContextVar("request_id", default="-")

_SENSITIVE_LOG_PATHS = (
    "/api/v2/uploads/",
    "/api/v2/admin/audit-logs",
    "/api/v2/admin/users",
    "/api/v2/admin/graduates",
    "/api/v2/notifications/stream",
    "/api/v2/batch/tasks/",
    "/hub/schoolInfo",
    "/hub/classInfo",
)
_SENSITIVE_PATH_QUERY_RE = re.compile(
    r"((?:"
    + "|".join(re.escape(p) for p in _SENSITIVE_LOG_PATHS)
    + r")[^\s?\"'#]*)\?[^\s\"'#]+",
)
_INVITATION_PATH_RE = re.compile(r"(/api/v2/admin/users/invitations/)([^\s?&#\"']+)")
_SENSITIVE_QUERY_PARAM_RE = re.compile(
    r"([?&](?:ticket|token|keyword|search|q|api_key|apikey|key|secret|password|passwd|otp|code)=)([^&#\s\"']+)",
    re.IGNORECASE,
)


def _redact_log_value(value: Any) -> Any:
    """요청 경로/쿼리 문자열 내 일회용 티켓, 토큰, 검색 키워드, 초대코드를 주변 로그 포맷을 훼손하지 않고 마스킹합니다."""
    if not isinstance(value, str):
        cls_name = type(value).__name__
        if cls_name != "URL":
            return value
        raw = str(value)
    else:
        raw = value

    redacted = _SENSITIVE_PATH_QUERY_RE.sub(r"\1", raw)
    redacted = _INVITATION_PATH_RE.sub(r"\1[REDACTED]", redacted)
    redacted = _SENSITIVE_QUERY_PARAM_RE.sub(r"\1[REDACTED]", redacted)
    return redacted


class SensitiveLogFilter(logging.Filter):
    """액세스/HTTP 클라이언트 로그에서 티켓·토큰·검색어·초대코드 평문 노출을 차단하는 코어 필터."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = _redact_log_value(record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(_redact_log_value(value) for value in record.args)
        elif isinstance(record.args, dict):
            record.args = {k: _redact_log_value(v) for k, v in record.args.items()}
        return True


_LOG_FACTORY_INSTALLED = False


def register_sensitive_log_filters() -> None:
    """하위 로거/Uvicorn 핸들러 구성과 무관하게 전역 LogRecordFactory로 마스킹 및 request_id를 적용합니다."""
    global _LOG_FACTORY_INSTALLED
    if not _LOG_FACTORY_INSTALLED:
        prev_factory = logging.getLogRecordFactory()

        def _sanitizing_factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
            record = prev_factory(*args, **kwargs)
            record.request_id = request_id_ctx.get("-")
            if isinstance(record.msg, str):
                record.msg = _redact_log_value(record.msg)
            if isinstance(record.args, tuple):
                record.args = tuple(_redact_log_value(value) for value in record.args)
            elif isinstance(record.args, dict):
                record.args = {k: _redact_log_value(v) for k, v in record.args.items()}
            return record

        logging.setLogRecordFactory(_sanitizing_factory)
        _LOG_FACTORY_INSTALLED = True

    for name in ("httpx", "uvicorn", "uvicorn.access", "meister", "meister.middleware"):
        target_logger = logging.getLogger(name)
        if not any(isinstance(f, SensitiveLogFilter) for f in target_logger.filters):
            target_logger.addFilter(SensitiveLogFilter())
        for handler in target_logger.handlers:
            if not any(isinstance(f, SensitiveLogFilter) for f in handler.filters):
                handler.addFilter(SensitiveLogFilter())


class RequestIdLogFilter(logging.Filter):
    """모든 로그 레코드에 현재 요청의 `request_id`를 주입하는 구조화 로깅 필터."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = request_id_ctx.get("-")
        return True


def _resolve_request_id(raw_value: str | None) -> str:
    if raw_value:
        candidate = raw_value.strip()
        if _SAFE_REQUEST_ID_RE.match(candidate):
            return candidate
    return str(uuid.uuid4())


def apply_security_headers(headers: Any, request_id: str, is_https: bool = False) -> None:
    """응답 헤더 맵에 필수 보안 헤더를 주입합니다."""
    headers["X-Content-Type-Options"] = "nosniff"
    headers["X-Frame-Options"] = "DENY"
    headers["Referrer-Policy"] = "no-referrer"
    headers["Cache-Control"] = "no-store"
    headers["X-Request-ID"] = request_id
    headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; object-src 'none';"
    if is_https:
        headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"


def _extract_last_forwarded_proto(header_values: list[str]) -> str:
    """모든 X-Forwarded-Proto 헤더를 결합한 뒤 신뢰 프록시가 기록한 우측 끝([-1]) 프로토콜을 반환합니다."""
    tokens: list[str] = []
    for raw in header_values:
        for part in raw.split(","):
            cleaned = part.strip().lower()
            if cleaned:
                tokens.append(cleaned)
    return tokens[-1] if tokens else ""


class SecurityHeadersMiddleware:
    """모든 HTTP 응답(예외 응답 포함)에 보안 헤더 및 X-Request-ID를 주입하는 순수 ASGI 미들웨어."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        incoming_rid = ""
        proto_values: list[str] = []
        for h_key, h_val in scope.get("headers") or []:
            key_lower = h_key.lower()
            if key_lower == b"x-request-id" and not incoming_rid:
                incoming_rid = h_val.decode("latin-1", errors="ignore")
            elif key_lower == b"x-forwarded-proto":
                proto_values.append(h_val.decode("latin-1", errors="ignore"))

        request_id = _resolve_request_id(incoming_rid)
        scope.setdefault("state", {})
        if isinstance(scope["state"], dict):
            scope["state"]["request_id"] = request_id

        proto_last = _extract_last_forwarded_proto(proto_values)
        client = scope.get("client")
        client_host = client[0] if isinstance(client, (tuple, list)) and client else None
        is_https = scope.get("scheme") == "https" or (
            proto_last == "https" and is_trusted_proxy(client_host)
        )

        async def send_with_security_headers(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                from starlette.datastructures import MutableHeaders

                mutable_headers = MutableHeaders(scope=message)
                apply_security_headers(mutable_headers, request_id=request_id, is_https=is_https)
            await send(message)

        token = request_id_ctx.set(request_id)
        try:
            await self.app(scope, receive, send_with_security_headers)
        finally:
            request_id_ctx.reset(token)


DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024
UPLOAD_MAX_BODY_BYTES = 51 * 1024 * 1024
_ACCOUNT_UPLOAD_PATHS = frozenset(
    {"/api/v2/admin/users/batch/students", "/api/v2/admin/users/batch/teachers", "/api/v2/submissions/excel"}
)
_UPLOAD_BODY_PATHS = _ACCOUNT_UPLOAD_PATHS | frozenset(
    {
        "/api/v2/uploads",
        "/api/v2/submissions",
        "/api/v2/volunteer/plans",
        "/api/v2/volunteer/records",
        "/api/v2/volunteer/records/upload-excel",
    }
)
_SUBMISSION_RESUBMIT_PATH_RE = re.compile(r"^/api/v2/submissions/[1-9][0-9]{0,9}/resubmit$")
_PRE_AUTH_UPLOAD_PATHS = frozenset({"/api/v2/submissions", "/api/v2/submissions/excel"})


class _BodyTooLargeError(Exception):
    """요청 본문 스트리밍 수신량이 허용 상한을 초과했을 때 내부 중단용 예외."""


def _resolve_body_limit(method: str, path: str) -> int:
    norm_path = path.rstrip("/") or "/"
    if method.upper() == "POST" and (
        norm_path in _UPLOAD_BODY_PATHS
        or norm_path == "/api/v2/admin/promotions/assignments/upload"
        or _SUBMISSION_RESUBMIT_PATH_RE.match(norm_path) is not None
    ):
        if norm_path in _ACCOUNT_UPLOAD_PATHS:
            # Allow multipart headers and fields in addition to the 2 MiB workbook.
            return DEFAULT_MAX_BODY_BYTES + 64 * 1024
        return UPLOAD_MAX_BODY_BYTES
    return DEFAULT_MAX_BODY_BYTES


class RequestBodyLimitMiddleware:
    """파싱/의존성 실행 전 전역 요청 본문 크기 상한을 강제하는 순수 ASGI 미들웨어."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method") or "GET").upper()
        path = str(scope.get("path") or "/")
        limit = _resolve_body_limit(method, path)
        norm_path = path.rstrip("/") or "/"

        # register_middlewares() LIFO 순서상 CORSMiddleware가 최외곽이므로 조기 401/413 응답에도 CORS 헤더가 유지됩니다.
        # UploadGuardRoute/PlanGuardRoute 미적용 업로드 경로는 본문 수신 전 무상태 JWT 서명/만료를 선검증합니다.
        if method == "POST" and (
            norm_path in _PRE_AUTH_UPLOAD_PATHS or _SUBMISSION_RESUBMIT_PATH_RE.match(norm_path) is not None
        ):
            auth_raw = ""
            for h_key, h_val in scope.get("headers") or []:
                if h_key.lower() == b"authorization":
                    auth_raw = h_val.decode("latin-1", errors="ignore").strip()
                    break
            scheme, _, token = auth_raw.partition(" ")
            try:
                if scheme.lower() != "bearer" or not token.strip():
                    raise AppException(ErrorCode.UNAUTHORIZED)
                decode_token(token.strip(), TokenPurpose.ACCESS)
            except AppException as exc:
                resp = error_json_response(
                    status_code=exc.status_code,
                    code=exc.error_code,
                    message=exc.message,
                )
                await resp(scope, receive, send)
                return

        content_length_raw: str | None = None
        for h_key, h_val in scope.get("headers") or []:
            if h_key.lower() == b"content-length":
                content_length_raw = h_val.decode("latin-1", errors="ignore").strip()
                break

        if content_length_raw is not None:
            try:
                content_length = int(content_length_raw)
            except ValueError:
                resp = error_json_response(
                    status_code=400,
                    code=ErrorCode.VALIDATION_ERROR,
                    message="유효하지 않은 Content-Length 헤더입니다.",
                )
                await resp(scope, receive, send)
                return
            if content_length < 0:
                resp = error_json_response(
                    status_code=400,
                    code=ErrorCode.VALIDATION_ERROR,
                    message="유효하지 않은 Content-Length 헤더입니다.",
                )
                await resp(scope, receive, send)
                return
            if content_length > limit:
                resp = error_json_response(
                    status_code=413,
                    code=ErrorCode.FILE_TOO_LARGE,
                    message="요청 본문 크기가 허용 한도를 초과했습니다.",
                )
                await resp(scope, receive, send)
                return

        received = 0
        exceeded = False
        real_response_started = False
        suppressed_inner = False

        async def bounded_receive() -> dict[str, Any]:
            nonlocal received, exceeded
            message = await receive()
            if message.get("type") == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    exceeded = True
                    raise _BodyTooLargeError()
            return message

        async def guarded_send(message: dict[str, Any]) -> None:
            nonlocal real_response_started, suppressed_inner
            if exceeded and not real_response_started:
                suppressed_inner = True
                return
            if message.get("type") == "http.response.start":
                real_response_started = True
            await send(message)

        try:
            await self.app(scope, bounded_receive, guarded_send)
        except _BodyTooLargeError:
            exceeded = True

        if (exceeded or suppressed_inner) and not real_response_started:
            resp = error_json_response(
                status_code=413,
                code=ErrorCode.FILE_TOO_LARGE,
                message="요청 본문 크기가 허용 한도를 초과했습니다.",
            )
            await resp(scope, receive, send)


def _extract_request_id(request: Request) -> str:
    state_rid = getattr(request.state, "request_id", None)
    if isinstance(state_rid, str) and _SAFE_REQUEST_ID_RE.match(state_rid):
        return state_rid
    return _resolve_request_id(request.headers.get("X-Request-ID"))


def _is_https_request(request: Request) -> bool:
    if request.url.scheme == "https":
        return True
    client_host = request.client.host if request.client else None
    if not is_trusted_proxy(client_host):
        return False
    proto_values = (
        list(request.headers.getlist("X-Forwarded-Proto"))
        if hasattr(request.headers, "getlist")
        else ([v] if (v := request.headers.get("X-Forwarded-Proto")) else [])
    )
    return _extract_last_forwarded_proto(proto_values) == "https"


def _with_security_headers(request: Request, response: JSONResponse) -> JSONResponse:
    apply_security_headers(
        response.headers,
        request_id=_extract_request_id(request),
        is_https=_is_https_request(request),
    )
    return response


async def app_exception_handler(request: Request, exc: AppException) -> JSONResponse:
    """AppException을 SrFormat.fail 표준 JSON 응답으로 변환합니다."""
    resp = error_json_response(
        status_code=exc.status_code,
        code=exc.error_code,
        message=exc.message,
    )
    return _with_security_headers(request, resp)


async def redis_unavailable_handler(request: Request, exc: RedisUnavailableError) -> JSONResponse:
    """Redis 장애 또는 서킷 OPEN 시 503 SERVICE_UNAVAILABLE 응답을 반환합니다."""
    resp = error_json_response(
        status_code=503,
        code=ErrorCode.SERVICE_UNAVAILABLE,
        message=exc.message,
    )
    return _with_security_headers(request, resp)


async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
    """FastAPI HTTPException을 SrFormat.fail 표준 JSON 응답으로 변환합니다."""
    if isinstance(exc.detail, dict) and "error" in exc.detail and "status" in exc.detail:
        return _with_security_headers(request, JSONResponse(status_code=exc.status_code, content=exc.detail))
    detail_msg = exc.detail if isinstance(exc.detail, str) and exc.detail else ERROR_DEFAULT_MESSAGES[ErrorCode.HTTP_ERROR]
    resp = error_json_response(
        status_code=exc.status_code,
        code=ErrorCode.HTTP_ERROR,
        message=detail_msg,
    )
    return _with_security_headers(request, resp)


async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    """Pydantic/FastAPI 입력 검증 실패를 400 VALIDATION_ERROR SrFormat.fail 응답으로 변환합니다."""
    errors = exc.errors()
    if errors:
        first = errors[0]
        field = ".".join(str(part) for part in first.get("loc", []) if part != "body")
        msg = str(first.get("msg", "입력 데이터가 올바르지 않습니다."))
        message = f"[{field}] {msg}" if field else msg
    else:
        message = ERROR_DEFAULT_MESSAGES[ErrorCode.VALIDATION_ERROR]
    resp = error_json_response(
        status_code=400,
        code=ErrorCode.VALIDATION_ERROR,
        message=message,
    )
    return _with_security_headers(request, resp)


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """미처리 예외의 원시 문자열 및 스택트레이스를 외부에 절대 노출하지 않고 500을 반환합니다."""
    request_id = _extract_request_id(request)
    logger.critical(
        "[UNHANDLED_EXCEPTION] request_id=%s method=%s path=%s exc_type=%s",
        request_id,
        request.method,
        request.url.path,
        type(exc).__name__,
        exc_info=exc,
    )
    resp = error_json_response(
        status_code=500,
        code=ErrorCode.INTERNAL_SERVER_ERROR,
        message=ERROR_DEFAULT_MESSAGES[ErrorCode.INTERNAL_SERVER_ERROR],
    )
    return _with_security_headers(request, resp)


def register_exception_handlers(app: FastAPI) -> None:
    """FastAPI 앱에 V2 전역 예외 핸들러를 일괄 등록합니다."""
    app.add_exception_handler(RedisUnavailableError, redis_unavailable_handler)
    app.add_exception_handler(AppException, app_exception_handler)
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(HTTPException, http_exception_handler)
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)


def register_middlewares(app: FastAPI) -> None:
    """FastAPI 앱에 본문 제한, 보안 헤더 및 CORS 미들웨어를 등록합니다. (LIFO: CORSMiddleware가 최외곽)"""
    cfg = get_settings()
    origins = list(cfg.CORS_ORIGINS)
    allow_creds = "*" not in origins
    # Starlette add_middleware는 LIFO로 감싸므로 RequestBodyLimit -> SecurityHeaders -> CORSMiddleware 순으로 등록해
    # 413 및 내부 500 예외 응답에도 보안 헤더와 CORS 헤더가 누락되지 않도록 합니다.
    app.add_middleware(RequestBodyLimitMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=allow_creds,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Accept", "Origin", "X-Request-ID", "X-Requested-With"],
    )
