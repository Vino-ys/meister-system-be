"""
routers/uploads.py - 파일 업로드 및 60초 1회용 다운로드 티켓 스트리밍 서빙 (STOR-01 ~ STOR-03).
모든 파일 I/O는 `core/storage.py`로 단일 위임합니다 (`BSSM-FILE-005` 준수).
"""

from __future__ import annotations

import contextlib
import inspect
import logging
import math
import time
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile, status
from fastapi.responses import StreamingResponse
from fastapi.routing import APIRoute

from core.audit import AuditAction, record_audit_log
from core.authorization import Actor, authorize_file_ownership, get_current_user, http_bearer
from core.circuit_breaker import StrictRedisWrapper
from core.config import get_settings
from core.database import acquire_db, get_db, get_redis
from core.exceptions import AppException, ErrorCode
from core.security import (
    TokenPurpose,
    blacklist_token,
    check_rate_limit,
    consume_download_ticket,
    create_download_ticket,
    decode_token,
    get_client_ip,
    is_ip_in_allowlist,
)
from core.storage import delete_upload_files_safely, open_download_stream, save_upload_file
from schemas.auth import UploadFileResponse, UploadTicketRequest, UploadTicketResponse
from schemas.common import SrFormat
from services.partd_sessions import bind_export_session, verify_export_session


async def _check_revocation_in_redis(
    redis: Any,
    *,
    user_uuid: str,
    jti: str,
    iat: float | None,
) -> tuple[Any, Any, Any, Any]:
    """단일 MGET으로 블랙리스트/전역폐기/예외/유휴 시각을 조회하고 폐기 여부를 Fail-Closed 검증합니다."""
    if jti:
        blacklisted, revoked_raw, exempt_raw, last_active_raw = await redis.mget(
            f"blacklist:{jti}",
            f"user_token_revoked_at:{user_uuid}",
            f"token_exempt:{jti}",
            f"session_last_active:{jti}",
        )
    else:
        blacklisted, exempt_raw, last_active_raw = None, None, None
        revoked_raw = await redis.get(f"user_token_revoked_at:{user_uuid}")

    if blacklisted:
        raise AppException(ErrorCode.UNAUTHORIZED, "로그아웃되었거나 폐기된 토큰입니다.")

    if revoked_raw is not None:
        revoked_str = (
            revoked_raw.decode("utf-8") if isinstance(revoked_raw, bytes) else str(revoked_raw)
        ).strip()
        try:
            revoked_at = float(revoked_str)
        except ValueError as exc:
            raise AppException(ErrorCode.TOKEN_REVOKED) from exc
        if not math.isfinite(revoked_at):
            raise AppException(ErrorCode.TOKEN_REVOKED)
        if iat is None or iat <= revoked_at:
            exempt_valid = False
            if jti and exempt_raw is not None:
                exempt_str = (
                    exempt_raw.decode("utf-8") if isinstance(exempt_raw, bytes) else str(exempt_raw)
                ).strip()
                if exempt_str and exempt_str != "1":
                    try:
                        exempt_ts = float(exempt_str)
                        exempt_valid = math.isfinite(exempt_ts) and revoked_at <= exempt_ts
                    except ValueError:
                        exempt_valid = False
            if not exempt_valid:
                raise AppException(ErrorCode.TOKEN_REVOKED)

    return blacklisted, revoked_raw, exempt_raw, last_active_raw


logger = logging.getLogger("meister.uploads")


def _parse_quota_int(raw_val: Any) -> int | None:
    """Redis 일일 쿼터 카운터 값을 정수로 파싱합니다 (비정상 값 시 None 반환)."""
    if raw_val is None:
        return None
    text = raw_val.decode("utf-8") if isinstance(raw_val, bytes) else str(raw_val)
    try:
        return int(text.strip())
    except ValueError:
        return None


async def _write_pre_parse_audit(
    request: Request,
    *,
    actor: dict[str, Any],
    action_type: AuditAction,
    target_type: str,
    target_id: str | None,
    ip_address: str,
    details: dict[str, Any] | None = None,
) -> None:
    """사전 가드 차단 시에만 지연 DB 커넥션을 열어 감사 로그를 기록합니다."""
    db_provider = request.app.dependency_overrides.get(get_db, get_db)
    db_gen = db_provider()
    try:
        if inspect.isasyncgen(db_gen):
            conn = await anext(db_gen)
        elif inspect.isawaitable(db_gen):
            conn = await db_gen
        else:
            conn = db_gen
        await record_audit_log(
            conn,
            actor=actor,
            action_type=action_type,
            target_type=target_type,
            target_id=target_id,
            ip_address=ip_address,
            details=details,
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("업로드 사전 가드 감사 로그 기록 실패: %s", type(exc).__name__)
    finally:
        if inspect.isasyncgen(db_gen):
            with contextlib.suppress(Exception):
                await db_gen.aclose()


async def _pre_parse_upload_guard(request: Request) -> None:
    """51MB multipart 파싱 전 JWT 서명·폐기·유휴 타임아웃·관리자 IP·Rate Limit·일일 쿼터를 Fail-Closed 선검증합니다."""
    credentials = await http_bearer(request)
    if not credentials or not credentials.credentials:
        raise AppException(ErrorCode.UNAUTHORIZED, "인증 토큰이 누락되었거나 Bearer 형식이 아닙니다.")
    payload = decode_token(credentials.credentials, TokenPurpose.ACCESS)
    user_uuid = str(payload["sub"])
    jti = str(payload["jti"])
    iat = float(payload["iat"])
    exp = int(float(payload["exp"]))
    actor_id = str(payload["id"]) if payload.get("id") is not None else None
    actor_role = str(payload.get("role") or "system").strip().lower()
    client_ip = get_client_ip(request)

    provider = request.app.dependency_overrides.get(get_redis, get_redis)
    gen = provider()
    redis = None
    try:
        if inspect.isasyncgen(gen):
            redis = await anext(gen)
        elif inspect.isawaitable(gen):
            redis = await gen
        else:
            redis = gen

        _, _, _, last_active_raw = await _check_revocation_in_redis(
            redis,
            user_uuid=user_uuid,
            jti=jti,
            iat=iat,
        )

        cfg = get_settings()
        now_ts = time.time()
        if cfg.SESSION_IDLE_TIMEOUT_MINUTES > 0:
            remaining_ttl = max(1, int(exp - now_ts))
            if last_active_raw is not None:
                last_str = (
                    last_active_raw.decode("utf-8")
                    if isinstance(last_active_raw, bytes)
                    else str(last_active_raw)
                ).strip()
                try:
                    last_active = float(last_str)
                except ValueError as exc:
                    raise AppException(
                        ErrorCode.UNAUTHORIZED, "유효하지 않은 세션 상태입니다. 다시 로그인해주세요."
                    ) from exc
                if not math.isfinite(last_active):
                    raise AppException(
                        ErrorCode.UNAUTHORIZED, "유효하지 않은 세션 상태입니다. 다시 로그인해주세요."
                    )
            else:
                last_active = iat
            if now_ts - last_active > cfg.SESSION_IDLE_TIMEOUT_MINUTES * 60:
                await blacklist_token(redis, jti, remaining_ttl)
                await _write_pre_parse_audit(
                    request,
                    actor={"uuid": user_uuid, "id": actor_id, "role": actor_role},
                    action_type=AuditAction.SESSION_IDLE_TIMEOUT,
                    target_type="session",
                    target_id=jti,
                    ip_address=client_ip,
                    details={"idle_timeout_minutes": cfg.SESSION_IDLE_TIMEOUT_MINUTES},
                )
                raise AppException(
                    ErrorCode.UNAUTHORIZED,
                    "일정 시간 동안 활동이 없어 자동으로 접속이 차단되었습니다. 다시 로그인해주세요.",
                )

        if actor_role == "admin" and cfg.ADMIN_ALLOWED_IPS and not is_ip_in_allowlist(client_ip, cfg.ADMIN_ALLOWED_IPS):
            await _write_pre_parse_audit(
                request,
                actor={"uuid": user_uuid, "id": actor_id, "role": actor_role},
                action_type=AuditAction.ADMIN_IP_DENIED,
                target_type="admin_access",
                target_id=request.url.path,
                ip_address=client_ip,
                details={"path": request.url.path, "method": request.method},
            )
            raise AppException(
                ErrorCode.FORBIDDEN,
                "허용되지 않은 IP 주소에서는 관리자 기능에 접근할 수 없습니다.",
            )

        # 분당 업로드 Rate Limit 및 일일 쿼터 소진 여부를 51MB 멀티파트 파싱 전에 선차단
        await check_rate_limit(redis, f"rl:upload:{user_uuid}", limit=10, window_seconds=60)
        request.state._upload_rl_checked = True

        cnt_raw, bytes_raw = await redis.mget(
            f"quota:upload:count:{user_uuid}",
            f"quota:upload:bytes:{user_uuid}",
        )
        if cnt_raw is not None:
            parsed_cnt = _parse_quota_int(cnt_raw)
            if parsed_cnt is None or parsed_cnt >= _DAILY_UPLOAD_COUNT_LIMIT:
                raise AppException(ErrorCode.RATE_LIMIT_EXCEEDED)
        if bytes_raw is not None:
            parsed_bytes = _parse_quota_int(bytes_raw)
            if parsed_bytes is None or parsed_bytes >= _DAILY_UPLOAD_BYTES_LIMIT:
                raise AppException(ErrorCode.RATE_LIMIT_EXCEEDED, "일일 파일 업로드 용량 한도를 초과했습니다.")
    finally:
        if inspect.isasyncgen(gen):
            with contextlib.suppress(Exception):
                await gen.aclose()


class UploadGuardRoute(APIRoute):
    """POST /api/v2/uploads multipart 파싱 전 JWT 서명·세션 폐기·Rate Limit을 선검증합니다."""

    def get_route_handler(self):
        handler = super().get_route_handler()

        async def guarded(request: Request):
            if (
                request.method == "POST"
                and request.url.path.rstrip("/") == "/api/v2/uploads"
                and get_current_user not in request.app.dependency_overrides
            ):
                await _pre_parse_upload_guard(request)
            return await handler(request)

        return guarded


uploads_router = APIRouter(
    prefix="/uploads",
    tags=["Part A - Platform & Auth"],
    route_class=UploadGuardRoute,
)
_ADMIN_ONLY_UPLOAD_CATEGORIES = frozenset({"system", "exports"})
_DAILY_UPLOAD_COUNT_LIMIT = 100
_DAILY_UPLOAD_BYTES_LIMIT = 500 * 1024 * 1024  # 500MB / day / user

_LUA_CONSUME_UPLOAD_BYTES = """
local cur = tonumber(redis.call('GET', KEYS[1]) or '0')
local inc = tonumber(ARGV[1])
local lim = tonumber(ARGV[2])
local ttl_sec = tonumber(ARGV[3])
if cur + inc > lim then
    return -1
end
local nxt = redis.call('INCRBY', KEYS[1], inc)
if redis.call('TTL', KEYS[1]) < 0 then
    redis.call('EXPIRE', KEYS[1], ttl_sec)
end
return nxt
"""


@uploads_router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    response_model=SrFormat[UploadFileResponse],
)
async def upload_file(
    request: Request,
    file: UploadFile = File(..., description="업로드할 파일 (최대 50MB, 19종 확장자 및 매직바이트 검증)"),
    category: str = Form(
        default="submissions", description="업로드 도메인 (submissions | volunteer_plans | volunteer_records)"
    ),
    actor: Actor = Depends(get_current_user),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> SrFormat[UploadFileResponse]:
    """[STOR-01] 증빙 및 서류 파일 업로드 (50MB / 19종 확장자 / 32바이트 매직바이트 / Rate Limit / 일일 쿼터 / 카테고리 RBAC 검증)."""
    if not getattr(request.state, "_upload_rl_checked", False):
        await check_rate_limit(redis, f"rl:upload:{actor.uuid}", limit=10, window_seconds=60)
    await check_rate_limit(
        redis,
        f"quota:upload:count:{actor.uuid}",
        limit=_DAILY_UPLOAD_COUNT_LIMIT,
        window_seconds=86400,
    )
    daily_bytes_key = f"quota:upload:bytes:{actor.uuid}"
    current_bytes_raw = await redis.get(daily_bytes_key)
    if current_bytes_raw is not None:
        current_bytes = _parse_quota_int(current_bytes_raw)
        if current_bytes is None or current_bytes >= _DAILY_UPLOAD_BYTES_LIMIT:
            raise AppException(ErrorCode.RATE_LIMIT_EXCEEDED, "일일 파일 업로드 용량 한도를 초과했습니다.")

    norm_category = (category or "submissions").strip().lower()
    if norm_category in _ADMIN_ONLY_UPLOAD_CATEGORIES and actor.role != "admin":
        raise AppException(ErrorCode.FORBIDDEN, "해당 카테고리에 파일을 업로드할 권한이 없습니다.")

    saved = await save_upload_file(file, category=norm_category)
    updated_bytes = await redis.eval(
        _LUA_CONSUME_UPLOAD_BYTES,
        1,
        daily_bytes_key,
        int(saved["file_size"]),
        _DAILY_UPLOAD_BYTES_LIMIT,
        86400,
    )
    if int(updated_bytes) < 0:
        await delete_upload_files_safely([str(saved["file_path"])])
        raise AppException(ErrorCode.RATE_LIMIT_EXCEEDED, "일일 파일 업로드 용량 한도를 초과했습니다.")

    await record_audit_log(
        conn,
        actor=actor,
        action_type="FILE_UPLOAD",
        target_type="uploads",
        target_id=saved["relative_path"],
        target_name=saved["original_filename"],
        ip_address=get_client_ip(request),
        details={"category": category, "file_size": saved["file_size"]},
    )

    return SrFormat.ok(
        data=UploadFileResponse(
            file_path=saved["relative_path"],
            original_filename=saved["original_filename"],
            file_size=saved["file_size"],
            content_type=saved["content_type"],
        ),
        message="파일이 성공적으로 업로드되었습니다.",
        status_code=201,
    )


@uploads_router.post(
    "/ticket",
    response_model=SrFormat[UploadTicketResponse],
)
async def issue_upload_ticket(
    req: UploadTicketRequest,
    request: Request,
    actor: Actor = Depends(get_current_user),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> SrFormat[UploadTicketResponse]:
    """[STOR-02] 파일 소유권 및 학급 스코프 검증 후 60초 일회용 다운로드 티켓 발급."""
    await check_rate_limit(redis, f"rl:upload_ticket:{actor.uuid}", limit=60, window_seconds=60)
    await authorize_file_ownership(actor, req.file_path, conn, request=request)

    clean_rel = req.file_path.strip().replace("\\", "/").lstrip("/")
    clean_rel = clean_rel.removeprefix("uploads/")

    ticket = await create_download_ticket(
        redis,
        user_uuid=actor.uuid,
        role=actor.role,
        file_path=clean_rel,
        ttl_seconds=60,
        actor_id=actor.id,
        reason=req.reason,
        jti=actor.jti,
        iat=actor.iat,
    )
    if clean_rel.startswith("exports/"):
        await bind_export_session(redis, ticket, actor)
    await record_audit_log(
        conn,
        actor=actor,
        action_type=AuditAction.FILE_DOWNLOAD_TICKET,
        target_type="uploads",
        target_id=clean_rel,
        ip_address=get_client_ip(request),
        details={"reason": req.reason},
    )
    return SrFormat.ok(
        data=UploadTicketResponse(
            ticket=ticket,
            download_url=f"/api/v2/uploads/{clean_rel}?ticket={ticket}",
            expires_in=60,
        ),
        message="다운로드 티켓이 발급되었습니다. (유효시간: 60초, 1회용)",
    )


@uploads_router.get("/{file_path:path}")
async def download_with_ticket(
    file_path: str,
    request: Request,
    ticket: str = Query(..., min_length=1, description="60초 일회용 다운로드 티켓"),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> StreamingResponse:
    """[STOR-03] IP Rate Limit + Redis Lua 원자적 1회 소비 티켓 검증 후 파일 스트리밍 다운로드."""
    client_ip = get_client_ip(request)
    await check_rate_limit(redis, f"rl:upload_download:{client_ip}", limit=120, window_seconds=60)
    ticket_data = await consume_download_ticket(redis, ticket, file_path)
    if ticket_data["file_path"].startswith("exports/"):
        await verify_export_session(redis, ticket, ticket_data, request)

    ticket_uuid = str(ticket_data.get("uuid") or "").strip()
    ticket_role = str(ticket_data.get("role") or "system").strip().lower()
    ticket_jti = str(ticket_data.get("jti") or "").strip()
    ticket_iat: float | None = None
    raw_iat = ticket_data.get("iat")
    if raw_iat is not None:
        try:
            parsed_iat = float(raw_iat)
            if math.isfinite(parsed_iat):
                ticket_iat = parsed_iat
        except (ValueError, TypeError):
            ticket_iat = None
    elif ticket_data.get("created_at"):
        try:
            ticket_iat = datetime.fromisoformat(str(ticket_data["created_at"])).timestamp()
        except ValueError:
            ticket_iat = None

    # L-02: 티켓 발급 후 로그아웃·전역 세션 폐기(token_exempt 포함) 및 유휴 만료 재검증
    if ticket_uuid:
        _, _, _, last_active_raw = await _check_revocation_in_redis(
            redis,
            user_uuid=ticket_uuid,
            jti=ticket_jti,
            iat=ticket_iat,
        )
        cfg_idle = get_settings().SESSION_IDLE_TIMEOUT_MINUTES
        if cfg_idle > 0 and ticket_jti:
            if last_active_raw is not None:
                last_str = (
                    last_active_raw.decode("utf-8") if isinstance(last_active_raw, bytes) else str(last_active_raw)
                ).strip()
                try:
                    last_ts = float(last_str)
                except ValueError as exc:
                    raise AppException(ErrorCode.UNAUTHORIZED) from exc
                if not math.isfinite(last_ts):
                    raise AppException(ErrorCode.UNAUTHORIZED)
            else:
                last_ts = ticket_iat if ticket_iat is not None else time.time()
            if time.time() - last_ts > cfg_idle * 60:
                raise AppException(ErrorCode.UNAUTHORIZED, "일정 시간 동안 활동이 없어 세션이 만료되었습니다.")

    # L-02: 관리자 다운로드 티켓 소비 시에도 ADMIN_ALLOWED_IPS 재검증
    cfg = get_settings()
    if ticket_role == "admin" and cfg.ADMIN_ALLOWED_IPS and not is_ip_in_allowlist(client_ip, cfg.ADMIN_ALLOWED_IPS):
        async with acquire_db(request=request) as conn:
            await record_audit_log(
                conn,
                actor={
                    "uuid": ticket_uuid or None,
                    "id": ticket_data.get("actor_id"),
                    "role": ticket_role,
                },
                action_type=AuditAction.ADMIN_IP_DENIED,
                target_type="admin_access",
                target_id=request.url.path,
                ip_address=client_ip,
                details={"path": request.url.path, "method": request.method},
            )
        raise AppException(
            ErrorCode.FORBIDDEN,
            "허용되지 않은 IP 주소에서는 관리자 기능에 접근할 수 없습니다.",
        )
    async with acquire_db(request=request) as conn:
        await record_audit_log(
            conn,
            actor={
                "uuid": ticket_data.get("uuid"),
                "id": ticket_data.get("actor_id"),
                "role": ticket_data.get("role") or "system",
            },
            action_type=AuditAction.FILE_DOWNLOAD,
            target_type="uploads",
            target_id=ticket_data.get("file_path") or file_path,
            ip_address=client_ip,
            details={"reason": ticket_data.get("reason")},
        )
    norm_target = (
        str(ticket_data.get("file_path") or file_path)
        .strip()
        .replace("\\", "/")
        .lstrip("/")
        .removeprefix("uploads/")
    )
    # H-03: 1회용 NEIS·통계 PII 내보내기(exports/) 파일은 스트리밍 직후 즉시 물리 삭제
    return open_download_stream(file_path, delete_after_download=norm_target.startswith("exports/"))
