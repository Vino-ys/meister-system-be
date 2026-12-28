"""
routers/auth.py - Part A 인증 · 세션 · OTP · 회원가입 엔드포인트 (AUTH-01 ~ AUTH-11).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import secrets
import time
import uuid
from typing import Any

from fastapi import APIRouter, Body, Depends, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

try:
    from asyncmy.cursors import DictCursor
except (ImportError, ModuleNotFoundError):  # pragma: no cover
    DictCursor = None  # type: ignore

from core.audit import AuditAction, record_audit_log
from core.authorization import (
    VALID_TEACHER_POSITIONS,
    Actor,
    authenticate_bearer_token,
    get_current_user,
    get_current_user_allow_must_change,
    normalize_role,
    role_to_code,
)
from core.circuit_breaker import StrictRedisWrapper
from core.config import get_settings
from core.database import acquire_db, get_db, get_redis, restore_autocommit_or_close, rollback_or_close
from core.email import mask_email, send_otp_email, validate_email_format
from core.exceptions import AppException, ErrorCode, RedisUnavailableError
from core.name_utils import (
    PLACEHOLDER_EMAIL_DOMAIN,
    derive_login_id_from_email,
    is_placeholder_email,
    is_placeholder_login_id,
    strip_homonym_suffix,
)
from core.security import (
    TokenPurpose,
    blacklist_token,
    check_rate_limit,
    constant_time_equals,
    consume_one_time_key,
    consume_refresh_token_rtr,
    create_access_token,
    create_purpose_token,
    create_refresh_token,
    decode_token,
    ensure_password_complexity,
    get_client_ip,
    hash_password,
    increment_counter_with_ttl,
    is_ip_in_allowlist,
    revoke_all_user_tokens,
    revoke_single_refresh_token,
    sha256_hex,
    store_refresh_token,
    touch_session_activity,
    verify_and_track_otp_attempt,
    verify_dummy_password,
    verify_password,
)
from schemas.auth import (
    ChangeEmailRequest,
    ChangePasswordRequest,
    ForceChangePasswordRequest,
    ForgotPasswordRequest,
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    RegisterRequest,
    SendOtpRequest,
    VerifyOtpRequest,
)
from schemas.common import SrFormat, now_kst_iso
from services.account_imports import INVITE_ONLY_MARKER

auth_router = APIRouter(prefix="/auth", tags=["Part A - Platform & Auth"])
logger = logging.getLogger("meister.auth")
_optional_bearer = HTTPBearer(auto_error=False)


def _cursor_kwargs() -> dict[str, Any]:
    return {"cursor": DictCursor} if DictCursor is not None else {}


async def _handle_password_verify_failure(
    conn: Any,
    redis: StrictRedisWrapper,
    actor: Actor,
    *,
    action_type: AuditAction,
    client_ip: str,
) -> None:
    """인증된 사용자의 현재 비밀번호 확인 실패 누적 시 5회 도달하면 전 세션을 무효화합니다."""
    fail_count = await increment_counter_with_ttl(redis, f"pw_verify_fail:{actor.uuid}", 900)
    await record_audit_log(
        conn,
        actor=actor,
        action_type=action_type,
        target_type="users",
        target_id=actor.uuid,
        target_name=actor.name,
        ip_address=client_ip,
        details={"fail_count": fail_count},
    )
    if fail_count >= 5:
        await revoke_all_user_tokens(redis, actor.uuid, current_jti=actor.jti)
        raise AppException(
            ErrorCode.RATE_LIMIT_EXCEEDED,
            "비밀번호 확인 실패 횟수를 초과하여 보안상 세션이 만료되었습니다. 다시 로그인해주세요.",
        )
    raise AppException(ErrorCode.UNAUTHORIZED, "현재 비밀번호가 일치하지 않습니다.")


async def _load_login_profile(conn: Any, user_row: dict[str, Any]) -> dict[str, Any]:
    role_str = normalize_role(user_row["role"])
    role_code = role_to_code(role_str)
    profile: dict[str, Any] = {
        "uuid": user_row["uuid"],
        "id": user_row["id"],
        "name": user_row["id"],
        "email": user_row.get("email"),
        "role": role_str,
        "role_code": role_code,
        "must_change_password": bool(user_row.get("must_change_password")),
    }
    async with conn.cursor(**_cursor_kwargs()) as cur:
        if role_str == "student":
            await cur.execute(
                """
                SELECT student_id, name, email
                FROM students
                WHERE uuid = %s AND COALESCE(is_deleted, FALSE) = FALSE
                LIMIT 1
                """,
                (user_row["uuid"],),
            )
            st = await cur.fetchone()
            if not st:
                raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않거나 삭제된 학생 계정입니다.")
            profile["student_id"] = st["student_id"]
            profile["name"] = st["name"]
            if not profile["email"]:
                profile["email"] = st.get("email")
            await cur.execute(
                """
                SELECT sar.grade, sar.class AS class_no, sar.number
                FROM student_academic_records sar
                JOIN academic_years ay ON sar.year_id = ay.year_id
                WHERE sar.student_id = %s
                ORDER BY ay.is_activated DESC, ay.year DESC
                LIMIT 1
                """,
                (st["student_id"],),
            )
            rec = await cur.fetchone()
            if rec:
                profile["grade"] = rec.get("grade")
                profile["class_no"] = rec.get("class_no")
                profile["number"] = rec.get("number")
        else:
            await cur.execute(
                """
                SELECT teachers_id, name, position, grade, class AS class_no, email
                FROM teachers
                WHERE uuid = %s AND COALESCE(is_deleted, FALSE) = FALSE
                LIMIT 1
                """,
                (user_row["uuid"],),
            )
            tc = await cur.fetchone()
            if role_str == "teacher" and not tc:
                raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않거나 삭제된 교사 계정입니다.")
            if tc:
                t_id = tc["teachers_id"]
                profile["teacher_id"] = t_id
                profile["name"] = tc["name"]
                if not profile["email"]:
                    profile["email"] = tc.get("email")

                # 현 활성 학년도 teacher_yearly_assignments가 없으면 구 직책/학급으로 폴백하지 않음
                position = "일반교사"
                t_grade = None
                t_class = None

                await cur.execute(
                    """
                    SELECT tya.position, tya.grade, tya.class AS class_no
                    FROM teacher_yearly_assignments tya
                    JOIN academic_years ay ON tya.year_id = ay.year_id
                    WHERE tya.teacher_id = %s AND tya.is_active = TRUE AND ay.status = 'ACTIVE'
                    LIMIT 1
                    """,
                    (t_id,),
                )
                tya = await cur.fetchone()
                if tya:
                    position = (tya.get("position") or "일반교사").strip()
                    t_grade = tya.get("grade")
                    t_class = tya.get("class_no")

                if position not in VALID_TEACHER_POSITIONS:
                    position = "일반교사"
                    t_grade = None
                    t_class = None

                await cur.execute(
                    "SELECT permission_code FROM teacher_delegated_permissions WHERE teacher_id = %s",
                    (t_id,),
                )
                perms = await cur.fetchall() or []
                profile["position"] = position
                profile["delegated_permissions"] = [
                    p["permission_code"] for p in perms if p.get("permission_code")
                ]
                profile["grade"] = t_grade
                profile["class_no"] = t_class

    return profile


@auth_router.post("/login")
async def login(
    req: LoginRequest,
    request: Request,
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """[AUTH-01] 사용자 로그인 (IP Rate Limit, DUMMY_HASH 타이밍 방어, Access+Refresh 발급)."""
    client_ip = get_client_ip(request)
    await check_rate_limit(redis, f"rate_limit:login:{client_ip}", limit=20, window_seconds=60)

    identifier = req.username.strip()
    async with conn.cursor(**_cursor_kwargs()) as cur:
        await cur.execute(
            """
            SELECT uuid, id, password, email, role, must_change_password, is_deleted
            FROM users
            WHERE (id = %s OR email = %s)
            LIMIT 1
            """,
            (identifier, identifier),
        )
        u_row = await cur.fetchone()

    if not u_row or bool(u_row.get("is_deleted")):
        # 미존재/삭제 계정에도 동일 5회 잠금(429) 정책을 적용해 429/401 기반 계정 열거 오라클을 제거합니다.
        ident_hash = sha256_hex(identifier.lower())
        ghost_lockout_key = f"login_lockout:unknown:{ident_hash}"
        ghost_fail_key = f"login_fail:unknown:{ident_hash}"
        if await redis.get(ghost_lockout_key):
            await verify_dummy_password(req.password)
            await record_audit_log(
                conn,
                actor={"uuid": None, "id": None, "role": "anonymous"},
                action_type=AuditAction.LOGIN_FAILED,
                target_type="users",
                target_id=f"unknown:{ident_hash[:16]}",
                ip_address=client_ip,
                details={"locked": True},
            )
            raise AppException(
                ErrorCode.RATE_LIMIT_EXCEEDED,
                "로그인 실패 횟수를 초과하여 계정이 일시 잠금되었습니다. 15분 후 다시 시도해주세요.",
            )
        await verify_dummy_password(req.password)
        ghost_fail_count = await increment_counter_with_ttl(redis, ghost_fail_key, 900)
        if ghost_fail_count >= 5:
            await redis.setex(ghost_lockout_key, 900, "1")
        await record_audit_log(
            conn,
            actor={"uuid": None, "id": None, "role": "anonymous"},
            action_type=AuditAction.LOGIN_FAILED,
            target_type="users",
            target_id=f"unknown:{ident_hash[:16]}",
            ip_address=client_ip,
            details={"fail_count": ghost_fail_count},
        )
        if ghost_fail_count >= 5:
            raise AppException(
                ErrorCode.RATE_LIMIT_EXCEEDED,
                "로그인 실패 횟수를 초과하여 계정이 일시 잠금되었습니다. 15분 후 다시 시도해주세요.",
            )
        raise AppException(ErrorCode.UNAUTHORIZED, "아이디 또는 비밀번호가 일치하지 않습니다.")

    role_str = normalize_role(u_row["role"])
    cfg = get_settings()
    if role_str == "admin" and cfg.ADMIN_ALLOWED_IPS and not is_ip_in_allowlist(client_ip, cfg.ADMIN_ALLOWED_IPS):
        # H-02: 비인가 IP의 관리자 로그인 시 비밀번호 일치 여부와 무관하게 타이밍 균일화 후 일괄 차단
        await verify_dummy_password(req.password)
        await record_audit_log(
            conn,
            actor={"uuid": u_row["uuid"], "id": u_row["id"], "role": role_str},
            action_type=AuditAction.ADMIN_IP_DENIED,
            target_type="admin_access",
            target_id=request.url.path,
            ip_address=client_ip,
            details={"path": request.url.path, "method": request.method},
        )
        raise AppException(
            ErrorCode.UNAUTHORIZED,
            "아이디 또는 비밀번호가 일치하지 않습니다.",
        )

    lockout_key = f"login_lockout:{u_row['uuid']}"
    fail_count_key = f"login_fail:{u_row['uuid']}"
    if await redis.get(lockout_key):
        await verify_dummy_password(req.password)
        await record_audit_log(
            conn,
            actor={"uuid": u_row["uuid"], "id": u_row["id"], "role": role_str},
            action_type=AuditAction.LOGIN_FAILED,
            target_type="users",
            target_id=u_row["uuid"],
            ip_address=client_ip,
            details={"locked": True},
        )
        raise AppException(
            ErrorCode.RATE_LIMIT_EXCEEDED,
            "로그인 실패 횟수를 초과하여 계정이 일시 잠금되었습니다. 15분 후 다시 시도해주세요.",
        )

    valid = await verify_password(req.password, u_row.get("password"))
    if not valid:
        fail_count = await increment_counter_with_ttl(redis, fail_count_key, 900)
        if fail_count >= 5:
            await redis.setex(lockout_key, 900, "1")
        await record_audit_log(
            conn,
            actor={"uuid": u_row["uuid"], "id": u_row["id"], "role": role_str},
            action_type="LOGIN_FAILED",
            target_type="users",
            target_id=u_row["uuid"],
            ip_address=client_ip,
        )
        if fail_count >= 5:
            raise AppException(
                ErrorCode.RATE_LIMIT_EXCEEDED,
                "로그인 실패 횟수를 초과하여 계정이 일시 잠금되었습니다. 15분 후 다시 시도해주세요.",
            )
        raise AppException(ErrorCode.UNAUTHORIZED, "아이디 또는 비밀번호가 일치하지 않습니다.")

    user_profile = await _load_login_profile(conn, u_row)
    await redis.delete(fail_count_key, lockout_key)

    access_jti = str(uuid.uuid4())
    refresh_jti = str(uuid.uuid4())
    sid = str(uuid.uuid4())

    access_token = create_access_token(
        u_row["uuid"],
        login_id=u_row["id"],
        role=role_str,
        jti=access_jti,
        extra_claims={"sid": sid},
    )
    refresh_token = create_refresh_token(u_row["uuid"], jti=refresh_jti, extra_claims={"sid": sid})
    await store_refresh_token(redis, u_row["uuid"], refresh_jti)
    await touch_session_activity(redis, access_jti, cfg.ACCESS_TOKEN_EXPIRE_MINUTES * 60, sid=sid)

    async with conn.cursor(**_cursor_kwargs()) as cur:
        await cur.execute(
            "UPDATE users SET last_login_at = NOW() WHERE uuid = %s",
            (u_row["uuid"],),
        )

    await record_audit_log(
        conn,
        actor=user_profile,
        action_type="LOGIN",
        target_type="users",
        target_id=u_row["uuid"],
        target_name=user_profile.get("name"),
        ip_address=client_ip,
    )

    return SrFormat.ok(
        data={
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "Bearer",
            "expires_in": cfg.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            "user": user_profile,
        },
        message="로그인되었습니다.",
        metadata={"server_time": now_kst_iso()},
    ).model_dump()


@auth_router.post("/refresh")
async def refresh_session(
    req: RefreshRequest,
    request: Request,
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """[AUTH-02] Refresh Token Rotation(RTR) 원자적 소비 및 재발급."""
    client_ip = get_client_ip(request)
    await check_rate_limit(redis, f"rate_limit:refresh:{client_ip}", limit=30, window_seconds=60)

    payload = decode_token(req.refresh_token, TokenPurpose.REFRESH)
    user_uuid = str(payload["sub"])
    old_jti = str(payload["jti"])
    token_iat = float(payload["iat"])
    sid = str(payload.get("sid") or old_jti)
    cfg = get_settings()

    # 1단계: 이미 소비된(탈취·재사용) RT가 유휴 만료로 우회되지 않도록 재사용/전역 폐기 여부를 먼저 확인
    if await redis.get(f"refresh_token_used:{user_uuid}:{old_jti}"):
        await revoke_all_user_tokens(redis, user_uuid)
        raise AppException(ErrorCode.TOKEN_REVOKED, "보안 조치로 세션이 무효화되었습니다. 다시 로그인해주세요.")
    revoked_at_raw = await redis.get(f"user_token_revoked_at:{user_uuid}")
    if revoked_at_raw is not None and token_iat <= float(revoked_at_raw):
        raise AppException(ErrorCode.TOKEN_REVOKED, "보안 조치로 세션이 무효화되었습니다. 다시 로그인해주세요.")

    # 2단계: 유효 미소비 RT에 대해서만 세션 패밀리(sid) 단위 유휴 만료 검사
    if cfg.SESSION_IDLE_TIMEOUT_MINUTES > 0:
        last_raw = await redis.get(f"session_family_last_active:{sid}")
        if last_raw is not None:
            last_str = (last_raw.decode("utf-8") if isinstance(last_raw, bytes) else str(last_raw)).strip()
            try:
                last_ts = float(last_str)
            except ValueError as exc:
                raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않은 세션 상태입니다. 다시 로그인해주세요.") from exc
        else:
            last_ts = token_iat
        if time.time() - last_ts > cfg.SESSION_IDLE_TIMEOUT_MINUTES * 60:
            await revoke_single_refresh_token(redis, user_uuid, old_jti)
            await redis.delete(f"session_family_last_active:{sid}")
            raise AppException(
                ErrorCode.UNAUTHORIZED,
                "일정 시간 동안 활동이 없어 자동으로 접속이 차단되었습니다. 다시 로그인해주세요.",
            )

    # 3단계: DB 활성·관리자 IP 검증 통과 직후 RTR 원자적 소비 수행
    async with acquire_db(request=request) as conn:
        async with conn.cursor(**_cursor_kwargs()) as cur:
            await cur.execute(
                """
                SELECT uuid, id, role, is_deleted
                FROM users
                WHERE uuid = %s AND is_deleted = FALSE
                LIMIT 1
                """,
                (user_uuid,),
            )
            u_row = await cur.fetchone()

        if not u_row:
            raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않거나 삭제된 사용자 계정입니다.")

        role_str = normalize_role(u_row["role"])
        if role_str == "admin" and cfg.ADMIN_ALLOWED_IPS and not is_ip_in_allowlist(client_ip, cfg.ADMIN_ALLOWED_IPS):
            await record_audit_log(
                conn,
                actor={"uuid": u_row["uuid"], "id": u_row["id"], "role": role_str},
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

        async with conn.cursor(**_cursor_kwargs()) as cur:
            if role_str == "student":
                await cur.execute(
                    "SELECT student_id FROM students WHERE uuid = %s AND COALESCE(is_deleted, FALSE) = FALSE LIMIT 1",
                    (user_uuid,),
                )
                if not await cur.fetchone():
                    raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않거나 삭제된 학생 계정입니다.")
            elif role_str == "teacher":
                await cur.execute(
                    "SELECT teachers_id FROM teachers WHERE uuid = %s AND COALESCE(is_deleted, FALSE) = FALSE LIMIT 1",
                    (user_uuid,),
                )
                if not await cur.fetchone():
                    raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않거나 삭제된 교사 계정입니다.")

        await consume_refresh_token_rtr(redis, user_uuid, old_jti, token_iat=token_iat)

        new_access_jti = str(uuid.uuid4())
        new_access_token = create_access_token(
            user_uuid,
            login_id=u_row["id"],
            role=role_str,
            jti=new_access_jti,
            extra_claims={"sid": sid},
        )
        new_refresh_jti = str(uuid.uuid4())
        new_refresh_token = create_refresh_token(user_uuid, jti=new_refresh_jti, extra_claims={"sid": sid})
        await store_refresh_token(redis, user_uuid, new_refresh_jti)
        await touch_session_activity(redis, new_access_jti, cfg.ACCESS_TOKEN_EXPIRE_MINUTES * 60, sid=sid)

        await record_audit_log(
            conn,
            actor={"uuid": u_row["uuid"], "id": u_row["id"], "role": role_str},
            action_type="TOKEN_REFRESH",
            target_type="users",
            target_id=user_uuid,
            ip_address=client_ip,
        )

    return SrFormat.ok(
        data={
            "access_token": new_access_token,
            "refresh_token": new_refresh_token,
            "token_type": "Bearer",
            "expires_in": cfg.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        },
        message="토큰이 갱신되었습니다.",
    ).model_dump()


@auth_router.post("/logout")
async def logout(
    request: Request,
    req: LogoutRequest | None = Body(default=None),
    actor: Actor = Depends(get_current_user_allow_must_change),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """[AUTH-03] Access Token JTI 블랙리스트 등록 및 세션 로그아웃 (전체 로그아웃 시 user_token_revoked_at 전역 무효화)."""
    await check_rate_limit(redis, f"rate_limit:logout:{actor.uuid}", limit=30, window_seconds=60)
    if req and req.refresh_token:
        r_payload = decode_token(req.refresh_token, TokenPurpose.REFRESH)
        if str(r_payload.get("sub")) != actor.uuid:
            raise AppException(ErrorCode.UNAUTHORIZED, "리프레시 토큰의 소유자가 일치하지 않습니다.")
        remaining_ttl = max(1, int(actor.exp - time.time()))
        await blacklist_token(redis, actor.jti, remaining_ttl)
        await revoke_single_refresh_token(redis, actor.uuid, str(r_payload["jti"]))
        for target_sid in {str(r_payload.get("sid") or "").strip(), str(getattr(actor, "sid", "") or "").strip()}:
            if target_sid:
                await redis.delete(f"session_family_last_active:{target_sid}")
    else:
        await revoke_all_user_tokens(redis, actor.uuid, current_jti=actor.jti)

    await record_audit_log(
        conn,
        actor=actor,
        action_type="LOGOUT",
        target_type="users",
        target_id=actor.uuid,
        target_name=actor.name,
        ip_address=get_client_ip(request),
    )
    return SrFormat.ok(data=None, message="성공적으로 로그아웃되었습니다.").model_dump()


@auth_router.get("/me")
async def get_me(
    actor: Actor = Depends(get_current_user_allow_must_change),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """[AUTH-04] 현재 로그인 사용자 프로필 조회 (must_change_password=TRUE에서도 접근 가능)."""
    await check_rate_limit(redis, f"rate_limit:me:{actor.uuid}", limit=120, window_seconds=60)
    data: dict[str, Any] = {
        "uuid": actor.uuid,
        "id": actor.id,
        "name": actor.name,
        "email": actor.email,
        "role": actor.role,
        "role_code": actor.role_code,
        "must_change_password": actor.must_change_password,
    }
    if actor.role == "student":
        data.update(
            {
                "student_id": actor.student_id,
                "student_uid": actor.student_uid,
                "grade": actor.grade,
                "class_no": actor.class_no,
                "number": actor.number,
            }
        )
    else:
        data.update(
            {
                "teacher_id": actor.teachers_id,
                "position": actor.position,
                "delegated_permissions": list(actor.delegated_permissions),
                "grade": actor.grade,
                "class_no": actor.class_no,
            }
        )
    return SrFormat.ok(data=data, message="사용자 프로필을 조회했습니다.").model_dump()


@auth_router.post("/send-otp")
async def send_otp(
    req: SendOtpRequest,
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_optional_bearer),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """[AUTH-05] 이메일 OTP 6자리 인증번호 발송 (60초 쿨다운, IP 10회/분)."""
    client_ip = get_client_ip(request)
    await check_rate_limit(redis, f"rate_limit:otp:{client_ip}", limit=10, window_seconds=60)

    email = req.email.strip().lower()
    if not validate_email_format(email):
        raise AppException(ErrorCode.VALIDATION_ERROR, "올바른 이메일 형식이 아닙니다.")

    user_name = "사용자"
    should_dispatch = True
    email_change_actor: Actor | None = None
    inv_code = (req.invitation_code or "").strip().upper() if req.purpose == "register" else ""
    admin_code = (req.admin_registration_code or "").strip() if req.purpose == "register" else ""
    req_name = strip_homonym_suffix(req.name) if req.purpose == "register" and req.name else ""
    has_student_fields = req.purpose == "register" and (
        req.student_number is not None
        or (req.grade is not None and req.class_no is not None and req.number is not None)
        or req.roster_role == "student"
    )
    has_teacher_fields = (
        req.purpose == "register"
        and not has_student_fields
        and (req.roster_role == "teacher" or bool(req_name))
    )
    if req.purpose in ("email_change", "forgot_password") or (
        req.purpose == "register" and (inv_code or admin_code or has_student_fields or has_teacher_fields)
    ):
        async with acquire_db(request=request) as conn:
            if req.purpose == "email_change":
                if not credentials or not credentials.credentials:
                    raise AppException(ErrorCode.UNAUTHORIZED, "이메일 변경 인증에는 로그인이 필요합니다.")
                email_change_actor = await authenticate_bearer_token(
                    token=credentials.credentials,
                    conn=conn,
                    redis=redis,
                    request=request,
                    allow_must_change=False,
                )
                user_name = email_change_actor.name
            elif req.purpose == "register" and inv_code:
                async with conn.cursor(**_cursor_kwargs()) as cur:
                    await cur.execute(
                        """
                        SELECT invitation_id FROM invitations
                        WHERE code = %s AND is_used = FALSE AND revoked_at IS NULL
                          AND expires_at > NOW() AND used_count < max_uses
                        LIMIT 1
                        """,
                        (inv_code,),
                    )
                    if not await cur.fetchone():
                        raise AppException(ErrorCode.NOT_FOUND, "유효하지 않거나 만료된 초대 코드입니다.")
            elif req.purpose == "register" and admin_code:
                cfg = get_settings()
                if cfg.ADMIN_ALLOWED_IPS and not is_ip_in_allowlist(client_ip, cfg.ADMIN_ALLOWED_IPS):
                    await record_audit_log(
                        conn,
                        actor={"uuid": None, "id": email, "role": "anonymous"},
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
                expected_admin_code = (cfg.ADMIN_REGISTRATION_CODE or "").strip()
                if not expected_admin_code or not constant_time_equals(admin_code, expected_admin_code):
                    await record_audit_log(
                        conn,
                        actor={"uuid": None, "id": email, "role": "anonymous"},
                        action_type=AuditAction.ADMIN_REGISTER_FAILED,
                        target_type="admin_register",
                        target_id=email,
                        ip_address=client_ip,
                        details={"reason": "invalid_admin_registration_code"},
                    )
                    raise AppException(
                        ErrorCode.FORBIDDEN,
                        "관리자 계정 가입에는 유효한 관리자 등록 코드가 필요합니다.",
                    )
                async with conn.cursor(**_cursor_kwargs()) as cur:
                    await cur.execute(
                        "SELECT uuid FROM users WHERE LOWER(email) = %s AND is_deleted = FALSE LIMIT 1",
                        (email,),
                    )
                    if await cur.fetchone():
                        raise AppException(ErrorCode.DUPLICATE_LOGIN_ID, "이미 사용 중인 이메일 주소입니다.")
                user_name = req_name or "관리자"
            elif req.purpose == "register" and has_student_fields:
                if req.grade is None or req.class_no is None or req.number is None:
                    raise AppException(ErrorCode.VALIDATION_ERROR, "학생 명단 가입에는 학번(또는 학년·반·번호)이 필요합니다.")
                async with conn.cursor(**_cursor_kwargs()) as cur:
                    await cur.execute(
                        """
                        SELECT s.student_id, s.uuid, s.name, s.email,
                               u.password AS user_password, u.is_deleted AS user_deleted
                        FROM students s
                        JOIN student_academic_records sar ON s.student_id = sar.student_id
                        JOIN academic_years ay ON ay.year_id = sar.year_id
                        LEFT JOIN users u ON u.uuid = s.uuid
                        WHERE ay.status = 'ACTIVE'
                          AND (LOWER(s.email) = %s OR LOWER(s.email) LIKE %s)
                          AND sar.grade = %s AND sar.class = %s AND sar.number = %s
                          AND COALESCE(s.is_deleted, 0) = 0
                          AND (%s = '' OR REGEXP_REPLACE(s.name, '[[:space:]]*\\([0-9]+\\)$', '') = %s)
                        LIMIT 1
                        """,
                        (email, f"%{PLACEHOLDER_EMAIL_DOMAIN}", req.grade, req.class_no, req.number, req_name, req_name),
                    )
                    s_row = await cur.fetchone()
                    if s_row and is_placeholder_email(s_row.get("email")):
                        await cur.execute(
                            "SELECT uuid FROM users WHERE LOWER(email) = %s AND uuid <> %s LIMIT 1",
                            (email, s_row["uuid"] or ""),
                        )
                        if await cur.fetchone():
                            raise AppException(ErrorCode.DUPLICATE_LOGIN_ID, "이미 사용 중인 이메일 주소입니다.")
                if not s_row:
                    raise AppException(ErrorCode.NOT_FOUND, "사전 등록된 학생 명단과 일치하는 정보를 찾을 수 없습니다.")
                if s_row["uuid"] is not None and (
                    bool(s_row.get("user_deleted")) or s_row.get("user_password") != INVITE_ONLY_MARKER
                ):
                    raise AppException(ErrorCode.CONFLICT, "이미 가입이 완료된 학생 계정입니다.")
                user_name = s_row["name"]
            elif req.purpose == "register" and has_teacher_fields:
                async with conn.cursor(**_cursor_kwargs()) as cur:
                    await cur.execute(
                        """
                        SELECT t.teachers_id, t.uuid, t.name,
                               u.password AS user_password, u.is_deleted AS user_deleted
                        FROM teachers t
                        LEFT JOIN users u ON u.uuid = t.uuid
                        WHERE LOWER(t.email) = %s
                          AND COALESCE(t.is_deleted, 0) = 0
                          AND (%s = '' OR REGEXP_REPLACE(t.name, '[[:space:]]*\\([0-9]+\\)$', '') = %s)
                        LIMIT 1
                        """,
                        (email, req_name, req_name),
                    )
                    t_row = await cur.fetchone()
                if not t_row:
                    raise AppException(ErrorCode.NOT_FOUND, "사전 등록된 교사 명단과 일치하는 정보를 찾을 수 없습니다.")
                if t_row["uuid"] is not None and (
                    bool(t_row.get("user_deleted")) or t_row.get("user_password") != INVITE_ONLY_MARKER
                ):
                    raise AppException(ErrorCode.CONFLICT, "이미 가입이 완료된 교사 계정입니다.")
                user_name = t_row["name"]
            elif req.purpose == "forgot_password":
                async with conn.cursor(**_cursor_kwargs()) as cur:
                    await cur.execute(
                        "SELECT uuid, id FROM users WHERE email = %s AND is_deleted = FALSE LIMIT 1",
                        (email,),
                    )
                    u_row = await cur.fetchone()
                if not u_row:
                    # SEC-06: 계정 존재 여부 열거(404) 방지를 위해 성공과 동일한 200 응답 반환
                    should_dispatch = False
                else:
                    user_name = u_row["id"]

    # SEC-06 / VULN-09: purpose별 및 email_change 시 actor.uuid 격리 + SET NX EX 원자적 선점
    key_scope = f"{req.purpose}:{email_change_actor.uuid}:{email}" if email_change_actor is not None else f"{req.purpose}:{email}"
    cooldown_key = f"otp_cooldown:{key_scope}"
    acquired = await redis.set(cooldown_key, "1", nx=True, ex=60)
    if not acquired:
        raise AppException(ErrorCode.EMAIL_COOLDOWN_ACTIVE)

    # 인증 및 쿨다운 선점 성공 이후에만 목적·행위자 격리 일일 쿼터를 차감하며 초과 시 선점 쿨다운 해제
    try:
        await check_rate_limit(redis, f"otp_daily:{key_scope}", limit=20, window_seconds=86400)
    except Exception:
        with contextlib.suppress(Exception):
            await redis.delete(cooldown_key)
        raise

    if should_dispatch:
        otp_code = f"{secrets.randbelow(1_000_000):06d}"
        otp_key = f"otp:{key_scope}"
        attempts_key = f"otp_attempts:{key_scope}"

        await redis.setex(otp_key, 300, otp_code)
        await redis.delete(attempts_key)
        try:
            await send_otp_email(email, otp_code, user_name=user_name)
        except Exception:
            # 발송 실패 시 쿨다운 및 OTP 롤백
            await redis.delete(cooldown_key, otp_key, attempts_key)
            raise
    else:
        # 타이밍 기반 계정 열거 방어 (실제 외부 메일 발송 공급자 사용 시 균일 지연 패딩)
        if get_settings().EMAIL_PROVIDER.strip().lower() in ("smtp", "brevo"):
            await asyncio.sleep(0.15 + secrets.randbelow(50) / 1000.0)

    return SrFormat.ok(
        data={"cooldown_seconds": 60, "expires_in": 300, "masked_email": mask_email(email)},
        message="인증번호가 이메일로 발송되었습니다. (유효시간: 5분)",
    ).model_dump()


@auth_router.post("/verify-otp")
async def verify_otp_code(
    req: VerifyOtpRequest,
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_optional_bearer),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """[AUTH-06] 이메일 OTP 검증 (최대 5회 제한) 및 10분 1회성 토큰 발급."""
    client_ip = get_client_ip(request)
    await check_rate_limit(redis, f"rate_limit:otp_verify:{client_ip}", limit=10, window_seconds=60)

    email = req.email.strip().lower()

    # SEC-06: email_change OTP 검증은 로그인 인증 필수 및 actor.uuid(sub) 바인딩
    email_change_actor: Actor | None = None
    if req.purpose == "email_change":
        if not credentials or not credentials.credentials:
            raise AppException(ErrorCode.UNAUTHORIZED, "이메일 변경 인증에는 로그인이 필요합니다.")
        email_change_actor = await authenticate_bearer_token(
            token=credentials.credentials,
            conn=conn,
            redis=redis,
            request=request,
            allow_must_change=False,
        )

    key_scope = f"{req.purpose}:{email_change_actor.uuid}:{email}" if email_change_actor is not None else f"{req.purpose}:{email}"
    otp_key = f"otp:{key_scope}"
    attempts_key = f"otp_attempts:{key_scope}"

    await verify_and_track_otp_attempt(redis, otp_key, attempts_key, req.code, max_attempts=5)

    purpose_map = {
        "forgot_password": TokenPurpose.RESET_PASSWORD,
        "email_change": TokenPurpose.EMAIL_CHANGE,
        "register": TokenPurpose.REGISTER,
    }
    token_purpose = purpose_map[req.purpose]

    subject_uuid = email
    if req.purpose == "email_change" and email_change_actor is not None:
        subject_uuid = email_change_actor.uuid
    elif req.purpose == "forgot_password":
        async with conn.cursor(**_cursor_kwargs()) as cur:
            await cur.execute(
                "SELECT uuid FROM users WHERE email = %s AND is_deleted = FALSE LIMIT 1",
                (email,),
            )
            u_row = await cur.fetchone()
        if not u_row:
            raise AppException(ErrorCode.USER_NOT_FOUND, "등록되지 않은 이메일입니다.")
        subject_uuid = str(u_row["uuid"])

    token_jti = str(uuid.uuid4())
    cfg = get_settings()
    ttl_seconds = cfg.PURPOSE_TOKEN_EXPIRE_MINUTES * 60
    purpose_token = create_purpose_token(
        subject_uuid,
        token_purpose,
        jti=token_jti,
        extra_claims={"email": email},
    )
    await redis.setex(f"one_time_token:{token_purpose.value}:{token_jti}", ttl_seconds, email)

    return SrFormat.ok(
        data={
            "verified": True,
            "reset_token": purpose_token,
            "expires_in": ttl_seconds,
        },
        message="인증번호가 확인되었습니다.",
    ).model_dump()


def _is_duplicate_key_error(exc: BaseException) -> bool:
    if type(exc).__name__ != "IntegrityError":
        return False
    args = getattr(exc, "args", ())
    return bool(args) and args[0] == 1062


@auth_router.post("/forgot-password")
async def forgot_password(
    req: ForgotPasswordRequest,
    request: Request,
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """[AUTH-07] 1회성 reset_token 기반 비밀번호 재설정 및 전체 세션 무효화."""
    client_ip = get_client_ip(request)
    await check_rate_limit(redis, f"rate_limit:forgot_pw:{client_ip}", limit=10, window_seconds=60)

    email = req.email.strip().lower()
    payload = decode_token(req.reset_token, TokenPurpose.RESET_PASSWORD)
    token_email = str(payload.get("email") or "").strip().lower()
    if token_email != email:
        raise AppException(ErrorCode.UNAUTHORIZED, "재설정 토큰과 이메일 정보가 일치하지 않습니다.")

    user_uuid = str(payload["sub"])
    one_time_key = f"one_time_token:{TokenPurpose.RESET_PASSWORD.value}:{payload['jti']}"
    if not await redis.get(one_time_key):
        raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않거나 이미 사용된 재설정 토큰입니다.")

    async with conn.cursor(**_cursor_kwargs()) as cur:
        await cur.execute(
            "SELECT uuid, id, role FROM users WHERE uuid = %s AND is_deleted = FALSE LIMIT 1",
            (user_uuid,),
        )
        u_row = await cur.fetchone()
    if u_row:
        cfg = get_settings()
        if (
            normalize_role(u_row["role"]) == "admin"
            and cfg.ADMIN_ALLOWED_IPS
            and not is_ip_in_allowlist(client_ip, cfg.ADMIN_ALLOWED_IPS)
        ):
            await record_audit_log(
                conn,
                actor={"uuid": u_row["uuid"], "id": u_row["id"], "role": "admin"},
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
    user_login_id = str(u_row["id"]) if u_row and u_row.get("id") else None
    ensure_password_complexity(req.new_password, username=user_login_id, email=email)

    consumed = await consume_one_time_key(redis, one_time_key)
    if not consumed:
        raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않거나 이미 사용된 재설정 토큰입니다.")

    new_hash = await hash_password(req.new_password)

    await redis.ping()
    await conn.autocommit(False)
    try:
        async with conn.cursor(**_cursor_kwargs()) as cur:
            await cur.execute(
                """
                UPDATE users
                SET password = %s,
                    must_change_password = FALSE,
                    password_changed_at = NOW()
                WHERE uuid = %s AND email = %s AND is_deleted = FALSE
                """,
                (new_hash, user_uuid, email),
            )
            if getattr(cur, "rowcount", 0) == 0:
                raise AppException(ErrorCode.USER_NOT_FOUND, "대상 사용자를 찾을 수 없습니다.")

        await record_audit_log(
            conn,
            actor={"uuid": user_uuid, "role": "system"},
            action_type=AuditAction.PASSWORD_RESET_SELF,
            target_type="users",
            target_id=user_uuid,
            ip_address=client_ip,
        )
        await revoke_all_user_tokens(redis, user_uuid)
        await conn.commit()
    except BaseException:
        await rollback_or_close(conn)
        raise
    finally:
        await restore_autocommit_or_close(conn)

    try:
        await redis.delete(f"login_lockout:{user_uuid}", f"login_fail:{user_uuid}")
    except (RedisUnavailableError, OSError, TimeoutError, RuntimeError) as exc:
        logger.warning(
            "비밀번호 재설정 후 로그인 잠금 해제 실패 (user_uuid=%s, exc=%s)",
            user_uuid,
            type(exc).__name__,
        )

    return SrFormat.ok(
        data=None,
        message="비밀번호가 재설정되었습니다. 새 비밀번호로 로그인해주세요.",
    ).model_dump()


async def _resolve_unique_login_id(cur: Any, base_id: str, *, exclude_uuid: str | None = None) -> str:
    candidate = base_id[:50]
    for attempt in range(6):
        if exclude_uuid is not None:
            await cur.execute("SELECT uuid FROM users WHERE id = %s AND uuid <> %s LIMIT 1", (candidate, exclude_uuid))
        else:
            await cur.execute("SELECT uuid FROM users WHERE id = %s LIMIT 1", (candidate,))
        if not await cur.fetchone():
            return candidate
        suffix = f"_{secrets.token_hex(2)}"
        candidate = f"{base_id[: 50 - len(suffix)]}{suffix}"
    raise AppException(ErrorCode.DUPLICATE_LOGIN_ID, "사용 가능한 로그인 아이디를 생성할 수 없습니다.")


@auth_router.post("/register", status_code=status.HTTP_201_CREATED)
async def register_with_invitation(
    req: RegisterRequest,
    request: Request,
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """[AUTH-08] 초대 코드 기반 회원가입 (Rate Limit, 1회성 가입 토큰 검증, 단일 MySQL 트랜잭션)."""
    client_ip = get_client_ip(request)
    await check_rate_limit(redis, f"rate_limit:register:{client_ip}", limit=10, window_seconds=60)

    email = req.email.strip().lower()
    if not validate_email_format(email):
        raise AppException(ErrorCode.VALIDATION_ERROR, "올바른 이메일 형식이 아닙니다.")

    provided_id = req.id.strip() if req.id else None
    derived_id = derive_login_id_from_email(email)
    ensure_password_complexity(req.password, username=provided_id or derived_id, email=email)

    terms_version = req.terms_version.strip()
    privacy_version = req.privacy_version.strip()
    if not terms_version or not privacy_version:
        raise AppException(ErrorCode.VALIDATION_ERROR, "이용약관 및 개인정보처리방침 버전 정보는 필수입니다.")

    reg_payload = decode_token(req.register_token, TokenPurpose.REGISTER)
    token_email = str(reg_payload.get("email") or "").strip().lower()
    if token_email != email:
        raise AppException(ErrorCode.UNAUTHORIZED, "가입 인증 토큰과 이메일 정보가 일치하지 않습니다.")

    reg_jti = str(reg_payload["jti"])
    reg_token_key = f"one_time_token:{TokenPurpose.REGISTER.value}:{reg_jti}"
    if not await redis.get(reg_token_key):
        raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않거나 이미 사용된 가입 인증 토큰입니다.")

    login_id = provided_id or derived_id
    clean_name = strip_homonym_suffix(req.name)
    if not clean_name:
        raise AppException(ErrorCode.VALIDATION_ERROR, "이름을 확인하세요.")
    inv_code = (req.invitation_code or "").strip().upper()
    admin_code = (req.admin_registration_code or "").strip()
    new_uuid = str(uuid.uuid4())
    registered_uuid = new_uuid
    reg_fail_ttl = get_settings().PURPOSE_TOKEN_EXPIRE_MINUTES * 60

    # VULN-05: FOR UPDATE DB 락 보유 시간 최소화를 위해 트랜잭션 진입 전 bcrypt 해싱 완료
    pw_hash = await hash_password(req.password)

    post_rollback_audit: dict[str, Any] | None = None
    mark_token_failure = False

    await conn.autocommit(False)
    try:
        async with conn.cursor(**_cursor_kwargs()) as cur:
            if inv_code:
                await cur.execute(
                    """
                    SELECT invitation_id, code, role, target_year, max_uses, used_count, is_used,
                           expires_at, revoked_at,
                           (expires_at <= NOW()) AS is_expired
                    FROM invitations
                    WHERE code = %s
                    LIMIT 1
                    FOR UPDATE
                    """,
                    (inv_code,),
                )
                inv = await cur.fetchone()
                if (
                    not inv
                    or bool(inv.get("is_used"))
                    or bool(inv.get("is_expired"))
                    or inv.get("revoked_at") is not None
                    or int(inv.get("used_count", 0)) >= int(inv.get("max_uses", 1))
                ):
                    mark_token_failure = True
                    raise AppException(ErrorCode.NOT_FOUND, "유효하지 않거나 만료된 초대 코드입니다.")

                role_str = normalize_role(inv["role"])
                role_code = role_to_code(role_str)

                # H-02 & VULN-01: 중복 ID/이메일 조회(409)보다 먼저 관리자(role=2) IP 화이트리스트 + 2차 등록코드 검증
                if role_str == "admin":
                    cfg = get_settings()
                    if cfg.ADMIN_ALLOWED_IPS and not is_ip_in_allowlist(client_ip, cfg.ADMIN_ALLOWED_IPS):
                        mark_token_failure = True
                        post_rollback_audit = {
                            "actor": {"uuid": None, "id": login_id, "role": "anonymous"},
                            "action_type": AuditAction.ADMIN_IP_DENIED,
                            "target_type": "admin_access",
                            "target_id": request.url.path,
                            "ip_address": client_ip,
                            "details": {"path": request.url.path, "method": request.method},
                        }
                        raise AppException(
                            ErrorCode.FORBIDDEN,
                            "허용되지 않은 IP 주소에서는 관리자 기능에 접근할 수 없습니다.",
                        )

                    expected_admin_code = (cfg.ADMIN_REGISTRATION_CODE or "").strip()
                    if not expected_admin_code or not admin_code or not constant_time_equals(
                        admin_code, expected_admin_code
                    ):
                        mark_token_failure = True
                        post_rollback_audit = {
                            "actor": {"uuid": None, "id": login_id, "role": "anonymous"},
                            "action_type": AuditAction.ADMIN_REGISTER_FAILED,
                            "target_type": "invitations",
                            "target_id": inv_code,
                            "ip_address": client_ip,
                            "details": {"reason": "invalid_admin_registration_code"},
                        }
                        raise AppException(
                            ErrorCode.FORBIDDEN,
                            "관리자 계정 가입에는 유효한 2차 관리자 등록 코드가 필요합니다.",
                        )

                if provided_id is None:
                    await cur.execute("SELECT uuid FROM users WHERE LOWER(email) = %s LIMIT 1", (email,))
                    if await cur.fetchone():
                        mark_token_failure = True
                        raise AppException(ErrorCode.DUPLICATE_LOGIN_ID)
                    login_id = await _resolve_unique_login_id(cur, derived_id)
                else:
                    await cur.execute(
                        "SELECT uuid FROM users WHERE id = %s OR email = %s LIMIT 1",
                        (login_id, email),
                    )
                    if await cur.fetchone():
                        mark_token_failure = True
                        raise AppException(ErrorCode.DUPLICATE_LOGIN_ID)

                raw_target_year = inv.get("target_year")
                if raw_target_year is not None:
                    target_year = int(raw_target_year)
                else:
                    await cur.execute(
                        """
                        SELECT year_id, year
                        FROM academic_years
                        WHERE is_activated = TRUE OR status = 'ACTIVE'
                        ORDER BY is_activated DESC, year DESC
                        LIMIT 1
                        """
                    )
                    active_yr = await cur.fetchone()
                    if not active_yr:
                        raise AppException(ErrorCode.INACTIVE_YEAR, "활성 학년도 정보가 없어 가입을 처리할 수 없습니다.")
                    target_year = int(active_yr["year"])

                yr_row: dict[str, Any] | None = None
                if role_str == "student":
                    await cur.execute(
                        """
                        SELECT year_id
                        FROM academic_years
                        WHERE year = %s OR is_activated = TRUE OR status = 'ACTIVE'
                        ORDER BY (year = %s) DESC, is_activated DESC
                        LIMIT 1
                        """,
                        (target_year, target_year),
                    )
                    yr_row = await cur.fetchone()
                    if not yr_row:
                        raise AppException(ErrorCode.INACTIVE_YEAR, "활성 학년도 정보가 없어 학적을 생성할 수 없습니다.")

                consumed = await consume_one_time_key(redis, reg_token_key)
                if not consumed:
                    raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않거나 이미 사용된 가입 인증 토큰입니다.")

                next_used = int(inv.get("used_count", 0)) + 1
                max_uses = int(inv.get("max_uses", 1))
                await cur.execute(
                    """
                    UPDATE invitations
                    SET used_count = %s,
                        is_used = %s
                    WHERE invitation_id = %s
                    """,
                    (next_used, next_used >= max_uses, inv["invitation_id"]),
                )

                if role_str == "admin":
                    await cur.execute(
                        """
                        INSERT INTO users (uuid, id, password, email, role, must_change_password)
                        VALUES (%s, %s, %s, %s, %s, TRUE)
                        """,
                        (new_uuid, login_id, pw_hash, email, role_code),
                    )
                else:
                    await cur.execute(
                        """
                        INSERT INTO users (uuid, id, password, email, role, must_change_password)
                        VALUES (%s, %s, %s, %s, %s, FALSE)
                        """,
                        (new_uuid, login_id, pw_hash, email, role_code),
                    )

                await cur.execute(
                    """
                    INSERT INTO user_policy_consents (user_uuid, policy_type, policy_version, agreed)
                    VALUES (%s, 'TERMS', %s, TRUE), (%s, 'PRIVACY', %s, TRUE)
                    """,
                    (new_uuid, terms_version, new_uuid, privacy_version),
                )

                if role_str == "student":
                    if yr_row is None:
                        raise AppException(ErrorCode.INACTIVE_YEAR, "활성 학년도 정보가 없어 학적을 생성할 수 없습니다.")
                    student_uid = f"S{target_year}-{new_uuid[:8].upper()}"
                    await cur.execute(
                        """
                        INSERT INTO students (uuid, student_uid, admission_year, name, email, enrollment_status, is_deleted)
                        VALUES (%s, %s, %s, %s, %s, 'ENROLLED', FALSE)
                        """,
                        (new_uuid, student_uid, target_year, clean_name, email),
                    )
                    student_id = cur.lastrowid

                    await cur.execute(
                        """
                        INSERT INTO student_academic_records (student_id, year_id, grade, class, number, record_status)
                        VALUES (%s, %s, 0, 0, 0, 'ACTIVE')
                        """,
                        (student_id, yr_row["year_id"]),
                    )
                elif role_str == "teacher":
                    await cur.execute(
                        """
                        INSERT INTO teachers (uuid, name, position, grade, class, email, is_deleted)
                        VALUES (%s, %s, '일반교사', NULL, NULL, %s, FALSE)
                        """,
                        (new_uuid, clean_name, email),
                    )
            elif admin_code:
                role_str = "admin"
                role_code = role_to_code(role_str)
                cfg = get_settings()
                if cfg.ADMIN_ALLOWED_IPS and not is_ip_in_allowlist(client_ip, cfg.ADMIN_ALLOWED_IPS):
                    mark_token_failure = True
                    post_rollback_audit = {
                        "actor": {"uuid": None, "id": login_id, "role": "anonymous"},
                        "action_type": AuditAction.ADMIN_IP_DENIED,
                        "target_type": "admin_access",
                        "target_id": request.url.path,
                        "ip_address": client_ip,
                        "details": {"path": request.url.path, "method": request.method},
                    }
                    raise AppException(
                        ErrorCode.FORBIDDEN,
                        "허용되지 않은 IP 주소에서는 관리자 기능에 접근할 수 없습니다.",
                    )
                expected_admin_code = (cfg.ADMIN_REGISTRATION_CODE or "").strip()
                if not expected_admin_code or not constant_time_equals(admin_code, expected_admin_code):
                    mark_token_failure = True
                    post_rollback_audit = {
                        "actor": {"uuid": None, "id": login_id, "role": "anonymous"},
                        "action_type": AuditAction.ADMIN_REGISTER_FAILED,
                        "target_type": "admin_register",
                        "target_id": login_id,
                        "ip_address": client_ip,
                        "details": {"reason": "invalid_admin_registration_code"},
                    }
                    raise AppException(
                        ErrorCode.FORBIDDEN,
                        "관리자 계정 가입에는 유효한 관리자 등록 코드가 필요합니다.",
                    )
                if provided_id is None:
                    await cur.execute("SELECT uuid FROM users WHERE LOWER(email) = %s LIMIT 1", (email,))
                    if await cur.fetchone():
                        mark_token_failure = True
                        raise AppException(ErrorCode.DUPLICATE_LOGIN_ID)
                    login_id = await _resolve_unique_login_id(cur, derived_id)
                else:
                    await cur.execute(
                        "SELECT uuid FROM users WHERE id = %s OR LOWER(email) = %s LIMIT 1",
                        (login_id, email),
                    )
                    if await cur.fetchone():
                        mark_token_failure = True
                        raise AppException(ErrorCode.DUPLICATE_LOGIN_ID)

                consumed = await consume_one_time_key(redis, reg_token_key)
                if not consumed:
                    raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않거나 이미 사용된 가입 인증 토큰입니다.")

                await cur.execute(
                    """
                    INSERT INTO users (uuid, id, password, email, role, must_change_password)
                    VALUES (%s, %s, %s, %s, %s, FALSE)
                    """,
                    (new_uuid, login_id, pw_hash, email, role_code),
                )
                await cur.execute(
                    """
                    INSERT INTO user_policy_consents (user_uuid, policy_type, policy_version, agreed)
                    VALUES (%s, 'TERMS', %s, TRUE), (%s, 'PRIVACY', %s, TRUE)
                    """,
                    (new_uuid, terms_version, new_uuid, privacy_version),
                )
            else:
                is_student = req.roster_role == "student" or (
                    req.grade is not None and req.class_no is not None and req.number is not None
                )
                if is_student:
                    if req.grade is None or req.class_no is None or req.number is None:
                        mark_token_failure = True
                        raise AppException(
                            ErrorCode.VALIDATION_ERROR,
                            "학생 명단 가입에는 학번(또는 학년·반·번호)이 필요합니다.",
                        )
                    await cur.execute(
                        """
                        SELECT s.student_id AS roster_pk, s.uuid, s.name, s.email,
                               u.id AS existing_id, u.password AS user_password, u.is_deleted AS user_deleted
                        FROM students s
                        JOIN student_academic_records sar ON s.student_id = sar.student_id
                        JOIN academic_years ay ON ay.year_id = sar.year_id
                        LEFT JOIN users u ON u.uuid = s.uuid
                        WHERE ay.status = 'ACTIVE'
                          AND (LOWER(s.email) = %s OR LOWER(s.email) LIKE %s)
                          AND REGEXP_REPLACE(s.name, '[[:space:]]*\\([0-9]+\\)$', '') = %s
                          AND sar.grade = %s AND sar.class = %s AND sar.number = %s
                          AND COALESCE(s.is_deleted, 0) = 0
                        LIMIT 1
                        FOR UPDATE
                        """,
                        (email, f"%{PLACEHOLDER_EMAIL_DOMAIN}", clean_name, req.grade, req.class_no, req.number),
                    )
                    roster_row = await cur.fetchone()
                    if not roster_row:
                        mark_token_failure = True
                        raise AppException(
                            ErrorCode.NOT_FOUND,
                            "사전 등록된 학생 명단과 일치하는 정보를 찾을 수 없습니다.",
                        )
                    role_str = "student"
                    role_code = 0
                else:
                    await cur.execute(
                        """
                        SELECT t.teachers_id AS roster_pk, t.uuid, t.name, t.email,
                               u.id AS existing_id, u.password AS user_password, u.is_deleted AS user_deleted
                        FROM teachers t
                        LEFT JOIN users u ON u.uuid = t.uuid
                        WHERE LOWER(t.email) = %s
                          AND REGEXP_REPLACE(t.name, '[[:space:]]*\\([0-9]+\\)$', '') = %s
                          AND COALESCE(t.is_deleted, 0) = 0
                        LIMIT 1
                        FOR UPDATE
                        """,
                        (email, clean_name),
                    )
                    roster_row = await cur.fetchone()
                    if not roster_row:
                        mark_token_failure = True
                        raise AppException(
                            ErrorCode.NOT_FOUND,
                            "사전 등록된 교사 명단과 일치하는 정보를 찾을 수 없습니다.",
                        )
                    role_str = "teacher"
                    role_code = 1

                existing_uuid = roster_row["uuid"]
                roster_pk = roster_row["roster_pk"]
                has_placeholder_email = is_placeholder_email(roster_row.get("email"))
                if existing_uuid is None:
                    if provided_id is None:
                        await cur.execute("SELECT uuid FROM users WHERE LOWER(email) = %s LIMIT 1", (email,))
                        if await cur.fetchone():
                            mark_token_failure = True
                            raise AppException(ErrorCode.DUPLICATE_LOGIN_ID)
                        login_id = await _resolve_unique_login_id(cur, derived_id)
                    else:
                        await cur.execute(
                            "SELECT uuid FROM users WHERE id = %s OR LOWER(email) = %s LIMIT 1",
                            (login_id, email),
                        )
                        if await cur.fetchone():
                            mark_token_failure = True
                            raise AppException(ErrorCode.DUPLICATE_LOGIN_ID)

                    consumed = await consume_one_time_key(redis, reg_token_key)
                    if not consumed:
                        raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않거나 이미 사용된 가입 인증 토큰입니다.")

                    await cur.execute(
                        """
                        INSERT INTO users (uuid, id, password, email, role, must_change_password)
                        VALUES (%s, %s, %s, %s, %s, FALSE)
                        """,
                        (new_uuid, login_id, pw_hash, email, role_code),
                    )
                    if is_student:
                        if has_placeholder_email:
                            await cur.execute(
                                "UPDATE students SET uuid = %s, email = %s WHERE student_id = %s AND uuid IS NULL",
                                (new_uuid, email, roster_pk),
                            )
                        else:
                            await cur.execute(
                                "UPDATE students SET uuid = %s WHERE student_id = %s AND uuid IS NULL",
                                (new_uuid, roster_pk),
                            )
                    else:
                        await cur.execute(
                            "UPDATE teachers SET uuid = %s WHERE teachers_id = %s AND uuid IS NULL",
                            (new_uuid, roster_pk),
                        )
                    if getattr(cur, "rowcount", 0) != 1:
                        raise AppException(ErrorCode.CONFLICT, "이미 가입이 완료된 계정입니다.")

                    await cur.execute(
                        """
                        INSERT INTO user_policy_consents (user_uuid, policy_type, policy_version, agreed)
                        VALUES (%s, 'TERMS', %s, TRUE), (%s, 'PRIVACY', %s, TRUE)
                        """,
                        (new_uuid, terms_version, new_uuid, privacy_version),
                    )
                    registered_uuid = new_uuid
                elif (
                    not bool(roster_row.get("user_deleted"))
                    and roster_row.get("user_password") == INVITE_ONLY_MARKER
                ):
                    if has_placeholder_email:
                        await cur.execute(
                            "SELECT uuid FROM users WHERE LOWER(email) = %s AND uuid <> %s LIMIT 1",
                            (email, existing_uuid),
                        )
                        if await cur.fetchone():
                            mark_token_failure = True
                            raise AppException(ErrorCode.DUPLICATE_LOGIN_ID, "이미 사용 중인 이메일 주소입니다.")
                    existing_login_id = roster_row.get("existing_id")
                    if provided_id is None:
                        if existing_login_id and not is_placeholder_login_id(existing_login_id):
                            login_id = str(existing_login_id)
                        else:
                            login_id = await _resolve_unique_login_id(cur, derived_id, exclude_uuid=str(existing_uuid))
                    else:
                        await cur.execute(
                            "SELECT uuid FROM users WHERE id = %s AND uuid <> %s LIMIT 1",
                            (login_id, existing_uuid),
                        )
                        if await cur.fetchone():
                            mark_token_failure = True
                            raise AppException(ErrorCode.DUPLICATE_LOGIN_ID)

                    consumed = await consume_one_time_key(redis, reg_token_key)
                    if not consumed:
                        raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않거나 이미 사용된 가입 인증 토큰입니다.")

                    if has_placeholder_email:
                        await cur.execute(
                            """
                            UPDATE users
                            SET id = %s, email = %s, password = %s, must_change_password = FALSE, password_changed_at = NOW()
                            WHERE uuid = %s AND password = %s AND is_deleted = FALSE
                            """,
                            (login_id, email, pw_hash, existing_uuid, INVITE_ONLY_MARKER),
                        )
                        if getattr(cur, "rowcount", 0) != 1:
                            raise AppException(ErrorCode.CONFLICT, "이미 가입이 완료된 계정입니다.")
                        if is_student:
                            await cur.execute(
                                "UPDATE students SET email = %s WHERE student_id = %s",
                                (email, roster_pk),
                            )
                    else:
                        await cur.execute(
                            """
                            UPDATE users
                            SET id = %s, password = %s, must_change_password = FALSE, password_changed_at = NOW()
                            WHERE uuid = %s AND password = %s AND is_deleted = FALSE
                            """,
                            (login_id, pw_hash, existing_uuid, INVITE_ONLY_MARKER),
                        )
                        if getattr(cur, "rowcount", 0) != 1:
                            raise AppException(ErrorCode.CONFLICT, "이미 가입이 완료된 계정입니다.")

                    await cur.execute(
                        """
                        INSERT INTO user_policy_consents (user_uuid, policy_type, policy_version, agreed)
                        VALUES (%s, 'TERMS', %s, TRUE), (%s, 'PRIVACY', %s, TRUE)
                        ON DUPLICATE KEY UPDATE agreed = TRUE, agreed_at = CURRENT_TIMESTAMP
                        """,
                        (existing_uuid, terms_version, existing_uuid, privacy_version),
                    )
                    registered_uuid = str(existing_uuid)
                else:
                    mark_token_failure = True
                    raise AppException(ErrorCode.CONFLICT, "이미 가입이 완료된 계정입니다.")

        await record_audit_log(
            conn,
            actor={"uuid": registered_uuid, "id": login_id, "name": clean_name, "role": role_str},
            action_type=AuditAction.REGISTER,
            target_type="users",
            target_id=registered_uuid,
            target_name=clean_name,
            ip_address=client_ip,
        )
        await conn.commit()
    except BaseException as exc:
        await rollback_or_close(conn)
        await restore_autocommit_or_close(conn)
        if mark_token_failure:
            # L-03: 동일 register_token으로 404/409/403 오라클 반복 탐색 차단 (3회 실패 시 즉시 소각)
            reg_fail_key = f"reg_token_fail:{reg_jti}"
            fail_cnt = await increment_counter_with_ttl(redis, reg_fail_key, reg_fail_ttl)
            if fail_cnt >= 3:
                await redis.delete(reg_token_key, reg_fail_key)
        if post_rollback_audit is not None:
            await record_audit_log(conn, **post_rollback_audit)
        if _is_duplicate_key_error(exc):
            raise AppException(
                ErrorCode.DUPLICATE_LOGIN_ID,
                "이미 사용 중인 계정 ID 또는 이메일 주소입니다.",
            ) from exc
        raise
    finally:
        await restore_autocommit_or_close(conn)

    return SrFormat.ok(
        data={"uuid": registered_uuid, "id": login_id, "email": email},
        message="회원가입이 완료되었습니다. 로그인해주세요.",
        status_code=201,
    ).model_dump()


@auth_router.patch("/force-change-password")
async def force_change_password(
    req: ForceChangePasswordRequest,
    request: Request,
    actor: Actor = Depends(get_current_user_allow_must_change),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """[AUTH-09] must_change_password 강제 변경 완료 및 세션 갱신."""
    client_ip = get_client_ip(request)
    await check_rate_limit(redis, f"rate_limit:force_change_pw:{actor.uuid}", limit=5, window_seconds=60)

    ensure_password_complexity(req.new_password, username=actor.id, email=actor.email)
    if req.current_password == req.new_password:
        raise AppException(ErrorCode.VALIDATION_ERROR, "새 비밀번호는 현재 비밀번호와 달라야 합니다.")

    async with conn.cursor(**_cursor_kwargs()) as cur:
        await cur.execute(
            "SELECT password FROM users WHERE uuid = %s AND is_deleted = FALSE LIMIT 1",
            (actor.uuid,),
        )
        u_row = await cur.fetchone()
    if not u_row:
        raise AppException(ErrorCode.USER_NOT_FOUND)

    if not await verify_password(req.current_password, u_row.get("password")):
        await _handle_password_verify_failure(
            conn,
            redis,
            actor,
            action_type=AuditAction.FORCE_CHANGE_PASSWORD_FAILED,
            client_ip=client_ip,
        )
    await redis.delete(f"pw_verify_fail:{actor.uuid}")

    new_hash = await hash_password(req.new_password)
    new_access_jti = str(uuid.uuid4())
    new_refresh_jti = str(uuid.uuid4())

    await redis.ping()
    await conn.autocommit(False)
    try:
        async with conn.cursor(**_cursor_kwargs()) as cur:
            await cur.execute(
                """
                UPDATE users
                SET password = %s,
                    must_change_password = FALSE,
                    password_changed_at = NOW()
                WHERE uuid = %s AND is_deleted = FALSE
                """,
                (new_hash, actor.uuid),
            )

        await record_audit_log(
            conn,
            actor=actor,
            action_type=AuditAction.FORCE_CHANGE_PASSWORD,
            target_type="users",
            target_id=actor.uuid,
            target_name=actor.name,
            ip_address=client_ip,
        )
        # VULN-13: 기존 세션 전역 무효화 이후 신규 Access/Refresh 발급(iat > user_token_revoked_at 보장, token_exempt 미부여)
        await revoke_all_user_tokens(redis, actor.uuid, current_jti=actor.jti)
        await asyncio.sleep(0.001)
        new_sid = str(uuid.uuid4())
        new_access = create_access_token(
            actor.uuid,
            login_id=actor.id,
            role=actor.role,
            jti=new_access_jti,
            extra_claims={"sid": new_sid},
        )
        new_refresh = create_refresh_token(actor.uuid, jti=new_refresh_jti, extra_claims={"sid": new_sid})
        await store_refresh_token(redis, actor.uuid, new_refresh_jti)
        await touch_session_activity(redis, new_access_jti, get_settings().ACCESS_TOKEN_EXPIRE_MINUTES * 60, sid=new_sid)
        await conn.commit()
    except BaseException:
        await rollback_or_close(conn)
        raise
    finally:
        await restore_autocommit_or_close(conn)

    return SrFormat.ok(
        data={
            "access_token": new_access,
            "refresh_token": new_refresh,
            "must_change_password": False,
        },
        message="비밀번호가 안전하게 변경되었습니다. 정상 서비스를 이용하실 수 있습니다.",
    ).model_dump()


@auth_router.patch("/email")
async def change_email(
    req: ChangeEmailRequest,
    request: Request,
    actor: Actor = Depends(get_current_user),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """[AUTH-10] 내 이메일 변경 (비밀번호 + 1회성 OTP 토큰 검증 후 전역 세션 무효화)."""
    client_ip = get_client_ip(request)
    await check_rate_limit(redis, f"rate_limit:change_email:{actor.uuid}", limit=5, window_seconds=60)

    new_email = req.new_email.strip().lower()
    if not validate_email_format(new_email):
        raise AppException(ErrorCode.VALIDATION_ERROR, "올바른 이메일 형식이 아닙니다.")

    async with conn.cursor(**_cursor_kwargs()) as cur:
        await cur.execute(
            "SELECT password FROM users WHERE uuid = %s AND is_deleted = FALSE LIMIT 1",
            (actor.uuid,),
        )
        u_row = await cur.fetchone()
    if not u_row or not await verify_password(req.password, u_row.get("password")):
        await _handle_password_verify_failure(
            conn,
            redis,
            actor,
            action_type=AuditAction.EMAIL_CHANGE_FAILED,
            client_ip=client_ip,
        )
    await redis.delete(f"pw_verify_fail:{actor.uuid}")

    payload = decode_token(req.email_change_token, TokenPurpose.EMAIL_CHANGE)
    # SEC-06: 토큰 소유자(sub)가 현재 로그인 사용자(actor.uuid)와 일치하는지 강제 검증
    if str(payload.get("sub") or "").strip() != actor.uuid:
        raise AppException(ErrorCode.UNAUTHORIZED, "이메일 인증 토큰의 소유자가 일치하지 않습니다.")
    if str(payload.get("email") or "").strip().lower() != new_email:
        raise AppException(ErrorCode.UNAUTHORIZED, "이메일 인증 토큰이 새 이메일과 일치하지 않습니다.")

    one_time_key = f"one_time_token:{TokenPurpose.EMAIL_CHANGE.value}:{payload['jti']}"
    if not await redis.get(one_time_key):
        raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않거나 이미 사용된 이메일 인증 토큰입니다.")

    await redis.ping()
    await conn.autocommit(False)
    try:
        async with conn.cursor(**_cursor_kwargs()) as cur:
            # SEC-04: 중복 이메일 검사를 1회성 토큰 소비 이전에 수행
            await cur.execute(
                "SELECT uuid FROM users WHERE email = %s AND uuid != %s LIMIT 1",
                (new_email, actor.uuid),
            )
            if await cur.fetchone():
                raise AppException(ErrorCode.DUPLICATE_LOGIN_ID, "이미 사용 중인 이메일 주소입니다.")
            if actor.role == "student":
                await cur.execute(
                    "SELECT uuid FROM students WHERE email = %s AND uuid != %s LIMIT 1",
                    (new_email, actor.uuid),
                )
            else:
                await cur.execute(
                    "SELECT uuid FROM teachers WHERE email = %s AND uuid != %s LIMIT 1",
                    (new_email, actor.uuid),
                )
            if await cur.fetchone():
                raise AppException(ErrorCode.DUPLICATE_LOGIN_ID, "이미 사용 중인 이메일 주소입니다.")

            consumed = await consume_one_time_key(redis, one_time_key)
            if not consumed:
                raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않거나 이미 사용된 이메일 인증 토큰입니다.")

            await cur.execute(
                "UPDATE users SET email = %s WHERE uuid = %s AND is_deleted = FALSE",
                (new_email, actor.uuid),
            )
            if actor.role == "student":
                await cur.execute("UPDATE students SET email = %s WHERE uuid = %s", (new_email, actor.uuid))
            else:
                await cur.execute("UPDATE teachers SET email = %s WHERE uuid = %s", (new_email, actor.uuid))

        await record_audit_log(
            conn,
            actor=actor,
            action_type=AuditAction.EMAIL_CHANGE,
            target_type="users",
            target_id=actor.uuid,
            target_name=actor.name,
            ip_address=client_ip,
            details={"old_email": mask_email(actor.email or ""), "new_email": mask_email(new_email)},
        )
        await revoke_all_user_tokens(redis, actor.uuid, current_jti=actor.jti)
        await conn.commit()
    except BaseException as exc:
        await rollback_or_close(conn)
        if _is_duplicate_key_error(exc):
            raise AppException(ErrorCode.DUPLICATE_LOGIN_ID, "이미 사용 중인 이메일 주소입니다.") from exc
        raise
    finally:
        await restore_autocommit_or_close(conn)

    return SrFormat.ok(
        data=None,
        message="이메일이 변경되었습니다. 모든 기기에서 로그아웃되었으니 다시 로그인해주세요.",
    ).model_dump()


@auth_router.patch("/password")
async def change_password(
    req: ChangePasswordRequest,
    request: Request,
    actor: Actor = Depends(get_current_user),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """[AUTH-11] 마이페이지 일반 비밀번호 변경 및 전체 기기 세션 무효화."""
    client_ip = get_client_ip(request)
    await check_rate_limit(redis, f"rate_limit:change_pw:{actor.uuid}", limit=5, window_seconds=60)

    ensure_password_complexity(req.new_password, username=actor.id, email=actor.email)
    if req.current_password == req.new_password:
        raise AppException(ErrorCode.VALIDATION_ERROR, "새 비밀번호는 현재 비밀번호와 달라야 합니다.")

    async with conn.cursor(**_cursor_kwargs()) as cur:
        await cur.execute(
            "SELECT password FROM users WHERE uuid = %s AND is_deleted = FALSE LIMIT 1",
            (actor.uuid,),
        )
        u_row = await cur.fetchone()
    if not u_row or not await verify_password(req.current_password, u_row.get("password")):
        await _handle_password_verify_failure(
            conn,
            redis,
            actor,
            action_type=AuditAction.PASSWORD_CHANGE_FAILED,
            client_ip=client_ip,
        )
    await redis.delete(f"pw_verify_fail:{actor.uuid}")

    new_hash = await hash_password(req.new_password)
    await redis.ping()
    await conn.autocommit(False)
    try:
        async with conn.cursor(**_cursor_kwargs()) as cur:
            await cur.execute(
                """
                UPDATE users
                SET password = %s,
                    password_changed_at = NOW()
                WHERE uuid = %s AND is_deleted = FALSE
                """,
                (new_hash, actor.uuid),
            )

        await record_audit_log(
            conn,
            actor=actor,
            action_type=AuditAction.PASSWORD_CHANGE,
            target_type="users",
            target_id=actor.uuid,
            target_name=actor.name,
            ip_address=client_ip,
        )
        await revoke_all_user_tokens(redis, actor.uuid, current_jti=actor.jti)
        await conn.commit()
    except BaseException:
        await rollback_or_close(conn)
        raise
    finally:
        await restore_autocommit_or_close(conn)

    return SrFormat.ok(
        data=None,
        message="비밀번호가 변경되었습니다. 모든 기기에서 세션이 무효화되었습니다.",
    ).model_dump()
