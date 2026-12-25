"""
core/authorization.py - Meister V2 실시간 RBAC, Bug 8 학급 격리 및 Part A~D 정책 모듈.

- JWT 내 변조 가능 클레임(position, grade, class, delegated_permissions, must_change_password)을
  절대 신뢰하지 않고 매 요청 Redis 블랙리스트/전역폐기 + MySQL 실시간 조회로 Actor를 구성합니다.
- 3역할(student=0, teacher=1, admin=2), 3직책(정담임, 부담임, 일반교사) 전용입니다.
- `sast_domain_check.py`의 `AUTH_PREFIXES`(`get_current_`, `require_`) 및
  `STUDENT_AUTHZ_CALLS`(`authorize_student_access`, `authorize_submission_access`) 심볼 규약을 준수합니다.
"""

from __future__ import annotations

import json
import logging
import math
import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import Depends, Query, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from core.audit import AuditAction, write_audit_log
from core.circuit_breaker import StrictRedisWrapper
from core.config import get_settings
from core.database import get_db, get_redis
from core.exceptions import AppException, ErrorCode
from core.security import (
    TokenPurpose,
    blacklist_token,
    decode_token,
    get_client_ip,
    is_ip_in_allowlist,
    touch_session_activity,
)

try:
    from asyncmy.cursors import DictCursor
except (ImportError, ModuleNotFoundError):  # pragma: no cover
    DictCursor = None  # type: ignore

logger = logging.getLogger("meister.authorization")
http_bearer = HTTPBearer(auto_error=False)

VALID_TEACHER_POSITIONS = frozenset({"정담임", "부담임", "일반교사"})
HOMEROOM_POSITIONS = frozenset({"정담임", "부담임"})

MUST_CHANGE_ALLOWED_ENDPOINTS = frozenset(
    {
        ("PATCH", "/api/v2/auth/force-change-password"),
        ("GET", "/api/v2/auth/me"),
        ("POST", "/api/v2/auth/logout"),
    }
)

_ROLE_STR_MAP: dict[Any, str] = {
    0: "student",
    "0": "student",
    "student": "student",
    1: "teacher",
    "1": "teacher",
    "teacher": "teacher",
    2: "admin",
    "2": "admin",
    "admin": "admin",
}

_ROLE_CODE_MAP: dict[str, int] = {
    "student": 0,
    "teacher": 1,
    "admin": 2,
}


def normalize_role(role: Any) -> str:
    """역할 값(0/1/2 또는 문자열)을 표준 문자열('student'|'teacher'|'admin')로 정규화합니다."""
    if role in _ROLE_STR_MAP:
        return _ROLE_STR_MAP[role]
    if isinstance(role, str):
        lowered = role.strip().lower()
        if lowered in _ROLE_STR_MAP:
            return _ROLE_STR_MAP[lowered]
    raise AppException(ErrorCode.FORBIDDEN, "유효하지 않은 사용자 역할입니다.")


def role_to_code(role: Any) -> int:
    """역할을 DB `users.role` TINYINT(0, 1, 2)로 변환합니다."""
    norm = normalize_role(role)
    return _ROLE_CODE_MAP[norm]


class Actor(BaseModel):
    """매 요청 Redis + MySQL 실시간 조회로 생성되는 인증 주체 컨텍스트."""

    uuid: str
    id: str
    name: str
    email: str | None = None
    role: str
    role_code: int
    must_change_password: bool = False
    jti: str = ""
    sid: str | None = None
    iat: float = 0.0
    exp: int = 0
    token: str = ""

    # Student attributes
    student_id: int | None = None
    student_uid: str | None = None
    admission_year: int | None = None
    enrollment_status: str | None = None

    # Teacher attributes
    teachers_id: int | None = None
    position: str | None = None
    delegated_permissions: tuple[str, ...] = Field(default_factory=tuple)

    # Shared academic / homeroom class attributes
    grade: int | None = None
    class_no: int | None = None
    number: int | None = None
    year_id: int | None = None

    def get(self, key: str, default: Any = None) -> Any:
        return getattr(self, key, default)


def _cursor_kwargs() -> dict[str, Any]:
    return {"cursor": DictCursor} if DictCursor is not None else {}


async def _load_actor_from_db(
    conn: Any,
    user_uuid: str,
    *,
    jti: str,
    iat: float,
    exp: int,
    token: str,
    sid: str | None = None,
) -> Actor:
    async with conn.cursor(**_cursor_kwargs()) as cur:
        await cur.execute(
            """
            SELECT uuid, id, email, role, must_change_password, is_deleted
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
        role_code = _ROLE_CODE_MAP[role_str]
        must_change = bool(u_row["must_change_password"])

        actor_data: dict[str, Any] = {
            "uuid": u_row["uuid"],
            "id": u_row["id"],
            "name": u_row["id"],
            "email": u_row.get("email"),
            "role": role_str,
            "role_code": role_code,
            "must_change_password": must_change,
            "jti": jti,
            "sid": sid,
            "iat": iat,
            "exp": exp,
            "token": token,
        }

        if role_str == "student":
            await cur.execute(
                """
                SELECT s.student_id, s.student_uid, s.admission_year, s.name, s.email,
                       s.enrollment_status, s.is_deleted,
                       sar.grade, sar.class AS class_no, sar.number, sar.year_id
                FROM students s
                LEFT JOIN student_academic_records sar ON sar.student_id = s.student_id
                LEFT JOIN academic_years ay ON sar.year_id = ay.year_id
                WHERE s.uuid = %s AND COALESCE(s.is_deleted, FALSE) = FALSE
                ORDER BY ay.is_activated DESC, ay.year DESC
                LIMIT 1
                """,
                (user_uuid,),
            )
            st_row = await cur.fetchone()
            if not st_row:
                raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않거나 삭제된 학생 계정입니다.")
            actor_data["student_id"] = st_row["student_id"]
            actor_data["student_uid"] = st_row["student_uid"]
            actor_data["admission_year"] = st_row["admission_year"]
            actor_data["name"] = st_row["name"]
            actor_data["enrollment_status"] = st_row["enrollment_status"]
            if not actor_data["email"]:
                actor_data["email"] = st_row.get("email")
            if st_row.get("year_id") is not None:
                actor_data["grade"] = st_row.get("grade")
                actor_data["class_no"] = st_row.get("class_no")
                actor_data["number"] = st_row.get("number")
                actor_data["year_id"] = st_row.get("year_id")

        else:
            await cur.execute(
                """
                SELECT t.teachers_id, t.name, t.position, t.grade, t.class AS class_no,
                       t.email, t.is_deleted,
                       tya.position AS tya_position, tya.grade AS tya_grade,
                       tya.class AS tya_class_no, tya.year_id AS tya_year_id
                FROM teachers t
                LEFT JOIN academic_years ay ON ay.status = 'ACTIVE'
                LEFT JOIN teacher_yearly_assignments tya
                       ON tya.teacher_id = t.teachers_id
                      AND tya.year_id = ay.year_id
                      AND tya.is_active = TRUE
                WHERE t.uuid = %s AND COALESCE(t.is_deleted, FALSE) = FALSE
                LIMIT 1
                """,
                (user_uuid,),
            )
            t_row = await cur.fetchone()
            if role_str == "teacher" and not t_row:
                raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않거나 삭제된 교사 계정입니다.")
            if t_row:
                t_id = t_row["teachers_id"]
                actor_data["teachers_id"] = t_id
                actor_data["name"] = t_row["name"]
                if not actor_data["email"]:
                    actor_data["email"] = t_row.get("email")

                position = "일반교사"
                t_grade = None
                t_class = None

                if t_row.get("tya_year_id") is not None:
                    position = (t_row.get("tya_position") or "일반교사").strip()
                    t_grade = t_row.get("tya_grade")
                    t_class = t_row.get("tya_class_no")
                    actor_data["year_id"] = t_row.get("tya_year_id")

                if position not in VALID_TEACHER_POSITIONS:
                    position = "일반교사"
                    t_grade = None
                    t_class = None

                actor_data["position"] = position
                actor_data["grade"] = t_grade
                actor_data["class_no"] = t_class

                await cur.execute(
                    """
                    SELECT permission_code
                    FROM teacher_delegated_permissions
                    WHERE teacher_id = %s
                    """,
                    (t_id,),
                )
                perm_rows = await cur.fetchall() or []
                actor_data["delegated_permissions"] = tuple(
                    r["permission_code"] for r in perm_rows if r.get("permission_code")
                )

    return Actor(**actor_data)


def _is_must_change_allowed_request(request: Request | None) -> bool:
    if request is None:
        return False
    method = request.method.upper()
    path = request.url.path.rstrip("/") or "/"
    return (method, path) in MUST_CHANGE_ALLOWED_ENDPOINTS


async def _verify_session_revocation_and_idle(
    *,
    redis: StrictRedisWrapper,
    conn: Any,
    user_uuid: str,
    jti: str,
    iat: float | None,
    exp: int,
    actor_id: str | None = None,
    actor_role: str = "system",
    request: Request | None = None,
    sid: str | None = None,
) -> None:
    """Fail-Closed 블랙리스트, 전역 폐기(token_exempt 포함), 만료 및 유휴 타임아웃을 통합 검증합니다."""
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

    cfg = get_settings()
    now_ts = time.time()
    if exp > 0 and now_ts >= exp:
        raise AppException(ErrorCode.UNAUTHORIZED, "만료된 세션입니다. 다시 로그인해주세요.")

    if cfg.SESSION_IDLE_TIMEOUT_MINUTES > 0 and jti:
        remaining_ttl = max(1, int(exp - now_ts)) if exp > 0 else max(1, cfg.ACCESS_TOKEN_EXPIRE_MINUTES * 60)
        if last_active_raw is not None:
            last_str = (
                last_active_raw.decode("utf-8") if isinstance(last_active_raw, bytes) else str(last_active_raw)
            ).strip()
            try:
                last_active = float(last_str)
            except ValueError as exc:
                raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않은 세션 상태입니다. 다시 로그인해주세요.") from exc
            if not math.isfinite(last_active):
                raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않은 세션 상태입니다. 다시 로그인해주세요.")
        else:
            last_active = iat if (iat is not None and math.isfinite(iat)) else now_ts

        if now_ts - last_active > cfg.SESSION_IDLE_TIMEOUT_MINUTES * 60:
            await blacklist_token(redis, jti, remaining_ttl)
            resolved_actor_id = actor_id
            resolved_actor_role = actor_role
            if resolved_actor_id is None and conn is not None:
                try:
                    async with conn.cursor(**_cursor_kwargs()) as cur:
                        await cur.execute(
                            """
                            SELECT uuid, id, email, role, must_change_password, is_deleted
                            FROM users
                            WHERE uuid = %s AND is_deleted = FALSE
                            LIMIT 1
                            """,
                            (user_uuid,),
                        )
                        u_meta = await cur.fetchone()
                    if u_meta:
                        resolved_actor_id = str(u_meta["id"]) if u_meta.get("id") is not None else None
                        resolved_actor_role = normalize_role(u_meta["role"])
                except Exception as exc:  # noqa: BLE001
                    logger.warning("유휴 세션 감사 메타데이터 조회 실패: %s", type(exc).__name__)
            await write_audit_log(
                conn,
                actor_uuid=user_uuid,
                actor_id=resolved_actor_id,
                actor_role=resolved_actor_role,
                action_type=AuditAction.SESSION_IDLE_TIMEOUT.value,
                target_type="session",
                target_id=jti,
                ip_address=get_client_ip(request) if request is not None else None,
                details={"idle_timeout_minutes": cfg.SESSION_IDLE_TIMEOUT_MINUTES},
            )
            raise AppException(
                ErrorCode.UNAUTHORIZED,
                "일정 시간 동안 활동이 없어 자동으로 접속이 차단되었습니다. 다시 로그인해주세요.",
            )
        coalesce_sec = min(60.0, max(5.0, cfg.SESSION_IDLE_TIMEOUT_MINUTES * 60 * 0.25))
        if last_active_raw is None or (now_ts - last_active) >= coalesce_sec:
            await touch_session_activity(redis, jti, remaining_ttl, sid=sid)


async def _enforce_admin_ip_allowlist(conn: Any, actor: Actor, request: Request | None) -> None:
    cfg = get_settings()
    if actor.role == "admin" and cfg.ADMIN_ALLOWED_IPS and request is not None:
        client_ip = get_client_ip(request)
        if not is_ip_in_allowlist(client_ip, cfg.ADMIN_ALLOWED_IPS):
            await write_audit_log(
                conn,
                actor_uuid=actor.uuid,
                actor_id=actor.id,
                actor_name=actor.name,
                actor_role=actor.role,
                action_type=AuditAction.ADMIN_IP_DENIED.value,
                target_type="admin_access",
                target_id=request.url.path,
                ip_address=client_ip,
                details={"path": request.url.path, "method": request.method},
            )
            raise AppException(
                ErrorCode.FORBIDDEN,
                "허용되지 않은 IP 주소에서는 관리자 기능에 접근할 수 없습니다.",
            )


async def authenticate_bearer_token(
    *,
    token: str,
    conn: Any,
    redis: StrictRedisWrapper,
    request: Request | None = None,
    allow_must_change: bool = False,
) -> Actor:
    """JWT 검증 + Redis 블랙리스트/전역 폐기 + MySQL 실시간 Actor 재조회를 수행합니다."""
    payload = decode_token(token, TokenPurpose.ACCESS)
    user_uuid = str(payload["sub"])
    jti = str(payload["jti"])
    sid = str(payload["sid"]).strip() if payload.get("sid") else None
    iat = float(payload["iat"])
    exp = int(float(payload["exp"]))

    await _verify_session_revocation_and_idle(
        redis=redis,
        conn=conn,
        user_uuid=user_uuid,
        jti=jti,
        iat=iat,
        exp=exp,
        actor_id=str(payload.get("id")) if payload.get("id") is not None else None,
        actor_role=str(payload.get("role") or "system"),
        request=request,
        sid=sid,
    )

    actor = await _load_actor_from_db(conn, user_uuid, jti=jti, iat=iat, exp=exp, token=token, sid=sid)
    await _enforce_admin_ip_allowlist(conn, actor, request)

    if actor.must_change_password and not allow_must_change and not _is_must_change_allowed_request(request):
        raise AppException(ErrorCode.MUST_CHANGE_PASSWORD)

    return actor


async def _require_access_credentials(
    credentials: HTTPAuthorizationCredentials | None = Depends(http_bearer),
) -> HTTPAuthorizationCredentials:
    """DB/Redis 커넥션 획득 전 Bearer 헤더 존재 여부와 Access JWT 서명·만료를 선검증합니다."""
    if not credentials or not credentials.credentials:
        raise AppException(ErrorCode.UNAUTHORIZED, "인증 토큰이 누락되었거나 Bearer 형식이 아닙니다.")
    decode_token(credentials.credentials, TokenPurpose.ACCESS)
    return credentials


async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_require_access_credentials),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> Actor:
    """인증된 현재 사용자(Actor)를 반환합니다 (`must_change_password=TRUE` 시 3개 경로 외 차단)."""
    if not credentials or not credentials.credentials:
        raise AppException(ErrorCode.UNAUTHORIZED, "인증 토큰이 누락되었거나 Bearer 형식이 아닙니다.")
    return await authenticate_bearer_token(
        token=credentials.credentials,
        conn=conn,
        redis=redis,
        request=request,
        allow_must_change=False,
    )


async def get_current_user_allow_must_change(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_require_access_credentials),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> Actor:
    """`must_change_password=TRUE` 계정의 화이트리스트 3경로(`/force-change-password`, `/me`, `/logout`) 전용 의존성."""
    if not credentials or not credentials.credentials:
        raise AppException(ErrorCode.UNAUTHORIZED, "인증 토큰이 누락되었거나 Bearer 형식이 아닙니다.")
    return await authenticate_bearer_token(
        token=credentials.credentials,
        conn=conn,
        redis=redis,
        request=request,
        allow_must_change=True,
    )


async def get_current_user_with_query_token(
    request: Request,
    ticket: str | None = Query(default=None, description="SSE 전용 60초 1회용 스트림 티켓 (권장)"),
    token: str | None = Query(default=None, description="SSE 액세스 토큰 (비프로덕션 하위 호환)"),
    credentials: HTTPAuthorizationCredentials | None = Depends(http_bearer),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> Actor:
    """
    EventSource/SSE 등 커스텀 헤더 불가 엔드포인트용 인증 의존성.
    - 우선순위: Bearer 헤더 -> 60초 1회용 `ticket`(Redis Lua 소비) -> 비프로덕션 하위 호환 `token`
    - SEC-11e: 프로덕션 환경에서는 장기 JWT의 URL 쿼리(`?token=`) 노출을 차단합니다.
    """
    if credentials and credentials.credentials:
        return await authenticate_bearer_token(
            token=credentials.credentials.strip(),
            conn=conn,
            redis=redis,
            request=request,
            allow_must_change=False,
        )

    if ticket and ticket.strip():
        from core.security import consume_one_time_key

        consumed_raw = await consume_one_time_key(redis, f"sse_ticket:{ticket.strip()}")
        if not consumed_raw:
            raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않거나 만료된 SSE 티켓입니다.")

        ticket_issued_at: float | None = None
        ticket_jti: str = ""
        ticket_exp: int = 0
        consumed_uuid: str = ""
        if consumed_raw.startswith("{"):
            try:
                ticket_data = json.loads(consumed_raw)
                consumed_uuid = str(ticket_data.get("uuid") or "").strip()
                ticket_jti = str(ticket_data.get("jti") or "").strip()
                if ticket_data.get("iat") is not None:
                    ticket_issued_at = float(ticket_data["iat"])
                    if not math.isfinite(ticket_issued_at):
                        raise ValueError("non-finite iat")
                if ticket_data.get("exp") is not None:
                    raw_exp = float(ticket_data["exp"])
                    if not math.isfinite(raw_exp) or raw_exp <= 0:
                        raise ValueError("invalid exp")
                    ticket_exp = int(raw_exp)
            except (ValueError, TypeError) as exc:
                raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않은 SSE 티켓 형식입니다.") from exc
        elif ":" in consumed_raw:
            parts = consumed_raw.split(":", 3)
            consumed_uuid = parts[0].strip()
            try:
                if len(parts) >= 2 and parts[1].strip():
                    ticket_issued_at = float(parts[1].strip())
                    if not math.isfinite(ticket_issued_at):
                        raise ValueError("non-finite iat")
                if len(parts) >= 3:
                    ticket_jti = parts[2].strip()
                if len(parts) == 4 and parts[3].strip():
                    raw_exp = float(parts[3].strip())
                    if not math.isfinite(raw_exp) or raw_exp <= 0:
                        raise ValueError("invalid exp")
                    ticket_exp = int(raw_exp)
            except ValueError as exc:
                raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않은 SSE 티켓 형식입니다.") from exc
        else:
            consumed_uuid = consumed_raw.strip()

        if not consumed_uuid:
            raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않은 SSE 티켓입니다.")

        await _verify_session_revocation_and_idle(
            redis=redis,
            conn=conn,
            user_uuid=consumed_uuid,
            jti=ticket_jti,
            iat=ticket_issued_at,
            exp=ticket_exp,
            request=request,
        )

        # exp=0 방지: 스트림 생명주기 연장(streams.alive의 iat+3600 폴백) 차단
        effective_exp = ticket_exp if ticket_exp > 0 else int(time.time()) + 60
        actor = await _load_actor_from_db(
            conn,
            consumed_uuid,
            jti=ticket_jti,
            iat=ticket_issued_at or 0.0,
            exp=effective_exp,
            token="",
        )
        await _enforce_admin_ip_allowlist(conn, actor, request)
        if actor.must_change_password:
            raise AppException(ErrorCode.MUST_CHANGE_PASSWORD)
        return actor

    if token and token.strip():
        from core.config import get_settings

        if get_settings().is_production:
            raise AppException(
                ErrorCode.UNAUTHORIZED,
                "프로덕션 환경에서는 URL 쿼리 토큰(?token=) 대신 1회용 SSE 티켓(?ticket=)을 사용해야 합니다.",
            )
        return await authenticate_bearer_token(
            token=token.strip(),
            conn=conn,
            redis=redis,
            request=request,
            allow_must_change=False,
        )

    raise AppException(ErrorCode.UNAUTHORIZED, "인증 토큰 또는 SSE 티켓이 누락되었습니다.")


def require_roles(*roles: str | int) -> Callable[..., Actor]:
    """허용된 역할 집합 중 하나를 보유한 인증 사용자만 통과시키는 의존성 팩토리."""
    allowed = frozenset(normalize_role(r) for r in roles)

    async def _role_dependency(actor: Actor = Depends(get_current_user)) -> Actor:
        if actor.role not in allowed:
            raise AppException(ErrorCode.FORBIDDEN)
        return actor

    return _role_dependency


require_student = require_roles("student")
require_teacher = require_roles("teacher")
require_admin = require_roles("admin")
require_staff = require_roles("teacher", "admin")


def require_delegated_permission(*permission_codes: str) -> Callable[..., Actor]:
    """`admin` 또는 지정된 위임 권한(`teacher_delegated_permissions`) 보유 교사만 허용합니다."""
    required = frozenset(permission_codes)

    async def _delegated_dependency(actor: Actor = Depends(get_current_user)) -> Actor:
        if actor.role == "admin":
            return actor
        if actor.role == "teacher" and (set(actor.delegated_permissions) & required):
            return actor
        raise AppException(ErrorCode.FORBIDDEN, "해당 작업에 대한 관리자 위임 권한이 없습니다.")

    return _delegated_dependency


async def _log_class_scope_violation(
    conn: Any,
    actor: Actor,
    *,
    target_type: str,
    target_id: int | str | None = None,
    target_name: str | None = None,
    request: Request | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    payload = {
        "assigned_grade": actor.grade,
        "assigned_class": actor.class_no,
        "position": actor.position,
        **(details or {}),
    }
    await write_audit_log(
        conn,
        actor_uuid=actor.uuid,
        actor_id=actor.id,
        actor_name=actor.name,
        actor_role=actor.role,
        action_type=AuditAction.CLASS_SCOPE_VIOLATION.value,
        target_type=target_type,
        target_id=target_id,
        target_name=target_name,
        ip_address=get_client_ip(request),
        details=payload,
    )


async def resolve_teacher_scope(
    actor: Actor,
    conn: Any,
    *,
    requested_grade: int | None = None,
    requested_class: int | None = None,
    requested_all: bool | None = None,
    request: Request | None = None,
) -> dict[str, Any]:
    """
    Bug 8 학급 격리 검증기:
    - `admin`: 전 학급 허용
    - `정담임`/`부담임`: 담당 (grade, class) 강제 바인딩. 타 학급 파라미터나 `all=true` 전달 시
      무시하지 않고 즉시 `403 FORBIDDEN_CLASS_ACCESS` + 감사 로그 기록
    - `일반교사`: 담임 학급이 없으므로 학급 전용 목록 접근 시 `403 FORBIDDEN_CLASS_ACCESS` + 감사 로그
    """
    if actor.role == "admin":
        return {
            "role": "admin",
            "grade": requested_grade,
            "class_no": requested_class,
            "is_unrestricted": True,
        }

    if actor.role != "teacher":
        raise AppException(ErrorCode.FORBIDDEN)

    violation_details = {
        "requested_grade": requested_grade,
        "requested_class": requested_class,
        "requested_all": bool(requested_all),
    }

    if actor.position not in HOMEROOM_POSITIONS or actor.grade is None or actor.class_no is None:
        await _log_class_scope_violation(
            conn,
            actor,
            target_type="CLASS_SCOPE",
            target_id=f"{requested_grade}-{requested_class}",
            request=request,
            details=violation_details,
        )
        raise AppException(ErrorCode.FORBIDDEN_CLASS_ACCESS)

    if requested_all is True or (
        requested_grade is not None and int(requested_grade) != int(actor.grade)
    ) or (
        requested_class is not None and int(requested_class) != int(actor.class_no)
    ):
        await _log_class_scope_violation(
            conn,
            actor,
            target_type="CLASS_SCOPE",
            target_id=f"{requested_grade}-{requested_class}",
            request=request,
            details=violation_details,
        )
        raise AppException(ErrorCode.FORBIDDEN_CLASS_ACCESS)

    return {
        "role": "teacher",
        "position": actor.position,
        "grade": int(actor.grade),
        "class_no": int(actor.class_no),
        "is_unrestricted": False,
    }


async def get_current_teacher_scope(
    request: Request,
    grade: int | None = Query(default=None),
    class_no: int | None = Query(default=None),
    all: bool | None = Query(default=None),
    actor: Actor = Depends(get_current_user),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    """FastAPI 의존성용 학급 격리 스코프 검증기."""
    return await resolve_teacher_scope(
        actor,
        conn,
        requested_grade=grade,
        requested_class=class_no,
        requested_all=all,
        request=request,
    )


async def resolve_student_id(conn: Any, identifier: Any) -> int | None:
    """정수 PK, 로그인 ID, UUID 또는 이메일로부터 `students.student_id`를 조회합니다."""
    if identifier is None:
        return None
    s_val = str(identifier).strip()
    if not s_val:
        return None

    async with conn.cursor(**_cursor_kwargs()) as cur:
        if isinstance(identifier, int) or s_val.isdigit():
            await cur.execute(
                "SELECT student_id FROM students WHERE student_id = %s AND COALESCE(is_deleted, FALSE) = FALSE LIMIT 1",
                (int(s_val),),
            )
            row = await cur.fetchone()
            return int(row["student_id"]) if row else None

        if "@" in s_val:
            await cur.execute(
                "SELECT student_id FROM students WHERE email = %s AND COALESCE(is_deleted, FALSE) = FALSE LIMIT 1",
                (s_val,),
            )
            row = await cur.fetchone()
            if row:
                return int(row["student_id"])
            await cur.execute(
                """
                SELECT s.student_id
                FROM students s
                JOIN users u ON s.uuid = u.uuid
                WHERE u.email = %s AND COALESCE(s.is_deleted, FALSE) = FALSE AND u.is_deleted = FALSE
                LIMIT 1
                """,
                (s_val,),
            )
            row = await cur.fetchone()
            return int(row["student_id"]) if row else None

        await cur.execute(
            "SELECT student_id FROM students WHERE uuid = %s AND COALESCE(is_deleted, FALSE) = FALSE LIMIT 1",
            (s_val,),
        )
        row = await cur.fetchone()
        if row:
            return int(row["student_id"])

        await cur.execute(
            """
            SELECT s.student_id
            FROM students s
            JOIN users u ON s.uuid = u.uuid
            WHERE u.id = %s AND COALESCE(s.is_deleted, FALSE) = FALSE AND u.is_deleted = FALSE
            LIMIT 1
            """,
            (s_val,),
        )
        row = await cur.fetchone()
        return int(row["student_id"]) if row else None


async def get_student_academic_record(
    student_id: int,
    conn: Any,
    year: int | None = None,
    year_id: int | None = None,
) -> dict[str, Any] | None:
    """학생의 특정 학년도(또는 활성/최신 학년도) 학적(학년·반·번호)을 조회합니다."""
    async with conn.cursor(**_cursor_kwargs()) as cur:
        if year_id is not None:
            await cur.execute(
                """
                SELECT sar.grade, sar.class AS class_no, sar.number, ay.year, ay.year_id
                FROM student_academic_records sar
                JOIN academic_years ay ON sar.year_id = ay.year_id
                WHERE sar.student_id = %s AND sar.year_id = %s
                LIMIT 1
                """,
                (student_id, year_id),
            )
            return await cur.fetchone()

        if year is not None:
            await cur.execute(
                """
                SELECT sar.grade, sar.class AS class_no, sar.number, ay.year, ay.year_id
                FROM student_academic_records sar
                JOIN academic_years ay ON sar.year_id = ay.year_id
                WHERE sar.student_id = %s AND ay.year = %s
                LIMIT 1
                """,
                (student_id, year),
            )
            return await cur.fetchone()

        await cur.execute(
            """
            SELECT sar.grade, sar.class AS class_no, sar.number, ay.year, ay.year_id
            FROM student_academic_records sar
            JOIN academic_years ay ON sar.year_id = ay.year_id
            WHERE sar.student_id = %s
            ORDER BY ay.is_activated DESC, ay.year DESC
            LIMIT 1
            """,
            (student_id,),
        )
        return await cur.fetchone()


async def authorize_student_access(
    actor: Actor,
    student_id: int | str,
    conn: Any,
    year: int | None = None,
    year_id: int | None = None,
    action: str = "read",
    request: Request | None = None,
) -> int:
    """
    학생 스코프 IDOR/BOLA 및 Bug 8 학급 격리 통합 검증.
    성공 시 정규화된 `student_id`(int)를 반환합니다.
    """
    if actor.role == "student":
        if action in (
            "review",
            "approve",
            "reject",
            "score_modify",
            "manage_points",
            "appeal_review",
            "teacher_direct_grant",
        ):
            raise AppException(ErrorCode.FORBIDDEN)
        if actor.student_id is None:
            raise AppException(ErrorCode.FORBIDDEN)

        if isinstance(student_id, int) or str(student_id).strip().isdigit():
            if int(str(student_id).strip()) != int(actor.student_id):
                raise AppException(ErrorCode.FORBIDDEN, "본인의 데이터만 접근할 수 있습니다.")
            return int(actor.student_id)

        resolved = await resolve_student_id(conn, student_id)
        if resolved is None or resolved != int(actor.student_id):
            raise AppException(ErrorCode.FORBIDDEN, "본인의 데이터만 접근할 수 있습니다.")
        return int(actor.student_id)

    # SEC-11e: 404/403 오라클 방지를 위해 기본 역할/액션 권한 검사를 DB 존재 조회보다 선행
    if actor.role == "admin":
        if action in ("student_submit", "student_resubmit", "student_appeal"):
            raise AppException(ErrorCode.FORBIDDEN)
    elif actor.role == "teacher":
        if action in ("student_submit", "student_resubmit", "student_delete", "student_appeal"):
            raise AppException(ErrorCode.FORBIDDEN)
    else:
        raise AppException(ErrorCode.FORBIDDEN)

    resolved_student_id = await resolve_student_id(conn, student_id)
    if resolved_student_id is None:
        raise AppException(ErrorCode.USER_NOT_FOUND, "학생 계정 정보를 찾을 수 없습니다.")

    if actor.role == "admin":
        return resolved_student_id

    if actor.role == "teacher":
        # 교사 전교생 직접 부여 / 상벌점 부여 (`SUB-11/12`, `PNT-02`, `VOL-14/15`)
        if action in ("teacher_direct_grant", "manage_points"):
            return resolved_student_id

        record = await get_student_academic_record(resolved_student_id, conn, year=year, year_id=year_id)
        if not record:
            raise AppException(ErrorCode.USER_NOT_FOUND, "해당 학년도의 학생 학적 정보를 찾을 수 없습니다.")

        matched, _ = await _is_homeroom_of_student(
            actor,
            resolved_student_id,
            conn,
            year_id=record.get("year_id"),
        )
        if not matched:
            await _log_class_scope_violation(
                conn,
                actor,
                target_type="STUDENT",
                target_id=resolved_student_id,
                request=request,
                details={
                    "action": action,
                    "student_id": resolved_student_id,
                    "student_grade": record["grade"],
                    "student_class": record["class_no"],
                    "target_year_id": record.get("year_id"),
                },
            )
            raise AppException(ErrorCode.FORBIDDEN_CLASS_ACCESS)

        return resolved_student_id

    raise AppException(ErrorCode.FORBIDDEN)


async def _fetch_submission_with_student(conn: Any, submission_id: int) -> dict[str, Any]:
    kst_today = datetime.now(timezone(timedelta(hours=9))).date().isoformat()
    async with conn.cursor(**_cursor_kwargs()) as cur:
        await cur.execute(
            """
            SELECT s.submission_id, s.student_id, s.item_id, s.activity_year_id,
                   s.status_code, s.granted_score, s.reviewer_id, s.registered_by_uuid,
                   s.data_source, s.approval_stage, s.file_path, s.version,
                   st.uuid AS student_uuid, st.name AS student_name
            FROM submissions s
            JOIN students st ON s.student_id = st.student_id
            JOIN users u ON u.uuid = st.uuid
            WHERE s.submission_id = %s
              AND COALESCE(s.is_deleted, FALSE) = FALSE
              AND COALESCE(st.is_deleted, FALSE) = FALSE
              AND u.is_deleted = FALSE
              AND (st.retention_until IS NULL OR st.retention_until >= %s)
            LIMIT 1
            """,
            (submission_id, kst_today),
        )
        row = await cur.fetchone()
    if not row:
        raise AppException(ErrorCode.SUBMISSION_NOT_FOUND)
    return row


async def get_teacher_yearly_assignment(
    teacher_id: int,
    conn: Any,
    *,
    year_id: int | None = None,
    year: int | None = None,
) -> dict[str, Any] | None:
    """특정 학년도(또는 활성 학년도)의 활성 교사 보직/담임 배정(`is_active = TRUE`)을 조회합니다."""
    async with conn.cursor(**_cursor_kwargs()) as cur:
        if year_id is not None:
            await cur.execute(
                """
                SELECT tya.position, tya.grade, tya.class AS class_no, tya.year_id
                FROM teacher_yearly_assignments tya
                WHERE tya.teacher_id = %s AND tya.year_id = %s AND tya.is_active = TRUE
                LIMIT 1
                """,
                (teacher_id, year_id),
            )
            return await cur.fetchone()

        if year is not None:
            await cur.execute(
                """
                SELECT tya.position, tya.grade, tya.class AS class_no, tya.year_id
                FROM teacher_yearly_assignments tya
                JOIN academic_years ay ON tya.year_id = ay.year_id
                WHERE tya.teacher_id = %s AND ay.year = %s AND tya.is_active = TRUE
                LIMIT 1
                """,
                (teacher_id, year),
            )
            return await cur.fetchone()

        await cur.execute(
            """
            SELECT tya.position, tya.grade, tya.class AS class_no, tya.year_id
            FROM teacher_yearly_assignments tya
            JOIN academic_years ay ON tya.year_id = ay.year_id
            WHERE tya.teacher_id = %s AND ay.status = 'ACTIVE' AND tya.is_active = TRUE
            LIMIT 1
            """,
            (teacher_id,),
        )
        return await cur.fetchone()


async def _is_homeroom_of_student(
    actor: Actor,
    student_id: int,
    conn: Any,
    *,
    year_id: int | None = None,
    year: int | None = None,
) -> tuple[bool, dict[str, Any] | None]:
    rec = await get_student_academic_record(student_id, conn, year=year, year_id=year_id)
    if not rec:
        return False, None
    if actor.teachers_id is None:
        return False, rec

    target_year_id = rec.get("year_id")
    if actor.year_id is not None and target_year_id is not None and int(actor.year_id) == int(target_year_id):
        pos = (actor.position or "일반교사").strip()
        t_grade = actor.grade
        t_class = actor.class_no
    else:
        tya = await get_teacher_yearly_assignment(
            int(actor.teachers_id),
            conn,
            year_id=int(target_year_id) if target_year_id is not None else None,
            year=year,
        )
        if not tya:
            return False, rec
        pos = (tya.get("position") or "일반교사").strip()
        t_grade = tya.get("grade")
        t_class = tya.get("class_no")

    if pos not in HOMEROOM_POSITIONS or t_grade is None or t_class is None:
        return False, rec
    matched = int(rec["grade"]) == int(t_grade) and int(rec["class_no"]) == int(t_class)
    return matched, rec


async def authorize_submission_review(
    actor: Actor,
    submission_id: int,
    conn: Any,
    request: Request | None = None,
) -> dict[str, Any]:
    """
    `SUB-06` 승인 / `SUB-07` 반려 전용 인가:
    오직 해당 학생 학급의 `정담임`/`부담임` 교사만 허용합니다.
    - `student`, `admin`, `일반교사` -> `403 FORBIDDEN_EVALUATOR`
    - 타 학급 `정담임`/`부담임` -> `403 FORBIDDEN_CLASS_ACCESS` + 감사 로그
    """
    sub_row = await _fetch_submission_with_student(conn, submission_id)

    if actor.role != "teacher":
        raise AppException(ErrorCode.FORBIDDEN_EVALUATOR)

    activity_year_id = sub_row.get("activity_year_id")
    if actor.year_id is not None and activity_year_id is not None and int(actor.year_id) == int(activity_year_id):
        if actor.position not in HOMEROOM_POSITIONS:
            raise AppException(ErrorCode.FORBIDDEN_EVALUATOR)
    elif actor.teachers_id is not None:
        tya = await get_teacher_yearly_assignment(
            int(actor.teachers_id),
            conn,
            year_id=int(activity_year_id) if activity_year_id is not None else None,
        )
        if not tya or (tya.get("position") or "").strip() not in HOMEROOM_POSITIONS:
            if actor.position not in HOMEROOM_POSITIONS:
                raise AppException(ErrorCode.FORBIDDEN_EVALUATOR)
            await _log_class_scope_violation(
                conn,
                actor,
                target_type="SUBMISSION",
                target_id=submission_id,
                target_name=sub_row.get("student_name"),
                request=request,
                details={
                    "action": "review",
                    "student_id": sub_row["student_id"],
                    "activity_year_id": activity_year_id,
                },
            )
            raise AppException(ErrorCode.FORBIDDEN_CLASS_ACCESS)
    else:
        raise AppException(ErrorCode.FORBIDDEN_EVALUATOR)

    matched, rec = await _is_homeroom_of_student(
        actor,
        int(sub_row["student_id"]),
        conn,
        year_id=activity_year_id,
    )
    if not matched:
        await _log_class_scope_violation(
            conn,
            actor,
            target_type="SUBMISSION",
            target_id=submission_id,
            target_name=sub_row.get("student_name"),
            request=request,
            details={
                "action": "review",
                "student_id": sub_row["student_id"],
                "student_grade": rec.get("grade") if rec else None,
                "student_class": rec.get("class_no") if rec else None,
            },
        )
        raise AppException(ErrorCode.FORBIDDEN_CLASS_ACCESS)

    return sub_row


async def authorize_submission_access(
    actor: Actor,
    submission_id: int,
    conn: Any,
    action: str = "read",
    request: Request | None = None,
) -> dict[str, Any]:
    """
    제출물(`submissions`) 행 단위 통합 인가 (`SUB-03/04/05/06/07/08/09/10/17`).
    """
    if action in ("approve", "reject"):
        return await authorize_submission_review(actor, submission_id, conn, request=request)

    sub_row = await _fetch_submission_with_student(conn, submission_id)
    target_student_id = int(sub_row["student_id"])
    status_code = int(sub_row["status_code"])
    data_source = (sub_row.get("data_source") or "STUDENT_SUBMISSION").strip()

    if action in ("read", "download-ticket", "download_ticket"):
        if actor.role == "admin":
            return sub_row
        if actor.role == "student":
            if actor.student_id != target_student_id:
                raise AppException(ErrorCode.FORBIDDEN, "본인의 증빙자료만 접근할 수 있습니다.")
            return sub_row
        if actor.role == "teacher":
            if data_source == "TEACHER_DIRECT" and sub_row.get("registered_by_uuid") == actor.uuid:
                return sub_row
            matched, rec = await _is_homeroom_of_student(
                actor, target_student_id, conn, year_id=sub_row.get("activity_year_id")
            )
            if matched:
                return sub_row
            await _log_class_scope_violation(
                conn,
                actor,
                target_type="SUBMISSION",
                target_id=submission_id,
                target_name=sub_row.get("student_name"),
                request=request,
                details={
                    "action": action,
                    "student_id": target_student_id,
                    "student_grade": rec.get("grade") if rec else None,
                    "student_class": rec.get("class_no") if rec else None,
                },
            )
            raise AppException(ErrorCode.FORBIDDEN_CLASS_ACCESS)
        raise AppException(ErrorCode.FORBIDDEN)

    if action in ("resubmit", "appeal"):
        if actor.role != "student" or actor.student_id != target_student_id:
            raise AppException(ErrorCode.FORBIDDEN, "학생 본인만 재제출 또는 이의신청할 수 있습니다.")
        return sub_row

    if action == "delete":
        # 상태(409) 오라클 방지를 위해 주체별 소유권/역할 인가를 상태 검사보다 먼저 수행합니다.
        if actor.role == "student":
            if actor.student_id != target_student_id:
                raise AppException(ErrorCode.FORBIDDEN, "타인의 제출물은 삭제할 수 없습니다.")
        elif actor.role == "teacher":
            if data_source != "TEACHER_DIRECT" or sub_row.get("registered_by_uuid") != actor.uuid:
                raise AppException(ErrorCode.FORBIDDEN, "직접 부여한 교사 본인 또는 관리자만 삭제할 수 있습니다.")
        elif actor.role != "admin":
            raise AppException(ErrorCode.FORBIDDEN)

        if status_code in (7, 8):
            raise AppException(ErrorCode.CONFLICT, "인증위원회 심의 완료 또는 수여 완료된 건은 삭제할 수 없습니다.")
        if status_code == 3 and data_source != "TEACHER_DIRECT":
            raise AppException(ErrorCode.CONFLICT, "이미 인정 완료된 학생 제출 건은 삭제할 수 없습니다.")
        if status_code in (2, 6):
            raise AppException(ErrorCode.CONFLICT, "검토 중이거나 이의신청 중인 제출 건은 삭제할 수 없습니다.")

        if status_code in (1, 4, 5):
            if actor.role in ("admin", "student"):
                return sub_row
            raise AppException(ErrorCode.FORBIDDEN)

        if status_code == 3 and data_source == "TEACHER_DIRECT":
            if actor.role in ("admin", "teacher"):
                return sub_row
            raise AppException(ErrorCode.FORBIDDEN, "직접 부여한 교사 본인 또는 관리자만 삭제할 수 있습니다.")

        raise AppException(ErrorCode.CONFLICT)

    if action == "score_modify":
        if actor.role == "student":
            raise AppException(ErrorCode.FORBIDDEN)
        if actor.role == "admin":
            return sub_row
        if actor.role == "teacher":
            if sub_row.get("registered_by_uuid") == actor.uuid or (
                actor.teachers_id is not None and sub_row.get("reviewer_id") == actor.teachers_id
            ):
                return sub_row
            activity_year_id = sub_row.get("activity_year_id")
            matched, rec = await _is_homeroom_of_student(
                actor, target_student_id, conn, year_id=activity_year_id
            )
            if matched:
                return sub_row
            was_homeroom = actor.position in HOMEROOM_POSITIONS
            if not was_homeroom and actor.teachers_id is not None and activity_year_id is not None:
                tya = await get_teacher_yearly_assignment(
                    int(actor.teachers_id), conn, year_id=int(activity_year_id)
                )
                was_homeroom = bool(tya and (tya.get("position") or "").strip() in HOMEROOM_POSITIONS)
            if was_homeroom:
                await _log_class_scope_violation(
                    conn,
                    actor,
                    target_type="SUBMISSION",
                    target_id=submission_id,
                    target_name=sub_row.get("student_name"),
                    request=request,
                    details={
                        "action": "score_modify",
                        "student_id": target_student_id,
                        "student_grade": rec.get("grade") if rec else None,
                        "student_class": rec.get("class_no") if rec else None,
                    },
                )
                raise AppException(ErrorCode.FORBIDDEN_CLASS_ACCESS)
            raise AppException(ErrorCode.FORBIDDEN, "부여 교사, 해당 학급 담임 또는 관리자만 점수를 수정할 수 있습니다.")
        raise AppException(ErrorCode.FORBIDDEN)

    if action == "appeal_review":
        if actor.role == "admin":
            return sub_row
        if actor.role != "teacher":
            raise AppException(ErrorCode.FORBIDDEN_EVALUATOR)
        activity_year_id = sub_row.get("activity_year_id")
        matched, rec = await _is_homeroom_of_student(
            actor, target_student_id, conn, year_id=activity_year_id
        )
        if matched:
            return sub_row
        was_homeroom = actor.position in HOMEROOM_POSITIONS
        if not was_homeroom and actor.teachers_id is not None and activity_year_id is not None:
            tya = await get_teacher_yearly_assignment(
                int(actor.teachers_id), conn, year_id=int(activity_year_id)
            )
            was_homeroom = bool(tya and (tya.get("position") or "").strip() in HOMEROOM_POSITIONS)
        if not was_homeroom:
            raise AppException(ErrorCode.FORBIDDEN_EVALUATOR)
        await _log_class_scope_violation(
            conn,
            actor,
            target_type="SUBMISSION",
            target_id=submission_id,
            target_name=sub_row.get("student_name"),
            request=request,
            details={
                "action": "appeal_review",
                "student_id": target_student_id,
                "student_grade": rec.get("grade") if rec else None,
                "student_class": rec.get("class_no") if rec else None,
            },
        )
        raise AppException(ErrorCode.FORBIDDEN_CLASS_ACCESS)

    raise AppException(ErrorCode.VALIDATION_ERROR, f"지원하지 않는 제출물 액션입니다: {action}")


def authorize_point_grant(actor: Actor) -> None:
    """`PNT-02` 상벌점 부여 권한: 교사(`teacher`) 전용 (`admin` 금지)."""
    if actor.role != "teacher":
        raise AppException(ErrorCode.FORBIDDEN, "상벌점 부여는 교사 전용 기능입니다.")


async def authorize_point_mutation(
    actor: Actor,
    point_row: dict[str, Any],
    conn: Any,
    action: str = "modify",
) -> None:
    """
    `PNT-04`/`PNT-05` 상벌점 수정/삭제 권한:
    - 원칙적으로 부여 교사(`teachers_id`) 본인만 허용
    - 부여 교사가 `teachers_id IS NULL`이거나 `teachers.is_deleted=TRUE` / `users.is_deleted=TRUE`인 경우
      예외적으로 `admin`에게 권한 이관
    """
    if actor.role == "student":
        raise AppException(ErrorCode.FORBIDDEN)

    granting_teacher_id = point_row.get("teachers_id")

    if actor.role == "teacher":
        if granting_teacher_id is not None and actor.teachers_id == granting_teacher_id:
            return
        raise AppException(ErrorCode.FORBIDDEN, "본인이 부여한 상벌점만 수정/삭제할 수 있습니다.")

    if actor.role == "admin":
        if granting_teacher_id is None:
            return
        async with conn.cursor(**_cursor_kwargs()) as cur:
            await cur.execute(
                """
                SELECT COALESCE(t.is_deleted, FALSE) AS teacher_deleted,
                       COALESCE(u.is_deleted, FALSE) AS user_deleted
                FROM teachers t
                LEFT JOIN users u ON t.uuid = u.uuid
                WHERE t.teachers_id = %s
                LIMIT 1
                """,
                (granting_teacher_id,),
            )
            t_row = await cur.fetchone()
        if not t_row or bool(t_row["teacher_deleted"]) or bool(t_row["user_deleted"]):
            return
        raise AppException(ErrorCode.FORBIDDEN, "부여 교사가 재직 중인 상벌점은 관리자도 수정/삭제할 수 없습니다.")

    raise AppException(ErrorCode.FORBIDDEN)


async def authorize_file_ownership(
    actor: Actor,
    file_path: str,
    conn: Any,
    request: Request | None = None,
) -> None:
    """
    3개 파일 참조 테이블(`submissions`, `volunteer_plans`, `volunteer_records`)을 조회하여
    파일 열람/티켓 발급 소유권 및 학급 스코프를 검증합니다.
    DB에 참조가 없는 파일(예: `system/`, `exports/`)은 `admin` 전용입니다.
    """
    clean_rel = file_path.strip().replace("\\", "/").lstrip("/")
    clean_rel = clean_rel.removeprefix("uploads/")
    db_web_path = f"/uploads/{clean_rel}"

    async with conn.cursor(**_cursor_kwargs()) as cur:
        await cur.execute(
            """
            SELECT submission_id
            FROM submissions
            WHERE file_path IN (%s, %s) AND COALESCE(is_deleted, FALSE) = FALSE
            LIMIT 1
            """,
            (db_web_path, clean_rel),
        )
        sub_row = await cur.fetchone()
        if sub_row:
            await authorize_submission_access(
                actor, int(sub_row["submission_id"]), conn, action="read", request=request
            )
            return

        await cur.execute(
            """
            SELECT student_id, year_id
            FROM volunteer_plans
            WHERE file_path IN (%s, %s) AND is_deleted = FALSE
            LIMIT 1
            """,
            (db_web_path, clean_rel),
        )
        plan_row = await cur.fetchone()
        if plan_row:
            await authorize_student_access(
                actor,
                int(plan_row["student_id"]),
                conn,
                year_id=plan_row.get("year_id"),
                action="read",
                request=request,
            )
            return

        await cur.execute(
            """
            SELECT student_id, year_id
            FROM volunteer_records
            WHERE file_path IN (%s, %s) AND is_deleted = FALSE
            LIMIT 1
            """,
            (db_web_path, clean_rel),
        )
        vol_row = await cur.fetchone()
        if vol_row:
            await authorize_student_access(
                actor,
                int(vol_row["student_id"]),
                conn,
                year_id=vol_row.get("year_id"),
                action="read",
                request=request,
            )
            return

    if actor.role != "admin":
        raise AppException(ErrorCode.FORBIDDEN, "소유권이 확인되지 않은 파일에 접근할 수 없습니다.")
