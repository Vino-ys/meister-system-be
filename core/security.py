"""
core/security.py - 비밀번호 해싱, 상수시간 비교, PyJWT purpose 핀닝,
Redis Lua 4종 원자적 스크립트 및 신뢰 프록시 기반 클라이언트 IP 추출 모듈.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import time
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

import bcrypt
import jwt
from fastapi import Request

from core.config import _ALLOWED_JWT_ALGORITHMS, get_settings
from core.exceptions import AppException, ErrorCode

BCRYPT_ROUNDS = 12
BCRYPT_MAX_BYTES = 72

# "bssm-meister-dummy-timing-guard-v2"를 bcrypt(rounds=12)로 사전 해싱한 유효 60바이트 해시
DUMMY_HASH = "$2b$12$ZnQJ8d0aXO8Bmuz9GBOhoewvExbTY.9NdZEa03IMAIVNYwOpiRnb6"


class TokenPurpose(StrEnum):
    ACCESS = "access"
    REFRESH = "refresh"
    RESET_PASSWORD = "reset_password"
    EMAIL_CHANGE = "email_change"
    REGISTER = "register"


_PURPOSE_DEFAULT_TTL: dict[TokenPurpose, timedelta] = {
    TokenPurpose.ACCESS: timedelta(minutes=240),
    TokenPurpose.REFRESH: timedelta(days=14),
    TokenPurpose.RESET_PASSWORD: timedelta(minutes=10),
    TokenPurpose.EMAIL_CHANGE: timedelta(minutes=10),
    TokenPurpose.REGISTER: timedelta(minutes=10),
}


def constant_time_equals(a: str | bytes, b: str | bytes) -> bool:
    """타이밍 공격을 방어하는 상수시간 비교 (`hmac.compare_digest`)."""
    a_bytes = a.encode("utf-8") if isinstance(a, str) else bytes(a)
    b_bytes = b.encode("utf-8") if isinstance(b, str) else bytes(b)
    return hmac.compare_digest(a_bytes, b_bytes)


def sha256_hex(raw_value: str) -> str:
    """토큰 원문을 DB 저장용 SHA-256 hex 다이제스트로 해싱합니다."""
    return hashlib.sha256(raw_value.encode("utf-8")).hexdigest()


_REPEATED_CHAR_RE = re.compile(r"(.)\1{3,}", re.IGNORECASE)


def _has_sequential_run(password: str, run_length: int = 4) -> bool:
    """4자 이상 연속 오름차순/내림차순 영문 또는 숫자 시퀀스 포함 여부를 검사합니다."""
    lowered = password.lower()
    if len(lowered) < run_length:
        return False
    for idx in range(len(lowered) - run_length + 1):
        window = lowered[idx : idx + run_length]
        if not (window.isdigit() or (window.isascii() and window.isalpha())):
            continue
        diffs = [ord(window[i + 1]) - ord(window[i]) for i in range(run_length - 1)]
        if all(d == 1 for d in diffs) or all(d == -1 for d in diffs):
            return True
    return False


def validate_password_complexity(
    password: str,
    *,
    username: str | None = None,
    email: str | None = None,
) -> bool:
    """
    비밀번호 복잡도 검증 (개인정보의 안전성 확보조치 기준 제5조):
    - UTF-8 최대 72바이트 이하
    - 영문자([A-Za-z]), 숫자([0-9]), 특수문자 중:
      - 3종 이상 조합: 최소 8자 이상
      - 2종 조합: 최소 10자 이상
    - 동일 문자 4회 이상 연속 반복, 4자 이상 연속 영문/숫자 시퀀스 차단
    - 계정 ID 또는 이메일 로컬파트(3자 이상) 포함 차단
    """
    if not password or not isinstance(password, str):
        return False
    pw_bytes = password.encode("utf-8")
    if len(pw_bytes) > BCRYPT_MAX_BYTES:
        return False

    has_letter = bool(re.search(r"[A-Za-z]", password))
    has_digit = bool(re.search(r"[0-9]", password))
    has_special = any(not ch.isalnum() and not ch.isspace() for ch in password)
    char_types = int(has_letter) + int(has_digit) + int(has_special)

    if not ((char_types >= 3 and len(password) >= 8) or (char_types >= 2 and len(password) >= 10)):
        return False

    if _REPEATED_CHAR_RE.search(password):
        return False
    if _has_sequential_run(password, run_length=4):
        return False

    pw_lower = password.lower()
    if username:
        user_token = username.strip().lower()
        if len(user_token) >= 3 and user_token in pw_lower:
            return False
    if email and "@" in email:
        local_token = email.split("@", 1)[0].strip().lower()
        if len(local_token) >= 3 and local_token in pw_lower:
            return False

    return True


def ensure_password_complexity(
    password: str,
    *,
    username: str | None = None,
    email: str | None = None,
) -> None:
    """비밀번호 복잡도 미충족 시 `400 INVALID_PASSWORD_FORMAT`을 발생시킵니다."""
    if not validate_password_complexity(password, username=username, email=email):
        raise AppException(ErrorCode.INVALID_PASSWORD_FORMAT)


def generate_initial_password(length: int = 12) -> str:
    """CSPRNG 기반 초기 비밀번호 생성 (대문자/소문자/숫자/특수문자 각 1자 이상, 혼동 문자 제외)."""
    target_len = max(12, length)
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    lower = "abcdefghijkmnpqrstuvwxyz"
    digits = "23456789"
    special = "!@#$%^&*_-+="
    alphabet = upper + lower + digits + special
    rng = secrets.SystemRandom()
    chars = [
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(special),
        *(secrets.choice(alphabet) for _ in range(target_len - 4)),
    ]
    rng.shuffle(chars)
    return "".join(chars)


def hash_password_sync(password: str) -> str:
    """비밀번호를 bcrypt(rounds=12)로 해싱합니다 (72바이트 초과 차단)."""
    pw_bytes = password.encode("utf-8")
    if len(pw_bytes) > BCRYPT_MAX_BYTES:
        raise AppException(
            ErrorCode.INVALID_PASSWORD_FORMAT,
            "비밀번호는 UTF-8 기준 72바이트를 초과할 수 없습니다.",
        )
    salt = bcrypt.gensalt(rounds=BCRYPT_ROUNDS)
    return bcrypt.hashpw(pw_bytes, salt).decode("utf-8")


async def hash_password(password: str) -> str:
    """이벤트 루프 블로킹을 방지하며 비동기로 비밀번호를 해싱합니다."""
    return await asyncio.to_thread(hash_password_sync, password)


def verify_password_sync(plain_password: str, hashed_password: str | None) -> bool:
    """bcrypt 상수시간 비밀번호 검증 (비유효/누락 해시에도 DUMMY_HASH로 동일 연산 수행)."""
    if not plain_password:
        bcrypt.checkpw(b"empty-password-guard", DUMMY_HASH.encode("utf-8"))
        return False

    pw_bytes = plain_password.encode("utf-8")
    if len(pw_bytes) > BCRYPT_MAX_BYTES:
        bcrypt.checkpw(b"oversized-password-guard", DUMMY_HASH.encode("utf-8"))
        return False

    if not hashed_password or not isinstance(hashed_password, str):
        bcrypt.checkpw(pw_bytes, DUMMY_HASH.encode("utf-8"))
        return False

    try:
        return bcrypt.checkpw(pw_bytes, hashed_password.encode("utf-8"))
    except ValueError:
        bcrypt.checkpw(pw_bytes, DUMMY_HASH.encode("utf-8"))
        return False


async def verify_password(plain_password: str, hashed_password: str | None) -> bool:
    """이벤트 루프 블로킹 없이 비동기로 비밀번호를 검증합니다."""
    return await asyncio.to_thread(verify_password_sync, plain_password, hashed_password)


async def verify_dummy_password(plain_password: str) -> bool:
    """계정 미존재 시 타이밍 편차를 제거하기 위해 DUMMY_HASH 연산을 수행하고 False를 반환합니다."""
    return await verify_password(plain_password, DUMMY_HASH)


# ==============================================================================
# PyJWT HS256 생성 및 purpose 핀닝 검증
# ==============================================================================

def _resolve_purpose(purpose: TokenPurpose | str) -> TokenPurpose:
    if isinstance(purpose, TokenPurpose):
        return purpose
    return TokenPurpose(str(purpose).strip().lower())


def _current_timestamp_float() -> float:
    """서브초(마이크로초) 정밀도의 현재 UTC Unix 타임스탬프를 반환합니다."""
    return round(time.time(), 6)


def create_access_token(
    subject_uuid: str,
    *,
    login_id: str | None = None,
    role: str | None = None,
    jti: str | None = None,
    expires_delta: timedelta | None = None,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    """Access Token (HS256, purpose='access', 기본 240분)을 발급합니다."""
    cfg = get_settings()
    now_ts = _current_timestamp_float()
    ttl = expires_delta or timedelta(minutes=cfg.ACCESS_TOKEN_EXPIRE_MINUTES)
    payload: dict[str, Any] = {
        "sub": subject_uuid,
        "jti": jti or str(uuid.uuid4()),
        "purpose": TokenPurpose.ACCESS.value,
        "iat": now_ts,
        "exp": int(now_ts + ttl.total_seconds()),
    }
    if login_id is not None:
        payload["id"] = login_id
    if role is not None:
        payload["role"] = role
    if extra_claims:
        for k, v in extra_claims.items():
            if k not in ("sub", "jti", "purpose", "iat", "exp"):
                payload[k] = v
    return jwt.encode(payload, cfg.JWT_SECRET_KEY, algorithm=cfg.JWT_ALGORITHM)


def create_refresh_token(
    subject_uuid: str,
    *,
    jti: str | None = None,
    expires_delta: timedelta | None = None,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    """Refresh Token (HS256, purpose='refresh', 기본 14일)을 발급합니다."""
    cfg = get_settings()
    now_ts = _current_timestamp_float()
    ttl = expires_delta or timedelta(days=cfg.REFRESH_TOKEN_EXPIRE_DAYS)
    payload: dict[str, Any] = {
        "sub": subject_uuid,
        "jti": jti or str(uuid.uuid4()),
        "purpose": TokenPurpose.REFRESH.value,
        "iat": now_ts,
        "exp": int(now_ts + ttl.total_seconds()),
    }
    if extra_claims:
        for k, v in extra_claims.items():
            if k not in ("sub", "jti", "purpose", "iat", "exp"):
                payload[k] = v
    return jwt.encode(payload, cfg.JWT_SECRET_KEY, algorithm=cfg.JWT_ALGORITHM)


def create_purpose_token(
    subject_uuid: str,
    purpose: TokenPurpose | str,
    *,
    jti: str | None = None,
    expires_delta: timedelta | None = None,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    """단기 목적성 토큰(reset_password, email_change, register — 기본 10분)을 발급합니다."""
    cfg = get_settings()
    resolved_purpose = _resolve_purpose(purpose)
    if resolved_purpose in (TokenPurpose.ACCESS, TokenPurpose.REFRESH):
        raise ValueError("Use create_access_token or create_refresh_token for session tokens")

    now_ts = _current_timestamp_float()
    ttl = expires_delta or timedelta(minutes=cfg.PURPOSE_TOKEN_EXPIRE_MINUTES)
    payload: dict[str, Any] = {
        "sub": subject_uuid,
        "jti": jti or str(uuid.uuid4()),
        "purpose": resolved_purpose.value,
        "iat": now_ts,
        "exp": int(now_ts + ttl.total_seconds()),
    }
    if extra_claims:
        for k, v in extra_claims.items():
            if k not in ("sub", "jti", "purpose", "iat", "exp"):
                payload[k] = v
    return jwt.encode(payload, cfg.JWT_SECRET_KEY, algorithm=cfg.JWT_ALGORITHM)


def decode_token(token: str, expected_purpose: TokenPurpose | str) -> dict[str, Any]:
    """
    HS256 알고리즘 고정 및 필수 클레임(sub, jti, purpose, iat, exp) · purpose 핀닝을 검증합니다.
    실패 시 `401 UNAUTHORIZED`를 발생시킵니다.
    """
    if not token or not isinstance(token, str):
        raise AppException(ErrorCode.UNAUTHORIZED, "인증 토큰이 누락되었습니다.")

    cfg = get_settings()
    jwt_alg = (cfg.JWT_ALGORITHM or "").strip()
    if jwt_alg not in _ALLOWED_JWT_ALGORITHMS:
        raise AppException(ErrorCode.UNAUTHORIZED, "허용되지 않은 JWT 알고리즘 설정입니다.")

    expected = _resolve_purpose(expected_purpose).value

    try:
        payload = jwt.decode(
            token,
            cfg.JWT_SECRET_KEY,
            algorithms=[jwt_alg],
            options={"require": ["sub", "jti", "purpose", "iat", "exp"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise AppException(ErrorCode.UNAUTHORIZED, "토큰이 만료되었습니다. 다시 로그인해주세요.") from exc
    except jwt.InvalidTokenError as exc:
        raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않은 인증 토큰입니다.") from exc

    for claim_name in ("sub", "jti", "purpose"):
        claim_val = payload.get(claim_name)
        if not isinstance(claim_val, str) or claim_val.strip() == "":
            raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않은 인증 토큰입니다.")

    if payload.get("purpose") != expected:
        raise AppException(ErrorCode.UNAUTHORIZED, "허용되지 않은 토큰 용도입니다.")

    return payload


# ==============================================================================
# Redis 4종 원자적 Lua 스크립트 및 세션 폐기 유틸리티
# ==============================================================================

_LUA_CONSUME_REFRESH_RTR = """
local revoked_at = redis.call('GET', KEYS[2])
local token_iat = tonumber(ARGV[3])
if revoked_at and token_iat then
    local revoked_ts = tonumber(revoked_at)
    if revoked_ts and token_iat <= revoked_ts then
        redis.call('DEL', KEYS[1])
        return 'REVOKED'
    end
end
local used = redis.call('GET', KEYS[3])
if used then
    redis.call('SETEX', KEYS[2], tonumber(ARGV[2]), ARGV[1])
    redis.call('DEL', KEYS[1])
    return 'REUSED'
end
local val = redis.call('GET', KEYS[1])
if not val then
    return 'MISSING'
end
redis.call('DEL', KEYS[1])
redis.call('SETEX', KEYS[3], tonumber(ARGV[4]), '1')
return 'OK'
"""

_LUA_CONSUME_DOWNLOAD_TICKET = """
local raw = redis.call('GET', KEYS[1])
if not raw then
    return nil
end
redis.call('DEL', KEYS[1])
local ok, data = pcall(cjson.decode, raw)
if not ok or type(data) ~= 'table' then
    return 'INVALID'
end
local expected = tostring(data['file_path'] or '')
expected = string.gsub(expected, '\\\\', '/')
expected = string.gsub(expected, '^/+', '')
if string.sub(expected, 1, 8) == 'uploads/' then
    expected = string.sub(expected, 9)
end
if expected == ARGV[1] then
    return raw
end
return 'PATH_MISMATCH'
"""

_LUA_RATE_LIMIT = """
local current = redis.call('INCR', KEYS[1])
if current == 1 or redis.call('TTL', KEYS[1]) < 0 then
    redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
end
return current
"""

_LUA_OTP_ATTEMPT = """
local otp = redis.call('GET', KEYS[1])
if not otp then
    return {'MISSING', 0}
end
local max_attempts = tonumber(ARGV[1]) or 5
local submitted = tostring(ARGV[2] or '')
otp = string.match(otp, '^%s*(.-)%s*$') or ''

local attempts = redis.call('INCR', KEYS[2])
local otp_ttl = redis.call('TTL', KEYS[1])
if otp_ttl > 0 and (attempts == 1 or redis.call('TTL', KEYS[2]) < 0) then
    redis.call('EXPIRE', KEYS[2], otp_ttl)
end
if attempts > max_attempts then
    redis.call('DEL', KEYS[1], KEYS[2])
    return {'MAX_ATTEMPTS', attempts}
end

local len_a = #otp
local len_b = #submitted
local len_diff = len_a - len_b
local diff = len_diff * len_diff
local cmp_len = len_a
if len_b > cmp_len then
    cmp_len = len_b
end
for i = 1, cmp_len do
    local ba = string.byte(otp, i) or 0
    local bb = string.byte(submitted, i) or 0
    local d = ba - bb
    diff = diff + d * d
end

if diff == 0 and len_a > 0 then
    redis.call('DEL', KEYS[1], KEYS[2])
    return {'MATCH', attempts}
end
if attempts >= max_attempts then
    redis.call('DEL', KEYS[1], KEYS[2])
    return {'MAX_ATTEMPTS', attempts}
end
return {'MISMATCH', attempts}
"""

_LUA_CONSUME_ONCE = """
local val = redis.call('GET', KEYS[1])
if not val then
    return nil
end
redis.call('DEL', KEYS[1])
return val
"""


async def store_refresh_token(
    redis: Any,
    user_uuid: str,
    jti: str,
    ttl_seconds: int | None = None,
) -> None:
    """신규 Refresh Token JTI를 Redis에 저장하고 사용자별 JTI Set(`user_refresh_jtis:{uuid}`)에 O(1) 등록합니다."""
    cfg = get_settings()
    ttl = ttl_seconds or (cfg.REFRESH_TOKEN_EXPIRE_DAYS * 86400)
    await redis.setex(f"refresh_token:{user_uuid}:{jti}", ttl, "1")
    idx_key = f"user_refresh_jtis:{user_uuid}"
    await redis.sadd(idx_key, jti)
    await redis.expire(idx_key, ttl + 60)


async def revoke_single_refresh_token(redis: Any, user_uuid: str, jti: str) -> None:
    """단일 Refresh Token JTI를 삭제하고 사용자별 JTI 인덱스에서 제거합니다."""
    await redis.delete(f"refresh_token:{user_uuid}:{jti}")
    await redis.srem(f"user_refresh_jtis:{user_uuid}", jti)


async def revoke_user_refresh_tokens(redis: Any, user_uuid: str) -> int:
    """사용자별 JTI Set(`user_refresh_jtis:{uuid}`)을 통해 O(K) 복잡도로 모든 Refresh Token을 삭제합니다."""
    idx_key = f"user_refresh_jtis:{user_uuid}"
    jtis = await redis.smembers(idx_key)
    keys_to_delete = [
        f"refresh_token:{user_uuid}:{jti.decode('utf-8') if isinstance(jti, bytes) else str(jti)}"
        for jti in (jtis or ())
    ]
    keys_to_delete.append(idx_key)
    return int(await redis.delete(*keys_to_delete))


async def consume_refresh_token_rtr(
    redis: Any,
    user_uuid: str,
    jti: str,
    *,
    token_iat: float | None = None,
    revocation_ttl_seconds: int | None = None,
    used_marker_ttl_seconds: int | None = None,
) -> None:
    """
    Refresh Token Rotation(RTR) 원자적 소비:
    - 전역 폐기 시각(`user_token_revoked_at:{uuid}`) 이전/동일 토큰이면 즉시 `'REVOKED'` -> `401 TOKEN_REVOKED`
    - 정상 시 1회 소비 및 사용 흔적 기록
    - 이미 소비된 토큰 재사용 감지 시 `user_token_revoked_at:{uuid}` 전역 무효화 후 `401 TOKEN_REVOKED`
    - 미존재/만료 시 `401 UNAUTHORIZED`
    """
    cfg = get_settings()
    default_rev_ttl = max(cfg.ACCESS_TOKEN_EXPIRE_MINUTES * 60, cfg.REFRESH_TOKEN_EXPIRE_DAYS * 86400) + 60
    rev_ttl = revocation_ttl_seconds if revocation_ttl_seconds is not None else default_rev_ttl
    used_ttl = used_marker_ttl_seconds if used_marker_ttl_seconds is not None else (cfg.REFRESH_TOKEN_EXPIRE_DAYS * 86400)
    now_ts = str(_current_timestamp_float())
    iat_arg = "" if token_iat is None else str(float(token_iat))

    result = await redis.eval(
        _LUA_CONSUME_REFRESH_RTR,
        3,
        f"refresh_token:{user_uuid}:{jti}",
        f"user_token_revoked_at:{user_uuid}",
        f"refresh_token_used:{user_uuid}:{jti}",
        now_ts,
        str(rev_ttl),
        iat_arg,
        str(used_ttl),
    )
    if isinstance(result, bytes):
        result = result.decode("utf-8")

    if result in ("REUSED", "REVOKED"):
        await redis.srem(f"user_refresh_jtis:{user_uuid}", jti)
        raise AppException(ErrorCode.TOKEN_REVOKED, "보안 조치로 세션이 무효화되었습니다. 다시 로그인해주세요.")
    if result != "OK":
        await redis.srem(f"user_refresh_jtis:{user_uuid}", jti)
        raise AppException(ErrorCode.UNAUTHORIZED, "유효하지 않거나 만료된 리프레시 토큰입니다.")
    await redis.srem(f"user_refresh_jtis:{user_uuid}", jti)


def _normalize_rel_file_path(file_path: str) -> str:
    clean = file_path.strip().replace("\\", "/").lstrip("/")
    clean = clean.removeprefix("uploads/")
    return os.path.normpath(clean).replace("\\", "/")


async def create_download_ticket(
    redis: Any,
    user_uuid: str,
    role: str,
    file_path: str,
    ttl_seconds: int = 60,
    *,
    actor_id: str | None = None,
    reason: str | None = None,
    jti: str | None = None,
    iat: float | None = None,
) -> str:
    """60초 TTL의 1회용 다운로드 티켓을 Redis에 발급합니다 (Fail-Closed)."""
    ticket_id = secrets.token_urlsafe(32)
    normalized_path = _normalize_rel_file_path(file_path)
    payload_dict: dict[str, Any] = {
        "uuid": user_uuid,
        "role": str(role),
        "file_path": normalized_path,
        "created_at": datetime.now(UTC).isoformat(),
    }
    if actor_id is not None:
        payload_dict["actor_id"] = str(actor_id)
    if reason is not None:
        payload_dict["reason"] = str(reason).strip()[:200]
    if jti is not None and str(jti).strip():
        payload_dict["jti"] = str(jti).strip()
    if iat is not None:
        payload_dict["iat"] = float(iat)
    payload = json.dumps(payload_dict, ensure_ascii=False)
    await redis.setex(f"download_ticket:{ticket_id}", ttl_seconds, payload)
    return ticket_id


async def consume_download_ticket(
    redis: Any,
    ticket_id: str,
    requested_file_path: str,
) -> dict[str, Any]:
    """
    60초 1회용 다운로드 티켓을 원자적 Lua(GET+DEL)로 소비합니다.
    경로 불일치·파싱 실패 시에도 티켓을 즉시 삭제하고 `401 INVALID_DOWNLOAD_TICKET`을 발생시킵니다.
    """
    if not ticket_id or not ticket_id.strip():
        raise AppException(ErrorCode.INVALID_DOWNLOAD_TICKET)

    req_norm = _normalize_rel_file_path(requested_file_path)
    res = await redis.eval(
        _LUA_CONSUME_DOWNLOAD_TICKET,
        1,
        f"download_ticket:{ticket_id.strip()}",
        req_norm,
    )
    if isinstance(res, bytes):
        res = res.decode("utf-8")

    if not res or res in ("INVALID", "PATH_MISMATCH"):
        raise AppException(ErrorCode.INVALID_DOWNLOAD_TICKET)

    try:
        data = json.loads(res)
    except Exception as exc:
        raise AppException(ErrorCode.INVALID_DOWNLOAD_TICKET) from exc

    return {
        "uuid": data.get("uuid"),
        "role": data.get("role"),
        "file_path": data.get("file_path"),
        "actor_id": data.get("actor_id"),
        "reason": data.get("reason"),
        "jti": data.get("jti"),
        "iat": data.get("iat"),
        "created_at": data.get("created_at"),
    }


async def increment_counter_with_ttl(
    redis: Any,
    key: str,
    ttl_seconds: int,
) -> int:
    """원자적 Lua `INCR` + `EXPIRE`로 카운터를 증가시키고 현재 값을 반환합니다."""
    return int(await redis.eval(_LUA_RATE_LIMIT, 1, key, str(int(ttl_seconds))))


async def check_rate_limit(
    redis: Any,
    key: str,
    limit: int,
    window_seconds: int = 60,
) -> int:
    """
    원자적 Lua `INCR` + `EXPIRE` 기반 Rate Limit 검사.
    초과 시 `429 RATE_LIMIT_EXCEEDED`를 발생시킵니다.
    """
    current = await increment_counter_with_ttl(redis, key, window_seconds)
    if current > limit:
        raise AppException(ErrorCode.RATE_LIMIT_EXCEEDED)
    return current


async def verify_and_track_otp_attempt(
    redis: Any,
    otp_key: str,
    attempts_key: str,
    submitted_code: str,
    max_attempts: int = 5,
) -> None:
    """
    원자적 Lua 스크립트 내부에서 OTP 상수시간 비교, 시도 횟수 추적 및 즉시 삭제를 단일 왕복으로 수행합니다.
    일치 또는 5회차 오답/초과 시 OTP 및 시도 키를 Lua 내부에서 원자적으로 삭제합니다.
    """
    submitted = "" if submitted_code is None else str(submitted_code).strip()
    raw_result = await redis.eval(
        _LUA_OTP_ATTEMPT,
        2,
        otp_key,
        attempts_key,
        str(int(max_attempts)),
        submitted,
    )
    if not isinstance(raw_result, (list, tuple)) or len(raw_result) < 2:
        raise AppException(ErrorCode.INVALID_OTP_CODE)

    status = raw_result[0].decode("utf-8") if isinstance(raw_result[0], bytes) else str(raw_result[0])

    if status == "MATCH":
        return
    if status == "MAX_ATTEMPTS":
        raise AppException(ErrorCode.OTP_MAX_ATTEMPTS_EXCEEDED)
    raise AppException(ErrorCode.INVALID_OTP_CODE)


async def consume_one_time_key(redis: Any, key: str) -> str | None:
    """Redis에서 일회용 키를 Lua 스크립트로 원자적으로 조회 및 삭제합니다."""
    raw = await redis.eval(_LUA_CONSUME_ONCE, 1, key)
    if raw is None:
        return None
    return raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)


async def touch_session_activity(
    redis: Any,
    jti: str,
    ttl_seconds: int,
    *,
    sid: str | None = None,
) -> None:
    """유휴 세션 타임아웃 슬라이딩 윈도우용 최종 활동 시각을 Redis에 갱신합니다."""
    now_str = str(_current_timestamp_float())
    if jti and ttl_seconds > 0:
        await redis.setex(
            f"session_last_active:{jti}",
            int(ttl_seconds),
            now_str,
        )
    if sid:
        cfg = get_settings()
        family_ttl = max(int(ttl_seconds), cfg.REFRESH_TOKEN_EXPIRE_DAYS * 86400)
        await redis.setex(f"session_family_last_active:{sid}", family_ttl, now_str)


async def blacklist_token(redis: Any, jti: str, ttl_seconds: int) -> None:
    """단일 Access Token JTI를 남은 수명 동안 Redis 블랙리스트에 등록합니다."""
    if jti and ttl_seconds > 0:
        await redis.setex(f"blacklist:{jti}", int(ttl_seconds), "1")


async def revoke_all_user_tokens(
    redis: Any,
    user_uuid: str,
    current_jti: str | None = None,
    exempt_jti: str | None = None,
) -> None:
    """사용자의 기존 발급 토큰(Access + Refresh)을 O(K) 복잡도로 전역 무효화(`user_token_revoked_at:{uuid}`)합니다."""
    cfg = get_settings()
    access_ttl = cfg.ACCESS_TOKEN_EXPIRE_MINUTES * 60 + 60
    revoke_ttl = max(cfg.ACCESS_TOKEN_EXPIRE_MINUTES * 60, cfg.REFRESH_TOKEN_EXPIRE_DAYS * 86400) + 60
    now_ts = str(_current_timestamp_float())
    await redis.setex(f"user_token_revoked_at:{user_uuid}", revoke_ttl, now_ts)

    await revoke_user_refresh_tokens(redis, user_uuid)

    if current_jti:
        await redis.setex(f"blacklist:{current_jti}", access_ttl, "1")
    if exempt_jti:
        await redis.setex(f"token_exempt:{exempt_jti}", access_ttl, now_ts)


# ==============================================================================
# 신뢰 프록시 기반 클라이언트 IP 추출 (IP 스푸핑 방어)
# ==============================================================================

# Cloudflare 공식 IPv4/IPv6 대역 (TRUST_CLOUDFLARE_HEADERS=True 시 CF-Connecting-IP 신뢰 검증용)
_CLOUDFLARE_NETWORKS = (
    ipaddress.ip_network("173.245.48.0/20"),
    ipaddress.ip_network("103.21.244.0/22"),
    ipaddress.ip_network("103.22.200.0/22"),
    ipaddress.ip_network("103.31.4.0/22"),
    ipaddress.ip_network("141.101.64.0/18"),
    ipaddress.ip_network("108.162.192.0/18"),
    ipaddress.ip_network("190.93.240.0/20"),
    ipaddress.ip_network("188.114.96.0/20"),
    ipaddress.ip_network("197.234.240.0/22"),
    ipaddress.ip_network("198.41.128.0/17"),
    ipaddress.ip_network("162.158.0.0/15"),
    ipaddress.ip_network("104.16.0.0/13"),
    ipaddress.ip_network("104.24.0.0/14"),
    ipaddress.ip_network("172.64.0.0/13"),
    ipaddress.ip_network("131.0.72.0/22"),
    ipaddress.ip_network("2400:cb00::/32"),
    ipaddress.ip_network("2606:4700::/32"),
    ipaddress.ip_network("2803:f800::/32"),
    ipaddress.ip_network("2405:b500::/32"),
    ipaddress.ip_network("2405:8100::/32"),
    ipaddress.ip_network("2a06:98c0::/29"),
    ipaddress.ip_network("2c0f:f248::/32"),
)


def _is_cloudflare_ip(ip_str: str | None) -> bool:
    if not ip_str:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return any(ip_obj in net for net in _CLOUDFLARE_NETWORKS)


def is_ip_in_allowlist(ip_str: str | None, allowlist: Sequence[str]) -> bool:
    """IP 주소(IPv4/IPv6/IPv4-mapped IPv6)가 허용 목록(단일 IP 또는 CIDR)에 포함되는지 판별합니다."""
    if not ip_str or not allowlist:
        return False
    ip_clean = ip_str.strip()
    if not ip_clean:
        return False

    try:
        ip_obj = ipaddress.ip_address(ip_clean)
    except ValueError:
        return False

    ip_v4_mapped = (
        ip_obj.ipv4_mapped
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None
        else None
    )

    for raw_entry in allowlist:
        entry = (raw_entry or "").strip()
        if not entry:
            continue
        if "/" in entry:
            try:
                network = ipaddress.ip_network(entry, strict=False)
                if ip_obj in network or (ip_v4_mapped is not None and ip_v4_mapped in network):
                    return True
            except ValueError:
                continue
        else:
            try:
                entry_ip = ipaddress.ip_address(entry)
                if ip_obj == entry_ip or (ip_v4_mapped is not None and ip_v4_mapped == entry_ip):
                    return True
                if (
                    isinstance(entry_ip, ipaddress.IPv6Address)
                    and entry_ip.ipv4_mapped is not None
                    and ip_obj == entry_ip.ipv4_mapped
                ):
                    return True
            except ValueError:
                continue

    return False


def is_trusted_proxy(ip_str: str | None) -> bool:
    """직접 연결 IP가 설정된 TRUSTED_PROXIES 목록/대역에 속하는지 IP 정규화 기반으로 엄격히 판별합니다."""
    if not ip_str:
        return False
    ip_clean = ip_str.strip()
    if not ip_clean:
        return False
    cfg = get_settings()

    # 운영 환경에서는 Starlette TestClient 식별자를 절대 신뢰하지 않습니다.
    if cfg.is_production and ip_clean.lower() == "testclient":
        return False

    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    try:
        ip_obj = ipaddress.ip_address(ip_clean)
    except ValueError:
        ip_obj = None

    ip_v4_mapped = (
        ip_obj.ipv4_mapped
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None
        else None
    )

    for raw_entry in cfg.TRUSTED_PROXIES:
        net_str = raw_entry.strip()
        if not net_str:
            continue
        if cfg.is_production and net_str.lower() == "testclient":
            continue
        if ip_obj is None:
            if ip_clean.lower() == net_str.lower():
                return True
            continue
        if "/" in net_str:
            try:
                network = ipaddress.ip_network(net_str, strict=False)
                if ip_obj in network or (ip_v4_mapped is not None and ip_v4_mapped in network):
                    return True
            except ValueError:
                pass
        else:
            try:
                entry_ip = ipaddress.ip_address(net_str)
                if ip_obj == entry_ip or (ip_v4_mapped is not None and ip_v4_mapped == entry_ip):
                    return True
                if (
                    isinstance(entry_ip, ipaddress.IPv6Address)
                    and entry_ip.ipv4_mapped is not None
                    and ip_obj == entry_ip.ipv4_mapped
                ):
                    return True
            except ValueError:
                pass

    return False


def _parse_valid_ip(raw_ip: str | None) -> str | None:
    """후보 IP 문자열을 `ipaddress.ip_address()`로 엄격 검증하고 정규화된 문자열을 반환합니다."""
    if not raw_ip:
        return None
    candidate = raw_ip.strip()
    if not candidate:
        return None
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def _get_header_list(headers: Any, name: str) -> list[str]:
    if hasattr(headers, "getlist"):
        return list(headers.getlist(name))
    val = headers.get(name)
    return [val] if val else []


def get_client_ip(request: Request | None) -> str:
    """신뢰된 리버스 프록시 뒤에서만 프록시 헤더를 신뢰하며 다중 XFF 결합 우측->좌측 파싱 및 CF 대역 검증을 강제합니다."""
    if request is None or request.client is None or not request.client.host:
        return "unknown"

    direct_ip = request.client.host.strip()
    if not is_trusted_proxy(direct_ip):
        return _parse_valid_ip(direct_ip) or direct_ip

    xff_values = _get_header_list(request.headers, "X-Forwarded-For")
    forwarded = ",".join(xff_values) if xff_values else ""
    trusted_xff_reversed: list[str] = []
    xff_client_ip: str | None = None
    if forwarded:
        raw_xff_tokens = [part.strip() for part in forwarded.split(",") if part.strip()]
        for token in reversed(raw_xff_tokens):
            parsed = _parse_valid_ip(token)
            if parsed is None:
                # 우측 홉이 유효한 IP가 아니면 좌측(스푸핑 가능) 홉을 신뢰하지 않고 즉시 중단
                break
            trusted_xff_reversed.append(parsed)
            if not is_trusted_proxy(parsed):
                xff_client_ip = parsed
                break

    cfg = get_settings()
    if cfg.TRUST_CLOUDFLARE_HEADERS:
        cf_values = _get_header_list(request.headers, "CF-Connecting-IP")
        cf_ip = _parse_valid_ip(cf_values[-1]) if cf_values else None
        if cf_ip and (_is_cloudflare_ip(direct_ip) or _is_cloudflare_ip(xff_client_ip)):
            return cf_ip

    # X-Forwarded-For 우측->좌측 비신뢰 홉을 X-Real-IP보다 우선하여 헤더 스푸핑을 방어합니다.
    if xff_client_ip:
        return xff_client_ip
    if trusted_xff_reversed:
        return trusted_xff_reversed[-1]

    real_ip_values = _get_header_list(request.headers, "X-Real-IP")
    real_ip = _parse_valid_ip(real_ip_values[-1]) if real_ip_values else None
    if real_ip:
        return real_ip

    return _parse_valid_ip(direct_ip) or direct_ip
