"""Post-commit session revocation and read-only checks for streams and exports."""

import logging
import math
import time

from pydantic import BaseModel, ConfigDict, ValidationError

from core.config import get_settings
from core.exceptions import AppException, ErrorCode
from core.security import consume_one_time_key, get_client_ip, is_ip_in_allowlist, revoke_all_user_tokens


async def revoke_committed_sessions(redis, uid):
    """A Redis outage cannot undo the committed DB change or skip other accounts."""
    try:
        await revoke_all_user_tokens(redis, uid)
        return True
    except (AppException, OSError, TimeoutError, RuntimeError):
        logging.getLogger(__name__).error("계정 변경 커밋 후 세션 폐기 실패. 감사 기록과 Redis 상태를 확인하세요.")
        return False


class ExportSession(BaseModel):
    model_config = ConfigDict(strict=True, allow_inf_nan=False)
    uuid: str
    role: str
    jti: str
    iat: float
    exp: int


async def alive(actor, redis, request):
    cfg = get_settings()
    now = time.time()
    if not actor.jti or not math.isfinite(actor.iat) or actor.iat <= 0 or actor.iat > now:
        return False
    if (
        actor.role == "admin"
        and cfg.ADMIN_ALLOWED_IPS
        and not is_ip_in_allowlist(get_client_ip(request), cfg.ADMIN_ALLOWED_IPS)
    ):
        return False
    blocked, revoked, exempt, last = await redis.mget(
        f"blacklist:{actor.jti}",
        f"user_token_revoked_at:{actor.uuid}",
        f"token_exempt:{actor.jti}",
        f"session_last_active:{actor.jti}",
    )
    now = time.time()
    if now >= (actor.exp or actor.iat + 3600):
        return False
    if cfg.SESSION_IDLE_TIMEOUT_MINUTES > 0:
        try:
            active = actor.iat if last is None else float(last)
        except (ValueError, TypeError):
            return False
        if not math.isfinite(active) or not 0 <= now - active <= cfg.SESSION_IDLE_TIMEOUT_MINUTES * 60:
            return False
    if blocked:
        return False
    if revoked is None:
        return True
    try:
        cutoff = float(revoked)
        if not math.isfinite(cutoff):
            return False
        if cutoff < actor.iat:
            return True
        if exempt in ("1", b"1", None):
            return False
        exemption = float(exempt)
        return math.isfinite(exemption) and exemption >= cutoff
    except (ValueError, TypeError):
        return False


# Core tickets contain the actor ID and reason but do not store session claims.
async def bind_export_session(redis, ticket, actor):
    session = ExportSession.model_validate(actor, from_attributes=True)
    await redis.setex(f"export_session:{ticket}", 60, session.model_dump_json())


async def verify_export_session(redis, ticket, data, request):
    raw = await consume_one_time_key(redis, f"export_session:{ticket.strip()}")
    try:
        session = ExportSession.model_validate_json(raw or "")
    except ValidationError as exc:
        raise AppException(ErrorCode.INVALID_DOWNLOAD_TICKET) from exc
    if session.uuid != data["uuid"] or session.role != data["role"] or not await alive(session, redis, request):
        raise AppException(ErrorCode.INVALID_DOWNLOAD_TICKET)
