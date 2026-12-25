"""
core/audit.py - 민감키 자동 마스킹 기반 시스템 종합 감사 로그 모듈.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from core.config import get_settings
from core.exceptions import AppException, ErrorCode

logger = logging.getLogger("meister.audit")

REDACTED_VALUE = "[REDACTED]"


class AuditAction(StrEnum):
    """감사 로그 표준 액션명 단일 진실 공급원(SSOT)."""

    LOGIN = "LOGIN"
    LOGIN_FAILED = "LOGIN_FAILED"
    LOGOUT = "LOGOUT"
    TOKEN_REFRESH = "TOKEN_REFRESH"
    REGISTER = "REGISTER"
    PASSWORD_CHANGE = "PASSWORD_CHANGE"
    PASSWORD_CHANGE_FAILED = "PASSWORD_CHANGE_FAILED"
    FORCE_CHANGE_PASSWORD = "FORCE_CHANGE_PASSWORD"
    FORCE_CHANGE_PASSWORD_FAILED = "FORCE_CHANGE_PASSWORD_FAILED"
    PASSWORD_RESET_SELF = "PASSWORD_RESET_SELF"
    ADMIN_RESET_PASSWORD = "ADMIN_RESET_PASSWORD"
    ADMIN_PASSWORD_RESET = "ADMIN_RESET_PASSWORD"  # 하위 호환 별칭
    EMAIL_CHANGE = "EMAIL_CHANGE"
    EMAIL_CHANGE_FAILED = "EMAIL_CHANGE_FAILED"
    ROLE_CHANGE = "ROLE_CHANGE"
    DELEGATED_PERMISSION_CHANGE = "DELEGATED_PERMISSION_CHANGE"
    SCORE_MODIFY = "SCORE_MODIFY"
    PROMOTION_CONFIRM = "PROMOTION_CONFIRM"
    PII_PURGE = "PII_PURGE"
    SYSTEM_PURGE = "SYSTEM_PURGE"
    STORAGE_GC = "STORAGE_GC"
    FILE_UPLOAD = "FILE_UPLOAD"
    FILE_DOWNLOAD_TICKET = "FILE_DOWNLOAD_TICKET"
    FILE_DOWNLOAD = "FILE_DOWNLOAD"
    AUDIT_LOG_VIEW = "AUDIT_LOG_VIEW"
    ADMIN_IP_DENIED = "ADMIN_IP_DENIED"
    SESSION_IDLE_TIMEOUT = "SESSION_IDLE_TIMEOUT"
    SSE_TICKET_ISSUE = "SSE_TICKET_ISSUE"
    ADMIN_REGISTER_FAILED = "ADMIN_REGISTER_FAILED"
    CLASS_SCOPE_VIOLATION = "FORBIDDEN_CLASS_ACCESS"
    FORBIDDEN_CLASS_ACCESS = "FORBIDDEN_CLASS_ACCESS"


CRITICAL_AUDIT_ACTIONS = frozenset(
    {
        AuditAction.ADMIN_RESET_PASSWORD.value,
        "ADMIN_PASSWORD_RESET",
        AuditAction.PASSWORD_CHANGE.value,
        AuditAction.FORCE_CHANGE_PASSWORD.value,
        AuditAction.PASSWORD_RESET_SELF.value,
        AuditAction.EMAIL_CHANGE.value,
        AuditAction.ROLE_CHANGE.value,
        AuditAction.DELEGATED_PERMISSION_CHANGE.value,
        AuditAction.SCORE_MODIFY.value,
        AuditAction.PROMOTION_CONFIRM.value,
        AuditAction.PII_PURGE.value,
        AuditAction.SYSTEM_PURGE.value,
        AuditAction.STORAGE_GC.value,
        AuditAction.FILE_DOWNLOAD.value,
        AuditAction.REGISTER.value,
        AuditAction.AUDIT_LOG_VIEW.value,
    }
)

SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "new_password",
        "old_password",
        "current_password",
        "password_hash",
        "secret",
        "jwt_secret",
        "jwt_secret_key",
        "token",
        "access_token",
        "refresh_token",
        "reset_token",
        "register_token",
        "email_change_token",
        "otp",
        "otp_code",
        "authorization",
        "bearer",
        "api_key",
        "apikey",
        "smtp_password",
        "rrn",
        "resident_registration_number",
        "phone",
        "mobile",
        "tel",
        "card_number",
        "account_number",
        "temp_password",
        "admin_registration_code",
        "cookie",
        "set-cookie",
    }
)


def _is_sensitive_key(key: str) -> bool:
    lowered = key.strip().lower()
    if lowered in SENSITIVE_KEYS:
        return True
    return any(marker in lowered for marker in ("password", "passwd", "secret", "token", "otp", "authorization"))


def redact_sensitive_data(data: Any) -> Any:
    """딕셔너리·리스트 내부의 민감 키 값을 재귀적으로 '[REDACTED]'로 마스킹합니다."""
    if isinstance(data, dict):
        sanitized: dict[str, Any] = {}
        for k, v in data.items():
            key_str = str(k)
            if _is_sensitive_key(key_str):
                sanitized[key_str] = REDACTED_VALUE
            else:
                sanitized[key_str] = redact_sensitive_data(v)
        return sanitized
    if isinstance(data, list):
        return [redact_sensitive_data(item) for item in data]
    if isinstance(data, tuple):
        return [redact_sensitive_data(item) for item in data]
    return data


def _get_audit_hmac_key() -> bytes:
    cfg = get_settings()
    explicit_key = (getattr(cfg, "AUDIT_HMAC_KEY", "") or "").strip()
    if explicit_key:
        return explicit_key.encode("utf-8")
    # AUDIT_HMAC_KEY 미설정 시 JWT_SECRET_KEY 원문을 직접 재사용하지 않고 도메인 분리 파생키 사용
    return hmac.new(
        cfg.JWT_SECRET_KEY.encode("utf-8"),
        b"meister:v2:audit-log-hmac-key",
        hashlib.sha256,
    ).digest()


def compute_audit_integrity_sig(
    *,
    actor_uuid: str | None = None,
    actor_id: str | None = None,
    actor_name: str | None = None,
    actor_role: str = "system",
    action_type: str,
    target_type: str,
    target_id: str | None = None,
    target_name: str | None = None,
    ip_address: str | None = None,
    details: dict[str, Any] | None = None,
    created_at: str | None = None,
    version: int = 2,
) -> str:
    """감사 로그 행의 위·변조 탐지용 HMAC-SHA256 무결성 서명(hex)을 계산합니다."""
    payload_details = {
        k: v for k, v in (details or {}).items() if k != "_integrity"
    }
    body: dict[str, Any] = {
        "actor_uuid": actor_uuid,
        "actor_id": actor_id,
        "actor_role": actor_role,
        "action_type": action_type,
        "target_type": target_type,
        "target_id": target_id,
        "ip_address": ip_address,
        "details": payload_details,
    }
    if version >= 2:
        body["actor_name"] = actor_name
        body["target_name"] = target_name
        body["created_at"] = created_at
    canonical = json.dumps(
        body,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hmac.new(
        _get_audit_hmac_key(),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_audit_log_integrity(row: dict[str, Any]) -> bool:
    """감사 로그 레코드의 `_integrity.sig` HMAC-SHA256 서명을 상수시간 검증합니다 (v=1 레거시 호환)."""
    raw_details = row.get("details")
    details_dict: dict[str, Any] | None = None
    if isinstance(raw_details, dict):
        details_dict = raw_details
    elif isinstance(raw_details, str):
        try:
            parsed = json.loads(raw_details)
            if isinstance(parsed, dict):
                details_dict = parsed
        except ValueError:
            return False

    if not isinstance(details_dict, dict):
        return False

    integrity = details_dict.get("_integrity")
    if not isinstance(integrity, dict):
        return False
    stored_sig = integrity.get("sig")
    if integrity.get("alg") != "HMAC-SHA256" or not isinstance(stored_sig, str) or not stored_sig:
        return False

    sig_version = int(integrity.get("v") or 1)
    raw_created_at = row.get("created_at")
    created_at_str: str | None = None
    if isinstance(raw_created_at, datetime):
        aware = raw_created_at.replace(tzinfo=UTC) if raw_created_at.tzinfo is None else raw_created_at.astimezone(UTC)
        created_at_str = aware.replace(microsecond=0).strftime("%Y-%m-%d %H:%M:%S")
    elif isinstance(raw_created_at, str) and raw_created_at.strip():
        created_at_str = raw_created_at.strip()

    expected_sig = compute_audit_integrity_sig(
        actor_uuid=row.get("actor_uuid"),
        actor_id=row.get("actor_id"),
        actor_name=row.get("actor_name"),
        actor_role=str(row.get("actor_role") or "system"),
        action_type=str(row.get("action_type") or ""),
        target_type=str(row.get("target_type") or ""),
        target_id=str(row["target_id"]) if row.get("target_id") is not None else None,
        target_name=row.get("target_name"),
        ip_address=str(row["ip_address"]) if row.get("ip_address") is not None else None,
        details=details_dict,
        created_at=created_at_str,
        version=sig_version,
    )
    return hmac.compare_digest(stored_sig, expected_sig)


async def write_audit_log(
    conn: Any,
    *,
    actor_uuid: str | None = None,
    actor_id: str | None = None,
    actor_name: str | None = None,
    actor_role: str = "system",
    action_type: str,
    target_type: str,
    target_id: int | str | None = None,
    target_name: str | None = None,
    ip_address: str | None = None,
    details: Any | None = None,
    raise_on_error: bool | None = None,
) -> None:
    """
    `system_audit_logs` 테이블에 파라미터 바인딩으로 감사 로그를 기록합니다.
    details 내 민감 정보는 저장 전에 자동으로 `[REDACTED]` 처리됩니다.
    - `raise_on_error=True` 또는 `CRITICAL_AUDIT_ACTIONS`에 해당하는 민감 액션은
      감사 로그 기록 실패 시 예외를 삼키지 않고 즉시 전파하여 트랜잭션을 중단합니다.
    """
    target_id_str = str(target_id)[:100] if target_id is not None else None
    target_name_str = str(target_name)[:100] if target_name is not None else None
    actor_id_str = str(actor_id)[:50] if actor_id is not None else None
    actor_name_str = str(actor_name)[:50] if actor_name is not None else None
    actor_role_str = str(actor_role or "system")[:20].lower()
    action_type_str = action_type[:50]
    target_type_str = target_type[:50]
    ip_address_str = ip_address[:45] if ip_address else None

    if details is None:
        details_dict: dict[str, Any] = {}
    else:
        redacted = redact_sensitive_data(details)
        if isinstance(redacted, dict):
            details_dict = dict(redacted)
        elif isinstance(redacted, list):
            details_dict = {"items": redacted}
        else:
            details_dict = {"value": str(redacted)}

    created_at_utc = datetime.now(UTC).replace(microsecond=0).strftime("%Y-%m-%d %H:%M:%S")
    sig = compute_audit_integrity_sig(
        actor_uuid=actor_uuid,
        actor_id=actor_id_str,
        actor_name=actor_name_str,
        actor_role=actor_role_str,
        action_type=action_type_str,
        target_type=target_type_str,
        target_id=target_id_str,
        target_name=target_name_str,
        ip_address=ip_address_str,
        details=details_dict,
        created_at=created_at_utc,
        version=2,
    )
    details_dict["_integrity"] = {"alg": "HMAC-SHA256", "v": 2, "sig": sig}
    details_json = json.dumps(details_dict, ensure_ascii=False, default=str)

    sql = """
        INSERT INTO system_audit_logs (
            actor_uuid, actor_id, actor_name, actor_role,
            action_type, target_type, target_id, target_name,
            ip_address, details, created_at
        ) VALUES (
            %s, %s, %s, %s,
            %s, %s, %s, %s,
            %s, %s, %s
        )
    """
    try:
        async with conn.cursor() as cur:
            await cur.execute(
                sql,
                (
                    actor_uuid,
                    actor_id_str,
                    actor_name_str,
                    actor_role_str,
                    action_type_str,
                    target_type_str,
                    target_id_str,
                    target_name_str,
                    ip_address_str,
                    details_json,
                    created_at_utc,
                ),
            )
    except Exception as exc:
        logger.error("감사 로그 기록 실패 [%s/%s]: %s", action_type, target_type, type(exc).__name__)
        should_raise = (
            raise_on_error
            if raise_on_error is not None
            else (action_type.strip().upper() in CRITICAL_AUDIT_ACTIONS)
        )
        if should_raise:
            raise AppException(
                ErrorCode.INTERNAL_SERVER_ERROR,
                "감사 로그 기록에 실패하여 보안상 요청을 중단했습니다.",
            ) from exc


async def record_audit_log(
    conn: Any,
    actor: Any | None = None,
    action_type: str = "UNKNOWN",
    target_type: str = "SYSTEM",
    target_id: int | str | None = None,
    target_name: str | None = None,
    details: Any | None = None,
    ip_address: str | None = None,
    raise_on_error: bool | None = None,
) -> None:
    """Actor 객체 또는 dict를 받아 `write_audit_log`로 위임하는 편의 래퍼."""
    actor_uuid = None
    actor_id = None
    actor_name = None
    actor_role = "system"

    if actor is not None:
        if isinstance(actor, dict):
            actor_uuid = actor.get("uuid") or actor.get("sub")
            actor_id = actor.get("id")
            actor_name = actor.get("name")
            actor_role = str(actor.get("role") or "system")
        else:
            actor_uuid = getattr(actor, "uuid", None)
            actor_id = getattr(actor, "id", None)
            actor_name = getattr(actor, "name", None)
            actor_role = str(getattr(actor, "role", "system") or "system")

    await write_audit_log(
        conn,
        actor_uuid=actor_uuid,
        actor_id=actor_id,
        actor_name=actor_name,
        actor_role=actor_role,
        action_type=action_type,
        target_type=target_type,
        target_id=target_id,
        target_name=target_name,
        ip_address=ip_address,
        details=details,
        raise_on_error=raise_on_error,
    )
