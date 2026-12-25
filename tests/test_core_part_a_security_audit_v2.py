"""
tests/test_core_part_a_security_audit_v2.py - Core & Part A 보안 정밀 점검(H-01~L-04) 회귀 테스트.
"""

from __future__ import annotations

import json
import logging
import os
import time
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Self

import httpx
import pytest
import pytest_asyncio
from fastapi import Request

import core.email as email_mod
import main as main_mod
import routers.system as system_mod
from core.audit import AuditAction, _get_audit_hmac_key, verify_audit_log_integrity
from core.authorization import get_current_user_with_query_token
from core.config import get_settings, load_settings, reload_settings, reset_settings_cache
from core.database import get_db, get_redis
from core.exceptions import AppException, ErrorCode
from core.middleware import SensitiveLogFilter
from core.security import (
    TokenPurpose,
    create_access_token,
    create_purpose_token,
    decode_token,
    revoke_all_user_tokens,
)
from main import app

_BE_ROOT = Path(__file__).resolve().parents[1]


@pytest_asyncio.fixture()
async def api_client(
    db_conn: Any,
    redis_wrapper: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncGenerator[httpx.AsyncClient, None]:
    monkeypatch.setenv("UPLOAD_ROOT", str(tmp_path))
    monkeypatch.setenv("UPLOAD_DIR", str(tmp_path))
    cfg = get_settings()
    monkeypatch.setattr(cfg, "UPLOAD_ROOT", str(tmp_path))
    monkeypatch.setattr(cfg, "UPLOAD_DIR", str(tmp_path))
    main_mod._health_rl_buckets.clear()

    async def _override_db() -> AsyncGenerator[Any, None]:
        yield db_conn

    async def _override_redis() -> AsyncGenerator[Any, None]:
        yield redis_wrapper

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_redis] = _override_redis

    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client

    app.dependency_overrides.clear()
    main_mod._health_rl_buckets.clear()


def _make_request(client_ip: str = "127.0.0.1", path: str = "/api/v2/notifications/stream") -> Request:
    scope = {
        "type": "http",
        "method": "GET",
        "path": path,
        "headers": [],
        "client": (client_ip, 12345),
    }
    return Request(scope)


# ==============================================================================
# H-01: SSE 티켓 인증 강화 (exp 보존, revoked_at Fail-Closed, token_exempt, 유휴, ADMIN IP)
# ==============================================================================


@pytest.mark.security
@pytest.mark.asyncio
async def test_h01_sse_ticket_hardening(
    api_client: httpx.AsyncClient,
    db_conn: Any,
    db_state: Any,
    raw_redis: Any,
    redis_wrapper: Any,
) -> None:
    r_login = await api_client.post(
        "/api/v2/auth/login",
        json={"username": "student21", "password": "StudentPass123!"},
    )
    tok = r_login.json()["data"]["access_token"]
    payload = decode_token(tok, TokenPurpose.ACCESS)
    stu_uuid = str(payload["sub"])
    stu_jti = str(payload["jti"])
    stu_exp = int(float(payload["exp"]))

    # 1) 티켓 발급 시 actor.iat/jti/exp 저장 + SSE_TICKET_ISSUE 감사 로그 기록
    r_t1 = await api_client.post(
        "/api/v2/notifications/stream-ticket",
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert r_t1.status_code == 200
    t1 = r_t1.json()["data"]["ticket"]
    raw_val = await raw_redis.get(f"sse_ticket:{t1}")
    assert raw_val is not None and raw_val.startswith(f"{stu_uuid}:")
    parts = raw_val.split(":")
    assert len(parts) == 4 and int(parts[3]) == stu_exp
    assert any(log["action_type"] == AuditAction.SSE_TICKET_ISSUE.value for log in db_state.system_audit_logs)

    actor_ok = await get_current_user_with_query_token(
        request=_make_request(),
        ticket=t1,
        token=None,
        credentials=None,
        conn=db_conn,
        redis=redis_wrapper,
    )
    assert actor_ok.exp == stu_exp and actor_ok.exp > 0

    # 2) user_token_revoked_at 비숫자 / NaN -> Fail-Closed TOKEN_REVOKED
    for bad_revoked in ("not-a-number", "NaN", "inf"):
        await raw_redis.delete(f"user_token_revoked_at:{stu_uuid}")
        r_tb = await api_client.post(
            "/api/v2/notifications/stream-ticket",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_tb.status_code == 200
        tb = r_tb.json()["data"]["ticket"]
        await raw_redis.setex(f"user_token_revoked_at:{stu_uuid}", 60, bad_revoked)
        with pytest.raises(AppException) as exc_bad:
            await get_current_user_with_query_token(
                request=_make_request(),
                ticket=tb,
                token=None,
                credentials=None,
                conn=db_conn,
                redis=redis_wrapper,
            )
        assert exc_bad.value.error_code == ErrorCode.TOKEN_REVOKED
    await raw_redis.delete(f"user_token_revoked_at:{stu_uuid}")

    # 3) token_exempt:{jti} 검증 (revoked_at <= exempt_ts 허용, 그 외 차단)
    r_te = await api_client.post(
        "/api/v2/notifications/stream-ticket",
        headers={"Authorization": f"Bearer {tok}"},
    )
    te = r_te.json()["data"]["ticket"]
    revoked_ts = time.time() + 10.0
    await raw_redis.setex(f"user_token_revoked_at:{stu_uuid}", 60, str(revoked_ts))
    await raw_redis.setex(f"token_exempt:{stu_jti}", 60, str(revoked_ts + 5.0))
    actor_ex = await get_current_user_with_query_token(
        request=_make_request(),
        ticket=te,
        token=None,
        credentials=None,
        conn=db_conn,
        redis=redis_wrapper,
    )
    assert actor_ex.uuid == stu_uuid
    await raw_redis.delete(f"user_token_revoked_at:{stu_uuid}", f"token_exempt:{stu_jti}")

    # 4) 유휴 타임아웃 초과 세션의 SSE 티켓 차단 + blacklist + SESSION_IDLE_TIMEOUT 감사
    reload_settings({"ENVIRONMENT": "development", "SESSION_IDLE_TIMEOUT_MINUTES": "1"})
    try:
        r_ti = await api_client.post(
            "/api/v2/notifications/stream-ticket",
            headers={"Authorization": f"Bearer {tok}"},
        )
        ti = r_ti.json()["data"]["ticket"]
        await raw_redis.setex(f"session_last_active:{stu_jti}", 3600, str(time.time() - 120.0))
        with pytest.raises(AppException) as exc_idle:
            await get_current_user_with_query_token(
                request=_make_request(),
                ticket=ti,
                token=None,
                credentials=None,
                conn=db_conn,
                redis=redis_wrapper,
            )
        assert exc_idle.value.error_code == ErrorCode.UNAUTHORIZED
        assert await raw_redis.get(f"blacklist:{stu_jti}") == "1"
        assert any(log["action_type"] == AuditAction.SESSION_IDLE_TIMEOUT.value for log in db_state.system_audit_logs)
    finally:
        reset_settings_cache()

    # 5) 만료된 exp SSE 티켓 차단
    expired_tkt = "expired-sse-tkt"
    await raw_redis.setex(f"sse_ticket:{expired_tkt}", 60, f"{stu_uuid}:{time.time() - 500}:jti-exp:{int(time.time()) - 10}")
    with pytest.raises(AppException) as exc_exp:
        await get_current_user_with_query_token(
            request=_make_request(),
            ticket=expired_tkt,
            token=None,
            credentials=None,
            conn=db_conn,
            redis=redis_wrapper,
        )
    assert exc_exp.value.error_code == ErrorCode.UNAUTHORIZED

    # 6) 관리자 SSE 티켓 소비 시 ADMIN_ALLOWED_IPS 강제 검증
    r_adm = await api_client.post(
        "/api/v2/auth/login",
        json={"username": "admin01", "password": "AdminPass123!"},
    )
    adm_tok = r_adm.json()["data"]["access_token"]
    r_adm_tkt = await api_client.post(
        "/api/v2/notifications/stream-ticket",
        headers={"Authorization": f"Bearer {adm_tok}"},
    )
    adm_tkt = r_adm_tkt.json()["data"]["ticket"]
    reload_settings({"ENVIRONMENT": "development", "ADMIN_ALLOWED_IPS": "10.0.0.0/8"})
    try:
        with pytest.raises(AppException) as exc_ip:
            await get_current_user_with_query_token(
                request=_make_request("192.168.1.99"),
                ticket=adm_tkt,
                token=None,
                credentials=None,
                conn=db_conn,
                redis=redis_wrapper,
            )
        assert exc_ip.value.error_code == ErrorCode.FORBIDDEN
        assert any(log["action_type"] == AuditAction.ADMIN_IP_DENIED.value for log in db_state.system_audit_logs)
    finally:
        reset_settings_cache()


# ==============================================================================
# H-02: /auth/login, /auth/refresh, 관리자 초대 가입 ADMIN_ALLOWED_IPS 강제
# ==============================================================================


@pytest.mark.security
@pytest.mark.asyncio
async def test_h02_admin_allowed_ips_on_login_refresh_and_register(
    api_client: httpx.AsyncClient,
    db_state: Any,
    raw_redis: Any,
) -> None:
    # 사전에 허용 상태에서 관리자 리프레시 토큰 발급
    r_ok_login = await api_client.post(
        "/api/v2/auth/login",
        json={"username": "admin01", "password": "AdminPass123!"},
    )
    assert r_ok_login.status_code == 200
    adm_refresh = r_ok_login.json()["data"]["refresh_token"]

    db_state.invitations.append(
        {
            "invitation_id": 99,
            "code": "ADMIN-IP-TEST",
            "role": 2,
            "target_year": 2026,
            "max_uses": 1,
            "used_count": 0,
            "is_used": False,
            "expires_at": datetime.now(UTC) + timedelta(days=1),
            "revoked_at": None,
        }
    )
    reg_tok = create_purpose_token(
        "newadm@bssm.hs.kr",
        TokenPurpose.REGISTER,
        jti="jti-adm-ip-reg",
        extra_claims={"email": "newadm@bssm.hs.kr"},
    )
    await raw_redis.setex("one_time_token:register:jti-adm-ip-reg", 600, "newadm@bssm.hs.kr")

    reload_settings(
        {
            "ENVIRONMENT": "development",
            "ADMIN_ALLOWED_IPS": "10.0.0.0/8",
            "ADMIN_REGISTRATION_CODE": "ValidAdminRegCode2026!",
        }
    )
    try:
        # 1) 비인가 IP 관리자 로그인: 열거 오라클 방지를 위해 비밀번호 일치/불일치 모두 동일 401 차단 + ADMIN_IP_DENIED 감사 기록
        r_good_pw = await api_client.post(
            "/api/v2/auth/login",
            json={"username": "admin01", "password": "AdminPass123!"},
        )
        r_bad_pw = await api_client.post(
            "/api/v2/auth/login",
            json={"username": "admin01", "password": "WrongPassword!9"},
        )
        assert r_good_pw.status_code == 401
        assert r_bad_pw.status_code == 401
        denied_logs = [log for log in db_state.system_audit_logs if log["action_type"] == AuditAction.ADMIN_IP_DENIED.value]
        assert len(denied_logs) >= 2

        # 2) 학생/교사 로그인은 ADMIN_ALLOWED_IPS 영향 없이 정상 통과
        r_stu = await api_client.post(
            "/api/v2/auth/login",
            json={"username": "student21", "password": "StudentPass123!"},
        )
        assert r_stu.status_code == 200

        # 3) 비인가 IP 관리자 /auth/refresh 차단
        r_ref = await api_client.post("/api/v2/auth/refresh", json={"refresh_token": adm_refresh})
        assert r_ref.status_code == 403

        # 4) 비인가 IP 관리자 초대 가입 차단 + 롤백 후에도 ADMIN_IP_DENIED 감사 로그 영속 기록
        before_denied = len(
            [log for log in db_state.system_audit_logs if log["action_type"] == AuditAction.ADMIN_IP_DENIED.value]
        )
        r_reg = await api_client.post(
            "/api/v2/auth/register",
            json={
                "invitation_code": "ADMIN-IP-TEST",
                "id": "blocked_admin",
                "password": "ValidAdmPass9!",
                "name": "차단관리자",
                "email": "newadm@bssm.hs.kr",
                "register_token": reg_tok,
                "terms_agreed": True,
                "terms_version": "2026-12-21",
                "privacy_agreed": True,
                "privacy_version": "2026-12-21",
                "admin_registration_code": "ValidAdminRegCode2026!",
            },
        )
        assert r_reg.status_code == 403
        after_denied = len(
            [log for log in db_state.system_audit_logs if log["action_type"] == AuditAction.ADMIN_IP_DENIED.value]
        )
        assert after_denied == before_denied + 1
    finally:
        reset_settings_cache()


# ==============================================================================
# H-03: exports/ 다운로드 즉시 삭제 및 /admin/storage/gc 만료 exports 정리
# ==============================================================================


@pytest.mark.security
@pytest.mark.asyncio
async def test_h03_exports_auto_delete_and_gc_sweep(
    api_client: httpx.AsyncClient,
    raw_redis: Any,
    tmp_path: Path,
) -> None:
    from types import SimpleNamespace

    from core.security import create_download_ticket
    from services.partd_sessions import bind_export_session

    # 1) exports/ 파일 다운로드 완료 즉시 물리 삭제
    exp_rel = "exports/2026/05/neis_pii.xlsx"
    exp_abs = tmp_path / exp_rel
    exp_abs.parent.mkdir(parents=True, exist_ok=True)
    exp_abs.write_bytes(b"PK\x03\x04pii-export-bytes")

    r_adm = await api_client.post(
        "/api/v2/auth/login",
        json={"username": "admin01", "password": "AdminPass123!"},
    )
    adm_tok = r_adm.json()["data"]["access_token"]
    adm_payload = decode_token(adm_tok, TokenPurpose.ACCESS)

    tkt = await create_download_ticket(
        raw_redis,
        user_uuid=str(adm_payload["sub"]),
        role="admin",
        file_path=exp_rel,
        ttl_seconds=60,
        actor_id="admin01",
        jti=str(adm_payload["jti"]),
        iat=float(adm_payload["iat"]),
    )
    await bind_export_session(
        raw_redis,
        tkt,
        SimpleNamespace(
            uuid=str(adm_payload["sub"]),
            role="admin",
            jti=str(adm_payload["jti"]),
            iat=float(adm_payload["iat"]),
            exp=int(adm_payload["exp"]),
        ),
    )
    r_dl = await api_client.get(f"/api/v2/uploads/{exp_rel}?ticket={tkt}")
    assert r_dl.status_code == 200
    assert r_dl.content == b"PK\x03\x04pii-export-bytes"
    assert not exp_abs.exists()

    # 2) 미다운로드 만료 exports/ 파일(>10분)은 /admin/storage/gc 에서 정리, 신규 exports/는 보존
    old_exp = tmp_path / "exports" / "2026" / "05" / "stale_export.csv"
    old_exp.write_bytes(b"stale,pii\n")
    old_mtime = time.time() - 900
    os.utime(old_exp, (old_mtime, old_mtime))

    fresh_exp = tmp_path / "exports" / "2026" / "05" / "fresh_export.csv"
    fresh_exp.write_bytes(b"fresh,pii\n")

    r_gc = await api_client.post(
        "/api/v2/admin/storage/gc",
        headers={"Authorization": f"Bearer {adm_tok}"},
        json={"dry_run": False, "max_age_seconds": 3600},
    )
    assert r_gc.status_code == 200
    gc_data = r_gc.json()["data"]
    assert gc_data["expired_exports_found"] == 1
    assert gc_data["expired_exports_cleaned"] == 1
    assert not old_exp.exists()
    assert fresh_exp.exists()


# ==============================================================================
# M-01: docker-compose/.env.example, AUDIT_HMAC_KEY 분리, 프로덕션 원격 DB/Redis TLS
# ==============================================================================


@pytest.mark.security
def test_m01_infra_env_audit_key_derivation_and_prod_tls() -> None:
    compose = (_BE_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "REDIS_URL: ${REDIS_URL:-redis://redis:6379/0}" in compose
    for var in (
        "DATABASE_SSL_MODE:",
        "SESSION_IDLE_TIMEOUT_MINUTES:",
        "ADMIN_ALLOWED_IPS:",
        "AUDIT_HMAC_KEY:",
        "AI_PROVIDER:",
    ):
        assert var in compose

    env_example = (_BE_ROOT / ".env.example").read_text(encoding="utf-8")
    for var in ("DATABASE_SSL_MODE=", "SESSION_IDLE_TIMEOUT_MINUTES=", "ADMIN_ALLOWED_IPS=", "AUDIT_HMAC_KEY="):
        assert var in env_example

    # AUDIT_HMAC_KEY 미설정 시 JWT_SECRET_KEY 원문 그대로 사용하지 않고 도메인 분리 파생키 사용
    reload_settings({"ENVIRONMENT": "development", "JWT_SECRET_KEY": "J" * 40, "AUDIT_HMAC_KEY": ""})
    try:
        derived = _get_audit_hmac_key()
        assert derived != (b"J" * 40)
        assert len(derived) == 32
    finally:
        reset_settings_cache()

    base_prod = {
        "ENVIRONMENT": "production",
        "JWT_SECRET_KEY": "A" * 40,
        "DATABASE_PASSWORD": "StrongDbPassword123!",
        "REDIS_PASSWORD": "StrongRedisPassword123!",
        "CORS_ORIGINS": "https://meister.bssm.hs.kr",
        "EMAIL_PROVIDER": "smtp",
        "SMTP_PORT": "587",
        "SMTP_USER": "noreply@bssm.hs.kr",
        "SMTP_PASSWORD": "StrongSmtpPassword123!",
    }

    # AUDIT_HMAC_KEY == JWT_SECRET_KEY 차단
    with pytest.raises(RuntimeError, match="독립 키"):
        load_settings({**base_prod, "AUDIT_HMAC_KEY": "A" * 40})

    # 프로덕션 원격 MySQL TLS 미설정 차단
    with pytest.raises(RuntimeError, match="DATABASE_SSL_MODE"):
        load_settings({**base_prod, "DATABASE_HOST": "mysql.internal", "DATABASE_SSL_MODE": "disabled"})

    # 프로덕션 원격 Redis 평문 redis:// 차단
    with pytest.raises(RuntimeError, match="rediss://"):
        load_settings({**base_prod, "REDIS_URL": "redis://redis.internal:6379/0"})

    # 허용되지 않은 REDIS_URL 스킴 차단
    with pytest.raises(RuntimeError, match="REDIS_URL"):
        load_settings({**base_prod, "REDIS_URL": "http://localhost:6379/0"})

    # 프로덕션 원격 TLS 정상 구성 통과
    ok_cfg = load_settings(
        {
            **base_prod,
            "DATABASE_HOST": "mysql.internal",
            "DATABASE_SSL_MODE": "required",
            "REDIS_URL": "rediss://redis.internal:6379/0",
            "AUDIT_HMAC_KEY": "B" * 40,
        }
    )
    assert ok_cfg.DATABASE_SSL_MODE == "required"
    assert ok_cfg.REDIS_URL.startswith("rediss://")


# ==============================================================================
# M-02 & M-07: 감사 로그 누락 보완 + 감사 로그 개인정보 마스킹 + 비밀번호 초기화 메일 옵션
# ==============================================================================


@pytest.mark.security
@pytest.mark.asyncio
async def test_m02_m07_audit_events_masking_and_reset_email_option(
    api_client: httpx.AsyncClient,
    db_state: Any,
    raw_redis: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1) 잠긴 계정 로그인 재시도 시 LOGIN_FAILED(locked=True) 감사 로그 기록
    stu_uuid = "33333333-3333-3333-3333-333333333333"
    await raw_redis.setex(f"login_lockout:{stu_uuid}", 900, "1")
    r_locked = await api_client.post(
        "/api/v2/auth/login",
        json={"username": "student21", "password": "StudentPass123!"},
    )
    assert r_locked.status_code == 429
    last_log = db_state.system_audit_logs[-1]
    assert last_log["action_type"] == AuditAction.LOGIN_FAILED.value
    assert json.loads(last_log["details"]).get("locked") is True
    await raw_redis.delete(f"login_lockout:{stu_uuid}")

    # 2) 관리자 등록코드 실패 시 ADMIN_REGISTER_FAILED 감사 로그 영속 기록
    db_state.invitations.append(
        {
            "invitation_id": 100,
            "code": "ADMIN-CODE-FAIL",
            "role": 2,
            "target_year": 2026,
            "max_uses": 1,
            "used_count": 0,
            "is_used": False,
            "expires_at": datetime.now(UTC) + timedelta(days=1),
            "revoked_at": None,
        }
    )
    reg_tok = create_purpose_token(
        "failadm@bssm.hs.kr",
        TokenPurpose.REGISTER,
        jti="jti-adm-code-fail",
        extra_claims={"email": "failadm@bssm.hs.kr"},
    )
    await raw_redis.setex("one_time_token:register:jti-adm-code-fail", 600, "failadm@bssm.hs.kr")
    reload_settings({"ENVIRONMENT": "development", "ADMIN_REGISTRATION_CODE": "CorrectCode123456!"})
    try:
        r_bad_code = await api_client.post(
            "/api/v2/auth/register",
            json={
                "invitation_code": "ADMIN-CODE-FAIL",
                "id": "failadm01",
                "password": "ValidAdmPass9!",
                "name": "실패관리자",
                "email": "failadm@bssm.hs.kr",
                "register_token": reg_tok,
                "terms_agreed": True,
                "terms_version": "2026-12-21",
                "privacy_agreed": True,
                "privacy_version": "2026-12-21",
                "admin_registration_code": "WrongCode!",
            },
        )
        assert r_bad_code.status_code == 403
        assert any(log["action_type"] == AuditAction.ADMIN_REGISTER_FAILED.value for log in db_state.system_audit_logs)
    finally:
        reset_settings_cache()

    # 3) GET /admin/audit-logs: 기본 masked=True 마스킹 + integrity_verified=True + AUDIT_LOG_VIEW 기록
    adm_tok = (
        await api_client.post("/api/v2/auth/login", json={"username": "admin01", "password": "AdminPass123!"})
    ).json()["data"]["access_token"]
    r_masked = await api_client.get(
        "/api/v2/admin/audit-logs?action_type=LOGIN&keyword=admin",
        headers={"Authorization": f"Bearer {adm_tok}"},
    )
    assert r_masked.status_code == 200
    masked_items = r_masked.json()["data"]
    assert len(masked_items) >= 1
    assert masked_items[0]["integrity_verified"] is True
    assert masked_items[0]["actor_id"] == "ad*****"
    assert masked_items[0]["actor_name"] == "관*자"
    assert masked_items[0]["ip_address"] == "127.0.*.*"

    view_log = db_state.system_audit_logs[-1]
    assert view_log["action_type"] == AuditAction.AUDIT_LOG_VIEW.value
    view_details = json.loads(view_log["details"])
    assert view_details["has_keyword"] is True
    assert "admin" not in json.dumps(view_details)
    assert verify_audit_log_integrity(view_log) is True

    # masked=False 시 원본 표시 및 masked=False 감사 기록
    r_unmasked = await api_client.get(
        "/api/v2/admin/audit-logs?action_type=LOGIN&masked=false",
        headers={"Authorization": f"Bearer {adm_tok}"},
    )
    assert r_unmasked.status_code == 200
    assert r_unmasked.json()["data"][0]["actor_id"] == "admin01"
    assert json.loads(db_state.system_audit_logs[-1]["details"])["masked"] is False

    # 4) admin_reset_password: include_temp_password_in_email=False 시 메일 본문에 임시 비밀번호 미포함
    sent_calls: list[dict[str, str]] = []

    async def fake_send_email(to_email: str, subject: str, html_content: str, text_content: str | None = None) -> None:
        sent_calls.append({"to": to_email, "html": html_content, "text": text_content or ""})

    monkeypatch.setattr(system_mod, "send_email", fake_send_email)
    r_rst = await api_client.post(
        f"/api/v2/admin/users/{stu_uuid}/reset-password",
        headers={"Authorization": f"Bearer {adm_tok}"},
        json={"notify_email": True, "include_temp_password_in_email": False},
    )
    assert r_rst.status_code == 200
    temp_pw = r_rst.json()["data"]["temp_password"]
    assert len(sent_calls) == 1
    assert temp_pw not in sent_calls[0]["html"]
    assert temp_pw not in sent_calls[0]["text"]


# ==============================================================================
# M-03: /auth/logout, /auth/me, /health, /health/ready Rate Limiting
# ==============================================================================


@pytest.mark.security
@pytest.mark.asyncio
async def test_m03_rate_limiting_on_auth_and_health_routes(api_client: httpx.AsyncClient) -> None:
    stu_tok = (
        await api_client.post("/api/v2/auth/login", json={"username": "student21", "password": "StudentPass123!"})
    ).json()["data"]["access_token"]
    headers = {"Authorization": f"Bearer {stu_tok}"}

    got_me_429 = False
    for _ in range(125):
        r = await api_client.get("/api/v2/auth/me", headers=headers)
        if r.status_code == 429:
            got_me_429 = True
            break
    assert got_me_429 is True

    got_health_429 = False
    for _ in range(125):
        r = await api_client.get("/health")
        if r.status_code == 429:
            got_health_429 = True
            break
    assert got_health_429 is True

    got_ready_429 = False
    for _ in range(65):
        r = await api_client.get("/health/ready")
        if r.status_code == 429:
            got_ready_429 = True
            break
    assert got_ready_429 is True

    # logout 30회/분 제한 확인
    got_logout_429 = False
    for _ in range(32):
        tok_n = create_access_token("33333333-3333-3333-3333-333333333333", login_id="student21", role="student")
        r = await api_client.post("/api/v2/auth/logout", headers={"Authorization": f"Bearer {tok_n}"})
        if r.status_code == 429:
            got_logout_429 = True
            break
    assert got_logout_429 is True


# ==============================================================================
# M-04: UploadGuardRoute 폐기 JWT 및 Rate Limit 선차단 (multipart 파싱 전)
# ==============================================================================


@pytest.mark.security
@pytest.mark.asyncio
async def test_m04_upload_guard_blocks_revoked_jwt_and_rate_limit_before_multipart(
    api_client: httpx.AsyncClient,
    raw_redis: Any,
) -> None:
    r_login = await api_client.post(
        "/api/v2/auth/login",
        json={"username": "student21", "password": "StudentPass123!"},
    )
    tok = r_login.json()["data"]["access_token"]
    ref = r_login.json()["data"]["refresh_token"]
    stu_uuid = r_login.json()["data"]["user"]["uuid"]

    # 1) 로그아웃(blacklist)된 JWT + 손상 multipart -> 파싱(400) 전 401 UNAUTHORIZED
    await api_client.post(
        "/api/v2/auth/logout",
        headers={"Authorization": f"Bearer {tok}"},
        json={"refresh_token": ref},
    )
    r_bl = await api_client.post(
        "/api/v2/uploads",
        content=b"corrupted-multipart-payload",
        headers={"Authorization": f"Bearer {tok}", "Content-Type": "multipart/form-data; boundary=broken"},
    )
    assert r_bl.status_code == 401
    assert r_bl.json()["code"] == "UNAUTHORIZED"

    # 2) 전역 폐기(user_token_revoked_at) JWT + 손상 multipart -> 파싱(400) 전 401 TOKEN_REVOKED
    r_login2 = await api_client.post(
        "/api/v2/auth/login",
        json={"username": "student21", "password": "StudentPass123!"},
    )
    tok2 = r_login2.json()["data"]["access_token"]
    await revoke_all_user_tokens(raw_redis, stu_uuid)
    r_rev = await api_client.post(
        "/api/v2/uploads",
        content=b"corrupted-multipart-payload",
        headers={"Authorization": f"Bearer {tok2}", "Content-Type": "multipart/form-data; boundary=broken"},
    )
    assert r_rev.status_code == 401
    assert r_rev.json()["code"] == "TOKEN_REVOKED"
    await raw_redis.delete(f"user_token_revoked_at:{stu_uuid}")

    # 3) Rate Limit(10회/분) 초과 시 손상 multipart도 파싱 전 429 차단
    r_login3 = await api_client.post(
        "/api/v2/auth/login",
        json={"username": "student21", "password": "StudentPass123!"},
    )
    tok3 = r_login3.json()["data"]["access_token"]
    got_429 = False
    for _ in range(12):
        r_rl = await api_client.post(
            "/api/v2/uploads",
            content=b"corrupted-multipart-payload",
            headers={"Authorization": f"Bearer {tok3}", "Content-Type": "multipart/form-data; boundary=broken"},
        )
        if r_rl.status_code == 429:
            got_429 = True
            assert r_rl.json()["code"] == "RATE_LIMIT_EXCEEDED"
            break
    assert got_429 is True


# ==============================================================================
# M-05: Core SensitiveLogFilter 등록 및 마스킹 커버리지
# ==============================================================================


@pytest.mark.security
def test_m05_core_sensitive_log_filter_registered_and_redacts() -> None:
    for logger_name in ("httpx", "uvicorn.access", "meister", "meister.middleware"):
        assert any(isinstance(f, SensitiveLogFilter) for f in logging.getLogger(logger_name).filters)

    filt = SensitiveLogFilter()
    cases = (
        "/api/v2/uploads/submissions/2026/05/a.pdf?ticket=super_secret_tkt",
        "/api/v2/admin/audit-logs?action_type=LOGIN&keyword=홍길동",
        "/api/v2/admin/users/invitations/INV-SECRET-999",
        "GET /api/v2/notifications/stream?token=eyJhbGciOiJIUzI1NiJ9.payload.sig HTTP/1.1",
    )
    for raw in cases:
        rec = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, "%s", (raw,), None)
        assert filt.filter(rec) is True
        rendered = rec.getMessage()
        assert "super_secret_tkt" not in rendered
        assert "홍길동" not in rendered
        assert "INV-SECRET-999" not in rendered
        assert "eyJhbGciOiJIUzI1NiJ9" not in rendered


# ==============================================================================
# M-06: 만료 학생 파기 시 교사 MERIT_THRESHOLD 알림 파기 + unread-count 권한/만료 필터링
# ==============================================================================


@pytest.mark.security
@pytest.mark.asyncio
async def test_m06_purge_teacher_merit_alerts_and_unread_count_filtering(
    api_client: httpx.AsyncClient,
    db_state: Any,
) -> None:
    hr_uuid = "11111111-1111-1111-1111-111111111111"
    normal_uuid = "22222222-2222-2222-2222-222222222222"

    # 담임(2-1)에게 담당 학생(101) 벌점 알림 + 일반교사에게 권한 없는 학생(101) 벌점 알림 + 만료 학생(998) 벌점 알림
    db_state.students.append(
        {
            "student_id": 998,
            "uuid": "99888888-8888-8888-8888-888888888888",
            "student_uid": "S2020-998",
            "admission_year": 2020,
            "name": "만료학생",
            "email": "exp998@bssm.hs.kr",
            "enrollment_status": "GRADUATED",
            "retention_until": "2020-01-01",
            "is_deleted": False,
        }
    )
    db_state.student_academic_records.append(
        {"record_id": 998, "student_id": 998, "year_id": 1, "grade": 2, "class": 1, "number": 9, "record_status": "ACTIVE"}
    )
    db_state.notifications.extend(
        [
            {
                "notification_id": 10,
                "recipient_uuid": hr_uuid,
                "category": "DEMERIT_ALERT",
                "target_type": "MERIT_THRESHOLD",
                "target_id": "101:1:1",
                "is_read": False,
            },
            {
                "notification_id": 11,
                "recipient_uuid": hr_uuid,
                "category": "DEMERIT_ALERT",
                "target_type": "MERIT_THRESHOLD",
                "target_id": "998:1:1",
                "is_read": False,
            },
            {
                "notification_id": 12,
                "recipient_uuid": normal_uuid,
                "category": "DEMERIT_ALERT",
                "target_type": "MERIT_THRESHOLD",
                "target_id": "101:1:1",
                "is_read": False,
            },
        ]
    )

    hr_tok = (
        await api_client.post("/api/v2/auth/login", json={"username": "homeroom21", "password": "TeacherPass123!"})
    ).json()["data"]["access_token"]
    normal_tok = (
        await api_client.post("/api/v2/auth/login", json={"username": "normal_t", "password": "TeacherPass123!"})
    ).json()["data"]["access_token"]

    # 담임은 활성 담당 학생(101) 1건만 카운트(만료 학생 998 제외), 권한 없는 일반교사는 0건
    r_hr = await api_client.get("/api/v2/notifications/unread-count", headers={"Authorization": f"Bearer {hr_tok}"})
    assert r_hr.status_code == 200 and r_hr.json()["data"]["unread_count"] == 1

    r_norm = await api_client.get("/api/v2/notifications/unread-count", headers={"Authorization": f"Bearer {normal_tok}"})
    assert r_norm.status_code == 200 and r_norm.json()["data"]["unread_count"] == 0

    # 만료 학생(998) 파기 시 교사 대상 MERIT_THRESHOLD 알림(998:1:1) 삭제, 101:1:1 보존
    adm_tok = (
        await api_client.post("/api/v2/auth/login", json={"username": "admin01", "password": "AdminPass123!"})
    ).json()["data"]["access_token"]
    r_purge = await api_client.post(
        "/api/v2/admin/system/purge",
        headers={"Authorization": f"Bearer {adm_tok}"},
        json={"target": "expired_students", "dry_run": False},
    )
    assert r_purge.status_code == 200
    assert not any(n.get("target_id") == "998:1:1" for n in db_state.notifications)
    assert any(n.get("target_id") == "101:1:1" for n in db_state.notifications)


# ==============================================================================
# L-01, L-02, L-03, L-04: 비밀번호 ID 검증, 다운로드 티켓 재검증, 가입 토큰 오라클 차단, Brevo 설정
# ==============================================================================


@pytest.mark.security
@pytest.mark.asyncio
async def test_l01_forgot_password_and_bootstrap_check_username(
    api_client: httpx.AsyncClient,
    db_conn: Any,
    db_state: Any,
    raw_redis: Any,
) -> None:
    from scripts.bootstrap_admin import bootstrap_admin

    # 1) forgot_password: 이메일 로컬파트와 다른 로그인 ID 포함 비밀번호 차단
    stu = next(u for u in db_state.users if u["id"] == "student21")
    stu["email"] = "alias_mail@bssm.hs.kr"
    rst_tok = create_purpose_token(
        stu["uuid"],
        TokenPurpose.RESET_PASSWORD,
        jti="jti-l01-rst",
        extra_claims={"email": "alias_mail@bssm.hs.kr"},
    )
    await raw_redis.setex("one_time_token:reset_password:jti-l01-rst", 600, "alias_mail@bssm.hs.kr")
    r_weak = await api_client.post(
        "/api/v2/auth/forgot-password",
        json={
            "email": "alias_mail@bssm.hs.kr",
            "reset_token": rst_tok,
            "new_password": "MyStudent21!@",
        },
    )
    assert r_weak.status_code == 400

    # 2) bootstrap_admin: 신규 생성 시 admin_id 포함 비밀번호 차단
    db_state.users = [u for u in db_state.users if u["role"] != 2]
    with pytest.raises(RuntimeError):
        await bootstrap_admin(
            db_conn,
            admin_id="superboss",
            admin_email="other@bssm.hs.kr",
            admin_name="관리자",
            admin_password="MySuperboss9!",
        )


@pytest.mark.security
@pytest.mark.asyncio
async def test_l02_download_ticket_rechecks_session_revocation_and_admin_ip(
    api_client: httpx.AsyncClient,
    db_state: Any,
    tmp_path: Path,
) -> None:
    rel_file = "submissions/2026/05/l02_check.pdf"
    full_path = tmp_path / rel_file
    full_path.parent.mkdir(parents=True, exist_ok=True)
    full_path.write_bytes(b"%PDF-1.7\nl02-test\n")
    db_state.submissions.append(
        {
            "submission_id": 910,
            "student_id": 101,
            "item_id": 1,
            "activity_year_id": 1,
            "status_code": 1,
            "granted_score": None,
            "reviewer_id": None,
            "registered_by_uuid": None,
            "data_source": "STUDENT_SUBMISSION",
            "approval_stage": "HOMEROOM",
            "file_path": f"/uploads/{rel_file}",
            "version": 1,
            "is_deleted": False,
        }
    )

    # 1) 티켓 발급 후 로그아웃 시 다운로드 차단 (401)
    r_login = await api_client.post(
        "/api/v2/auth/login",
        json={"username": "student21", "password": "StudentPass123!"},
    )
    tok = r_login.json()["data"]["access_token"]
    ref = r_login.json()["data"]["refresh_token"]
    r_tkt = await api_client.post(
        "/api/v2/uploads/ticket",
        headers={"Authorization": f"Bearer {tok}"},
        json={"file_path": rel_file},
    )
    tkt = r_tkt.json()["data"]["ticket"]
    await api_client.post("/api/v2/auth/logout", headers={"Authorization": f"Bearer {tok}"}, json={"refresh_token": ref})
    r_dl_revoked = await api_client.get(f"/api/v2/uploads/{rel_file}?ticket={tkt}")
    assert r_dl_revoked.status_code == 401

    # 2) 관리자 티켓 발급 후 비인가 IP 소비 차단 (403 + ADMIN_IP_DENIED)
    adm_tok = (
        await api_client.post("/api/v2/auth/login", json={"username": "admin01", "password": "AdminPass123!"})
    ).json()["data"]["access_token"]
    r_adm_tkt = await api_client.post(
        "/api/v2/uploads/ticket",
        headers={"Authorization": f"Bearer {adm_tok}"},
        json={"file_path": rel_file},
    )
    adm_tkt = r_adm_tkt.json()["data"]["ticket"]
    reload_settings({"ENVIRONMENT": "development", "ADMIN_ALLOWED_IPS": "10.0.0.0/8"})
    try:
        r_dl_ip = await api_client.get(f"/api/v2/uploads/{rel_file}?ticket={adm_tkt}")
        assert r_dl_ip.status_code == 403
        assert any(log["action_type"] == AuditAction.ADMIN_IP_DENIED.value for log in db_state.system_audit_logs)
    finally:
        reset_settings_cache()


@pytest.mark.security
@pytest.mark.asyncio
async def test_l03_register_token_burned_after_three_oracle_probes(
    api_client: httpx.AsyncClient,
    raw_redis: Any,
) -> None:
    tok = create_purpose_token(
        "probe@bssm.hs.kr",
        TokenPurpose.REGISTER,
        jti="jti-l03-probe",
        extra_claims={"email": "probe@bssm.hs.kr"},
    )
    await raw_redis.setex("one_time_token:register:jti-l03-probe", 600, "probe@bssm.hs.kr")

    for idx in range(3):
        r = await api_client.post(
            "/api/v2/auth/register",
            json={
                "invitation_code": f"NO-SUCH-CODE-{idx}",
                "id": "probeuser",
                "password": "StrongXyZ9!2",
                "name": "탐색자",
                "email": "probe@bssm.hs.kr",
                "register_token": tok,
                "terms_agreed": True,
                "terms_version": "2026-12-21",
                "privacy_agreed": True,
                "privacy_version": "2026-12-21",
            },
        )
        assert r.status_code == 404

    # 3회 실패 후 토큰 소각 -> 유효 초대코드로 재시도해도 401 UNAUTHORIZED
    r_after = await api_client.post(
        "/api/v2/auth/register",
        json={
            "invitation_code": "STU-07EA-VALID1",
            "id": "probeuser",
            "password": "StrongXyZ9!2",
            "name": "탐색자",
            "email": "probe@bssm.hs.kr",
            "register_token": tok,
            "terms_agreed": True,
            "terms_version": "2026-12-21",
            "privacy_agreed": True,
            "privacy_version": "2026-12-21",
        },
    )
    assert r_after.status_code == 401


@pytest.mark.security
@pytest.mark.asyncio
async def test_l04_brevo_httpx_client_disables_env_and_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    class _FakeResp:
        status_code = 201

    class _FakeClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            captured["init_kwargs"] = kwargs

        async def __aenter__(self) -> Self:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def post(self, url: str, **kwargs: Any) -> _FakeResp:
            captured["url"] = url
            captured["post_kwargs"] = kwargs
            return _FakeResp()

    reload_settings({"ENVIRONMENT": "development", "EMAIL_PROVIDER": "brevo", "BREVO_API_KEY": "test-key"})
    monkeypatch.setattr(email_mod.httpx, "AsyncClient", _FakeClient)
    try:
        await email_mod._send_via_brevo("user@bssm.hs.kr", "Subject", "<p>Hi</p>")
        assert captured["init_kwargs"].get("trust_env") is False
        assert captured["init_kwargs"].get("follow_redirects") is False
        assert captured["post_kwargs"].get("follow_redirects") is False
    finally:
        reset_settings_cache()


# ==============================================================================
# 리뷰어 심층 보강 회귀 테스트 (음수 exp, SSE 유휴 actor_id/role, UploadGuardRoute 감사/IP/쿼터,
# 스트림 취소 시 exports 삭제, SensitiveLogFilter 포맷 보존, 관리자 가입 IP 선검증, target_name 마스킹)
# ==============================================================================


@pytest.mark.security
@pytest.mark.asyncio
async def test_review_fixes_sse_neg_exp_and_idle_actor_metadata(
    db_conn: Any,
    db_state: Any,
    raw_redis: Any,
    redis_wrapper: Any,
) -> None:
    stu_uuid = "33333333-3333-3333-3333-333333333333"

    # 1) 음수/0 exp 명시 티켓은 60초 연장 없이 즉시 401 거부
    for bad_exp in ("-10", "0"):
        tkt = f"bad-exp-{bad_exp}"
        await raw_redis.setex(f"sse_ticket:{tkt}", 60, f"{stu_uuid}:{time.time()}:jti-bad:{bad_exp}")
        with pytest.raises(AppException) as exc:
            await get_current_user_with_query_token(
                request=_make_request(),
                ticket=tkt,
                token=None,
                credentials=None,
                conn=db_conn,
                redis=redis_wrapper,
            )
        assert exc.value.error_code == ErrorCode.UNAUTHORIZED

    # 2) SSE 유휴 타임아웃 감사 로그에 실제 actor_id/actor_role 기록
    reload_settings({"ENVIRONMENT": "development", "SESSION_IDLE_TIMEOUT_MINUTES": "1"})
    try:
        await raw_redis.setex(
            "sse_ticket:idle-meta",
            60,
            f"{stu_uuid}:{time.time() - 200}:jti-idle-meta:{int(time.time()) + 3600}",
        )
        await raw_redis.setex("session_last_active:jti-idle-meta", 3600, str(time.time() - 200))
        with pytest.raises(AppException) as exc_idle:
            await get_current_user_with_query_token(
                request=_make_request(),
                ticket="idle-meta",
                token=None,
                credentials=None,
                conn=db_conn,
                redis=redis_wrapper,
            )
        assert exc_idle.value.error_code == ErrorCode.UNAUTHORIZED
        last = db_state.system_audit_logs[-1]
        assert last["action_type"] == AuditAction.SESSION_IDLE_TIMEOUT.value
        assert last["actor_id"] == "student21"
        assert last["actor_role"] == "student"
    finally:
        reset_settings_cache()


@pytest.mark.security
@pytest.mark.asyncio
async def test_review_fixes_upload_guard_idle_audit_admin_ip_and_corrupt_quota(
    api_client: httpx.AsyncClient,
    db_state: Any,
    raw_redis: Any,
) -> None:
    stu_uuid = "33333333-3333-3333-3333-333333333333"
    adm_uuid = "00000000-0000-0000-0000-000000000001"

    # 1) 업로드 사전 가드 유휴 타임아웃 시 SESSION_IDLE_TIMEOUT 감사 로그 기록
    reload_settings({"ENVIRONMENT": "development", "SESSION_IDLE_TIMEOUT_MINUTES": "1"})
    try:
        tok_idle = create_access_token(stu_uuid, login_id="student21", role="student", jti="jti-up-idle-fix")
        await raw_redis.setex("session_last_active:jti-up-idle-fix", 3600, str(time.time() - 200))
        before = len(db_state.system_audit_logs)
        r_idle = await api_client.post(
            "/api/v2/uploads",
            content=b"corrupted-multipart",
            headers={"Authorization": f"Bearer {tok_idle}", "Content-Type": "multipart/form-data; boundary=broken"},
        )
        assert r_idle.status_code == 401
        assert len(db_state.system_audit_logs) == before + 1
        assert db_state.system_audit_logs[-1]["action_type"] == AuditAction.SESSION_IDLE_TIMEOUT.value
        assert db_state.system_audit_logs[-1]["actor_id"] == "student21"
    finally:
        reset_settings_cache()

    # 2) 비인가 IP 관리자 업로드는 multipart 파싱(400) 전 403 + ADMIN_IP_DENIED 차단
    reload_settings({"ENVIRONMENT": "development", "ADMIN_ALLOWED_IPS": "10.0.0.0/8"})
    try:
        adm_tok = create_access_token(adm_uuid, login_id="admin01", role="admin", jti="jti-up-adm-ip")
        before_denied = len(
            [log for log in db_state.system_audit_logs if log["action_type"] == AuditAction.ADMIN_IP_DENIED.value]
        )
        r_adm = await api_client.post(
            "/api/v2/uploads",
            content=b"corrupted-multipart",
            headers={"Authorization": f"Bearer {adm_tok}", "Content-Type": "multipart/form-data; boundary=broken"},
        )
        assert r_adm.status_code == 403
        assert r_adm.json()["code"] == "FORBIDDEN"
        after_denied = len(
            [log for log in db_state.system_audit_logs if log["action_type"] == AuditAction.ADMIN_IP_DENIED.value]
        )
        assert after_denied == before_denied + 1
    finally:
        reset_settings_cache()

    # 3) 손상된 Redis 일일 쿼터 카운터는 500 대신 Fail-Closed 429 차단
    tok_corrupt = create_access_token(stu_uuid, login_id="student21", role="student", jti="jti-up-corrupt-fix")
    await raw_redis.setex(f"quota:upload:count:{stu_uuid}", 3600, "corrupted")
    try:
        r_corrupt = await api_client.post(
            "/api/v2/uploads",
            content=b"corrupted-multipart",
            headers={"Authorization": f"Bearer {tok_corrupt}", "Content-Type": "multipart/form-data; boundary=broken"},
        )
        assert r_corrupt.status_code == 429
        assert r_corrupt.json()["code"] == "RATE_LIMIT_EXCEEDED"
    finally:
        await raw_redis.delete(f"quota:upload:count:{stu_uuid}")


@pytest.mark.security
@pytest.mark.asyncio
async def test_review_fixes_export_deleted_on_stream_cancel_and_log_filter_format(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import asyncio

    import core.storage as storage_mod

    # 1) 스트리밍 close 중 CancelledError 발생해도 exports/ 임시 PII 파일 삭제 보장
    exp_file = tmp_path / "cancel_export.xlsx"
    exp_file.write_bytes(b"PK\x03\x04" + b"X" * 4096)
    orig_to_thread = asyncio.to_thread

    async def _cancel_on_cleanup(fn: Any, *args: Any, **kwargs: Any) -> Any:
        if fn is storage_mod._close_and_maybe_unlink:
            raise asyncio.CancelledError("client disconnected")
        return await orig_to_thread(fn, *args, **kwargs)

    monkeypatch.setattr(storage_mod.asyncio, "to_thread", _cancel_on_cleanup)
    gen = storage_mod._iter_file_chunks(exp_file, chunk_size=1024, delete_after_stream=True)
    first_chunk = await anext(gen)
    assert len(first_chunk) == 1024
    with pytest.raises(asyncio.CancelledError):
        await gen.aclose()
    assert not exp_file.exists()

    # 2) SensitiveLogFilter: 민감 값만 제거하고 HTTP 버전·상태코드·닫는 따옴표는 보존
    filt = SensitiveLogFilter()
    rec1 = logging.LogRecord(
        "uvicorn.access",
        logging.INFO,
        "",
        0,
        "GET /api/v2/uploads/exports/a.xlsx?ticket=SECRET HTTP/1.1 200",
        (),
        None,
    )
    filt.filter(rec1)
    assert rec1.getMessage() == "GET /api/v2/uploads/exports/a.xlsx HTTP/1.1 200"

    rec2 = logging.LogRecord(
        "uvicorn.access",
        logging.INFO,
        "",
        0,
        'DELETE "/api/v2/admin/users/invitations/INV-SECRET-1" 200',
        (),
        None,
    )
    filt.filter(rec2)
    assert rec2.getMessage() == 'DELETE "/api/v2/admin/users/invitations/[REDACTED]" 200'


@pytest.mark.security
@pytest.mark.asyncio
async def test_review_fixes_admin_register_ip_before_duplicate_and_audit_target_name_masking(
    api_client: httpx.AsyncClient,
    db_state: Any,
    raw_redis: Any,
) -> None:
    # 1) 비인가 IP 관리자 가입 시 기존 ID 중복(409)보다 먼저 403 + ADMIN_IP_DENIED 차단
    db_state.invitations.append(
        {
            "invitation_id": 101,
            "code": "ADMIN-ORDER-TEST",
            "role": 2,
            "target_year": 2026,
            "max_uses": 1,
            "used_count": 0,
            "is_used": False,
            "expires_at": datetime.now(UTC) + timedelta(days=1),
            "revoked_at": None,
        }
    )
    reg_tok = create_purpose_token(
        "orderadm@bssm.hs.kr",
        TokenPurpose.REGISTER,
        jti="jti-order-test",
        extra_claims={"email": "orderadm@bssm.hs.kr"},
    )
    await raw_redis.setex("one_time_token:register:jti-order-test", 600, "orderadm@bssm.hs.kr")
    reload_settings(
        {
            "ENVIRONMENT": "development",
            "ADMIN_ALLOWED_IPS": "10.0.0.0/8",
            "ADMIN_REGISTRATION_CODE": "ValidCode2026!",
        }
    )
    try:
        r_dup_ip = await api_client.post(
            "/api/v2/auth/register",
            json={
                "invitation_code": "ADMIN-ORDER-TEST",
                "id": "student21",  # 이미 존재하는 ID
                "password": "ValidAdmPass9!",
                "name": "중복테스트",
                "email": "orderadm@bssm.hs.kr",
                "register_token": reg_tok,
                "terms_agreed": True,
                "terms_version": "2026-12-21",
                "privacy_agreed": True,
                "privacy_version": "2026-12-21",
                "admin_registration_code": "ValidCode2026!",
            },
        )
        assert r_dup_ip.status_code == 403
        assert db_state.system_audit_logs[-1]["action_type"] == AuditAction.ADMIN_IP_DENIED.value
    finally:
        reset_settings_cache()

    # 2) 감사 로그 target_name(사용자 실명)도 masked=True 시 마스킹되고 integrity_verified=True 유지
    adm_tok = (
        await api_client.post("/api/v2/auth/login", json={"username": "admin01", "password": "AdminPass123!"})
    ).json()["data"]["access_token"]
    r_logs = await api_client.get(
        "/api/v2/admin/audit-logs?action_type=LOGIN",
        headers={"Authorization": f"Bearer {adm_tok}"},
    )
    assert r_logs.status_code == 200
    first = r_logs.json()["data"][0]
    assert first["integrity_verified"] is True
    assert first["target_name"] == "관*자"
