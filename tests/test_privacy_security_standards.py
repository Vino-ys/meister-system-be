"""
tests/test_privacy_security_standards.py - 「개인정보의 안전성 확보조치 기준」 Core & Part A 보완 검증 테스트.
"""

from __future__ import annotations

import json
import time
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any

import httpx
import pytest
import pytest_asyncio

from core.audit import AuditAction, verify_audit_log_integrity, write_audit_log
from core.authorization import authenticate_bearer_token
from core.config import get_settings, load_settings, reload_settings, reset_settings_cache
from core.database import get_db, get_redis
from core.exceptions import AppException, ErrorCode
from core.security import (
    TokenPurpose,
    create_access_token,
    decode_token,
    is_ip_in_allowlist,
    validate_password_complexity,
)
from core.security_utils import mask_ip_address, mask_login_id, mask_name
from main import app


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


# ==============================================================================
# 제5조: 비밀번호 작성규칙 & 연속 인증 실패 시 세션 무효화
# ==============================================================================


def test_article5_password_policy() -> None:
    # 3종 조합 8자 이상 허용
    assert validate_password_complexity("Abc1!xyz") is True
    # 2종 조합 10자 이상 허용
    assert validate_password_complexity("abxzef1239") is True
    assert validate_password_complexity("SecurePass!") is True
    # 2종 조합 9자 이하 차단
    assert validate_password_complexity("abxzef129") is False
    assert validate_password_complexity("ShortPw1!") is True  # 3종 9자
    assert validate_password_complexity("Abc12345") is False  # 2종 8자
    # 4자 이상 동일 문자 반복 차단
    assert validate_password_complexity("Aaaa1!xyz") is False
    assert validate_password_complexity("Pass1111!x") is False
    # 4자 이상 연속 오름차순/내림차순 영문·숫자 차단
    assert validate_password_complexity("Abcd1!xyz") is False
    assert validate_password_complexity("Dcba1!xyz") is False
    assert validate_password_complexity("Pw0123!xyz") is False
    assert validate_password_complexity("Pw9876!xyz") is False
    # 기존 호환: 3자 연속 / 연도는 허용
    assert validate_password_complexity("StrongPass2026!") is True
    assert validate_password_complexity("StudentPass123!") is True
    # ID / 이메일 로컬파트(3자 이상) 포함 차단
    assert validate_password_complexity("MyStudent21!@", username="student21") is False
    assert validate_password_complexity("Pass_alice_9!", email="alice@bssm.hs.kr") is False
    # 짧은 토큰(2자 이하)은 오탐 방지
    assert validate_password_complexity("abStrong1!", username="ab") is True


@pytest.mark.security
@pytest.mark.asyncio
async def test_article5_password_change_five_failures_revoke_session(
    api_client: httpx.AsyncClient,
    raw_redis: Any,
) -> None:
    r_login = await api_client.post(
        "/api/v2/auth/login",
        json={"username": "student21", "password": "StudentPass123!"},
    )
    assert r_login.status_code == 200
    tok = r_login.json()["data"]["access_token"]
    headers = {"Authorization": f"Bearer {tok}"}

    for _ in range(4):
        r_fail = await api_client.patch(
            "/api/v2/auth/password",
            headers=headers,
            json={"current_password": "WrongPassword1!", "new_password": "ValidNewPass9!"},
        )
        assert r_fail.status_code == 401

    r_fifth = await api_client.patch(
        "/api/v2/auth/password",
        headers=headers,
        json={"current_password": "WrongPassword1!", "new_password": "ValidNewPass9!"},
    )
    assert r_fifth.status_code == 429

    # 5회 실패로 세션 전역 무효화 -> 이후 토큰 사용 불가
    r_after = await api_client.get("/api/v2/codebook", headers=headers)
    assert r_after.status_code == 401
    payload = decode_token(tok, TokenPurpose.ACCESS)
    assert await raw_redis.get(f"blacklist:{payload['jti']}") == "1"


# ==============================================================================
# 제6조: 유휴 세션 자동 차단 & 관리자 IP 접근통제
# ==============================================================================


@pytest.mark.security
@pytest.mark.asyncio
async def test_article6_idle_session_timeout_and_sliding_refresh(
    db_conn: Any,
    db_state: Any,
    raw_redis: Any,
    redis_wrapper: Any,
) -> None:
    stu = next(u for u in db_state.users if u["id"] == "student21")
    reload_settings({"ENVIRONMENT": "development", "SESSION_IDLE_TIMEOUT_MINUTES": "1"})
    try:
        jti_active = "jti-idle-active"
        tok_active = create_access_token(stu["uuid"], login_id=stu["id"], role="student", jti=jti_active)
        old_ts = time.time() - 30.0
        await raw_redis.setex(f"session_last_active:{jti_active}", 3600, str(old_ts))

        actor = await authenticate_bearer_token(token=tok_active, conn=db_conn, redis=redis_wrapper)
        assert actor.uuid == stu["uuid"]
        updated_ts = float(await raw_redis.get(f"session_last_active:{jti_active}"))
        assert updated_ts > old_ts

        # 유휴 시간(1분) 초과 시 즉시 차단 및 블랙리스트 등록
        jti_expired = "jti-idle-expired"
        tok_expired = create_access_token(stu["uuid"], login_id=stu["id"], role="student", jti=jti_expired)
        await raw_redis.setex(f"session_last_active:{jti_expired}", 3600, str(time.time() - 120.0))

        with pytest.raises(AppException) as exc_idle:
            await authenticate_bearer_token(token=tok_expired, conn=db_conn, redis=redis_wrapper)
        assert exc_idle.value.error_code == ErrorCode.UNAUTHORIZED
        assert await raw_redis.get(f"blacklist:{jti_expired}") == "1"
    finally:
        reset_settings_cache()


@pytest.mark.security
@pytest.mark.asyncio
async def test_article6_admin_allowed_ips(
    api_client: httpx.AsyncClient,
    db_state: Any,
) -> None:
    assert is_ip_in_allowlist("10.0.1.25", ["10.0.1.0/24"]) is True
    assert is_ip_in_allowlist("192.168.1.10", ["10.0.1.0/24"]) is False
    assert is_ip_in_allowlist("::ffff:10.0.1.25", ["10.0.1.0/24"]) is True

    r_login = await api_client.post(
        "/api/v2/auth/login",
        json={"username": "admin01", "password": "AdminPass123!"},
    )
    assert r_login.status_code == 200
    adm_tok = r_login.json()["data"]["access_token"]

    # 허용되지 않은 IP 대역으로 설정 -> 403 + ADMIN_IP_DENIED 감사 로그
    reload_settings({"ENVIRONMENT": "development", "ADMIN_ALLOWED_IPS": "10.0.0.0/8"})
    try:
        r_denied = await api_client.get(
            "/api/v2/admin/audit-logs",
            headers={"Authorization": f"Bearer {adm_tok}"},
        )
        assert r_denied.status_code == 403
        assert any(log["action_type"] == AuditAction.ADMIN_IP_DENIED.value for log in db_state.system_audit_logs)
    finally:
        reset_settings_cache()

    # testclient IP(127.0.0.1) 허용 -> 200
    reload_settings({"ENVIRONMENT": "development", "ADMIN_ALLOWED_IPS": "127.0.0.1/32"})
    try:
        r_ok = await api_client.get(
            "/api/v2/admin/audit-logs",
            headers={"Authorization": f"Bearer {adm_tok}"},
        )
        assert r_ok.status_code == 200
    finally:
        reset_settings_cache()


# ==============================================================================
# 제7조: 프로덕션 TLS / 유휴 차단 / HMAC 키 Fail-Fast 검증
# ==============================================================================


def test_article7_and_6_production_config_fail_fast() -> None:
    base_prod_env = {
        "ENVIRONMENT": "production",
        "JWT_SECRET_KEY": "a" * 40,
        "DATABASE_PASSWORD": "StrongDbPassword123!",
        "REDIS_PASSWORD": "StrongRedisPassword123!",
        "CORS_ORIGINS": "https://meister.bssm.hs.kr",
        "EMAIL_PROVIDER": "smtp",
        "SMTP_PORT": "587",
        "SMTP_USER": "noreply@bssm.hs.kr",
        "SMTP_PASSWORD": "StrongSmtpPassword123!",
    }

    # 허용되지 않은 DATABASE_SSL_MODE
    with pytest.raises(RuntimeError):
        load_settings({**base_prod_env, "DATABASE_SSL_MODE": "invalid_mode"})

    # verify_ca / verify_identity인데 CA 경로 누락
    with pytest.raises(RuntimeError):
        load_settings({**base_prod_env, "DATABASE_SSL_MODE": "verify_ca", "DATABASE_SSL_CA": ""})
    with pytest.raises(RuntimeError):
        load_settings({**base_prod_env, "DATABASE_SSL_MODE": "verify_identity", "DATABASE_SSL_CA": ""})

    # 프로덕션에서 SESSION_IDLE_TIMEOUT_MINUTES <= 0 차단
    with pytest.raises(RuntimeError):
        load_settings({**base_prod_env, "SESSION_IDLE_TIMEOUT_MINUTES": "0"})

    # 프로덕션에서 짧은 AUDIT_HMAC_KEY 차단
    with pytest.raises(RuntimeError):
        load_settings({**base_prod_env, "AUDIT_HMAC_KEY": "too-short"})

    # 정상 설정 통과
    cfg = load_settings(
        {
            **base_prod_env,
            "DATABASE_SSL_MODE": "required",
            "SESSION_IDLE_TIMEOUT_MINUTES": "30",
            "AUDIT_HMAC_KEY": "k" * 40,
        }
    )
    assert cfg.DATABASE_SSL_MODE == "required"
    assert cfg.SESSION_IDLE_TIMEOUT_MINUTES == 30
    assert cfg.AUDIT_HMAC_KEY == "k" * 40


# ==============================================================================
# 제8조: 다운로드 사유/감사 로그, HMAC 무결성 검증, 미존재 계정 로그인 실패 로그
# ==============================================================================


@pytest.mark.security
@pytest.mark.asyncio
async def test_article8_download_audit_with_reason_and_integrity(
    api_client: httpx.AsyncClient,
    db_state: Any,
    tmp_path: Path,
) -> None:
    rel_file = "submissions/2026/04/evidence_privacy.pdf"
    full_path = tmp_path / rel_file
    full_path.parent.mkdir(parents=True, exist_ok=True)
    full_path.write_bytes(b"%PDF-1.7\nprivacy-test\n")

    db_state.submissions.append(
        {
            "submission_id": 888,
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

    r_login = await api_client.post(
        "/api/v2/auth/login",
        json={"username": "admin01", "password": "AdminPass123!"},
    )
    adm_tok = r_login.json()["data"]["access_token"]

    r_ticket = await api_client.post(
        "/api/v2/uploads/ticket",
        headers={"Authorization": f"Bearer {adm_tok}"},
        json={"file_path": rel_file, "reason": "학사 점검 증빙 확인"},
    )
    assert r_ticket.status_code == 200
    ticket = r_ticket.json()["data"]["ticket"]

    ticket_log = next(
        log for log in reversed(db_state.system_audit_logs) if log["action_type"] == AuditAction.FILE_DOWNLOAD_TICKET.value
    )
    ticket_details = json.loads(ticket_log["details"])
    assert ticket_details["reason"] == "학사 점검 증빙 확인"
    assert verify_audit_log_integrity(ticket_log) is True

    r_dl = await api_client.get(f"/api/v2/uploads/{rel_file}?ticket={ticket}")
    assert r_dl.status_code == 200

    dl_log = next(
        log for log in reversed(db_state.system_audit_logs) if log["action_type"] == AuditAction.FILE_DOWNLOAD.value
    )
    dl_details = json.loads(dl_log["details"])
    assert dl_details["reason"] == "학사 점검 증빙 확인"
    assert dl_log["actor_id"] == "admin01"
    assert verify_audit_log_integrity(dl_log) is True

    # 감사 로그 변조 탐지
    tampered = dict(dl_log)
    tampered["actor_id"] = "evil_attacker"
    assert verify_audit_log_integrity(tampered) is False

    # 미존재 계정 로그인 실패 시 LOGIN_FAILED 감사 로그 기록
    r_ghost = await api_client.post(
        "/api/v2/auth/login",
        json={"username": "ghost_user_999", "password": "WrongPassword1!"},
    )
    assert r_ghost.status_code == 401
    ghost_log = db_state.system_audit_logs[-1]
    assert ghost_log["action_type"] == AuditAction.LOGIN_FAILED.value
    assert ghost_log["actor_role"] == "anonymous"
    assert str(ghost_log["target_id"]).startswith("unknown:")
    assert verify_audit_log_integrity(ghost_log) is True

    # GET /admin/audit-logs 응답에 integrity_verified 포함
    r_list = await api_client.get(
        "/api/v2/admin/audit-logs",
        headers={"Authorization": f"Bearer {adm_tok}"},
    )
    assert r_list.status_code == 200
    items = r_list.json()["data"]
    assert len(items) > 0
    assert all("integrity_verified" in item for item in items)
    assert all(item["integrity_verified"] is True for item in items)


@pytest.mark.asyncio
async def test_article8_write_audit_log_redacts_new_sensitive_keys(db_conn: Any, db_state: Any) -> None:
    await write_audit_log(
        db_conn,
        actor_uuid="u-1",
        actor_id="admin01",
        actor_role="admin",
        action_type="TEST_ACTION",
        target_type="users",
        details={
            "rrn": "000101-3000000",
            "phone": "010-1234-5678",
            "temp_password": "TempPassword1!",
            "admin_registration_code": "SecretAdminCode!",
            "cookie": "sid=abc",
        },
    )
    stored = json.loads(db_state.system_audit_logs[-1]["details"])
    assert stored["rrn"] == "[REDACTED]"
    assert stored["phone"] == "[REDACTED]"
    assert stored["temp_password"] == "[REDACTED]"
    assert stored["admin_registration_code"] == "[REDACTED]"
    assert stored["cookie"] == "[REDACTED]"
    assert stored["_integrity"]["alg"] == "HMAC-SHA256"


# ==============================================================================
# 제13조: 개인정보 표시 제한 마스킹 유틸리티
# ==============================================================================


def test_article13_masking_helpers() -> None:
    assert mask_name("홍길동") == "홍*동"
    assert mask_name("홍길") == "홍*"
    assert mask_name("김") == "*"
    assert mask_name("남궁민수") == "남**수"
    assert mask_name("") == ""
    assert mask_name(None) == ""

    assert mask_login_id("student21") == "st*******"
    assert mask_login_id("ab") == "a*"
    assert mask_login_id("a") == "a"
    assert mask_login_id("") == ""

    assert mask_ip_address("192.168.10.25") == "192.168.*.*"
    assert mask_ip_address("2001:db8::1") == "2001:0db8:0000:0000:****:****:****:****"
    assert mask_ip_address("::ffff:10.20.30.40") == "10.20.*.*"
    assert mask_ip_address("not-an-ip") == "***"
    assert mask_ip_address("") == ""
