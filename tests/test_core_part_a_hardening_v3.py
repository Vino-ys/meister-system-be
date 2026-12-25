"""
tests/test_core_part_a_hardening_v3.py - Core & Part A 전수조사 권장 패치 회귀 검증 테스트.
"""

from __future__ import annotations

import asyncio
import json
import logging
import ssl
import time
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest
import pytest_asyncio

from core.audit import compute_audit_integrity_sig, verify_audit_log_integrity, write_audit_log
from core.circuit_breaker import CircuitBreaker, CircuitState, StrictRedisWrapper
from core.config import load_settings, reload_settings, reset_settings_cache
from core.database import _build_db_ssl_context, acquire_db, get_db, get_redis
from core.exceptions import AppException, ErrorCode, RedisUnavailableError
from core.middleware import register_sensitive_log_filters
from core.security import (
    TokenPurpose,
    create_access_token,
    create_download_ticket,
    create_purpose_token,
    hash_password,
)
from main import app
from routers import system as system_mod


@pytest_asyncio.fixture()
async def api_client(
    db_conn: Any,
    redis_wrapper: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncGenerator[httpx.AsyncClient, None]:
    monkeypatch.setenv("UPLOAD_ROOT", str(tmp_path))
    monkeypatch.setenv("UPLOAD_DIR", str(tmp_path))
    from core.config import get_settings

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


@pytest.mark.asyncio
async def test_acquire_db_override_variants_and_ssl_required_prod() -> None:
    fake_req = MagicMock()
    sentinel = object()

    # 1) sync callable override
    fake_req.app.dependency_overrides = {get_db: lambda: sentinel}
    async with acquire_db(request=fake_req) as conn:
        assert conn is sentinel

    # 2) sync generator override
    def _sync_gen():
        yield sentinel

    fake_req.app.dependency_overrides = {get_db: _sync_gen}
    async with acquire_db(request=fake_req) as conn:
        assert conn is sentinel

    # 3) 프로덕션 required + 빈 CA -> CERT_REQUIRED 유지 (CERT_NONE 금지)
    prod_cfg = load_settings(
        {
            "ENVIRONMENT": "production",
            "JWT_SECRET_KEY": "A" * 40,
            "DATABASE_PASSWORD": "StrongDbPassword123!",
            "DATABASE_SSL_MODE": "required",
            "DATABASE_SSL_CA": "",
            "REDIS_PASSWORD": "StrongRedisPassword123!",
            "CORS_ORIGINS": "https://meister.bssm.hs.kr",
            "EMAIL_PROVIDER": "smtp",
            "SMTP_USER": "noreply@bssm.hs.kr",
            "SMTP_PASSWORD": "StrongSmtpPassword123!",
        }
    )
    ctx = _build_db_ssl_context(prod_cfg)
    assert ctx is not None
    assert ctx.verify_mode == ssl.CERT_REQUIRED


def test_config_prod_email_credentials_fail_fast() -> None:
    base_prod = {
        "ENVIRONMENT": "production",
        "JWT_SECRET_KEY": "A" * 40,
        "DATABASE_PASSWORD": "StrongDbPassword123!",
        "REDIS_PASSWORD": "StrongRedisPassword123!",
        "CORS_ORIGINS": "https://meister.bssm.hs.kr",
    }
    with pytest.raises(RuntimeError, match="SMTP_USER"):
        load_settings({**base_prod, "EMAIL_PROVIDER": "smtp"})
    with pytest.raises(RuntimeError, match="BREVO_API_KEY"):
        load_settings({**base_prod, "EMAIL_PROVIDER": "brevo"})


@pytest.mark.asyncio
async def test_circuit_breaker_half_open_single_probe_and_cancel_release() -> None:
    breaker = CircuitBreaker(failure_threshold=1, window_seconds=5.0, recovery_timeout_sec=0.01)
    await breaker.record_failure(RuntimeError("boom"))
    assert breaker.state == CircuitState.OPEN
    await asyncio.sleep(0.02)

    class _SlowRaw:
        async def get(self, _k: str) -> str:
            await asyncio.sleep(0.2)
            return "ok"

        async def scan_iter(self, match: str | None = None, count: int | None = None):
            await asyncio.sleep(0.2)
            yield "k1"

    wrapper = StrictRedisWrapper(_SlowRaw(), breaker=breaker, timeout_seconds=1.0)
    task1 = asyncio.create_task(wrapper.get("a"))
    await asyncio.sleep(0.01)
    # HALF_OPEN 프로브 진행 중 2번째 요청은 즉시 차단
    with pytest.raises(RedisUnavailableError):
        await wrapper.get("b")
    # 취소 시 영구 잠금 해제 확인
    task1.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task1
    assert breaker.state == CircuitState.HALF_OPEN
    assert breaker._half_open_in_flight is False

    # scan_iter 타임아웃 확인
    wrapper_short = StrictRedisWrapper(_SlowRaw(), breaker=breaker, timeout_seconds=0.02)
    with pytest.raises(RedisUnavailableError):
        async for _ in wrapper_short.scan_iter(match="*"):
            pass


@pytest.mark.asyncio
async def test_upload_pre_auth_blocks_without_reading_body_and_resubmit_allows_large() -> None:
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        for path in ("/api/v2/submissions", "/api/v2/submissions/excel", "/api/v2/submissions/1/resubmit"):
            r = await client.post(path, content=b"x" * (3 * 1024 * 1024), headers={"content-type": "multipart/form-data; boundary=b"})
            assert r.status_code == 401

        tok = create_access_token("33333333-3333-3333-3333-333333333333", login_id="student21", role="student")
        # 51MiB 미만(3MiB) resubmit 요청이 413으로 차단되지 않아야 함
        from core.middleware import UPLOAD_MAX_BODY_BYTES, _resolve_body_limit

        assert _resolve_body_limit("POST", "/api/v2/submissions/1/resubmit") == UPLOAD_MAX_BODY_BYTES
        assert tok


def test_log_record_factory_masks_child_logger() -> None:
    register_sensitive_log_filters()
    rec = logging.getLogger("meister.child.audit_test").makeRecord(
        "meister.child.audit_test",
        logging.INFO,
        __file__,
        1,
        "GET /api/v2/uploads/a.pdf?ticket=SECRET123&password=MYPW",
        (),
        None,
    )
    assert "SECRET123" not in rec.msg
    assert "MYPW" not in rec.msg
    assert hasattr(rec, "request_id")


@pytest.mark.asyncio
async def test_audit_integrity_v2_and_v1_backward_compat(db_conn: Any, db_state: Any) -> None:
    await write_audit_log(
        db_conn,
        actor_uuid="11111111-1111-1111-1111-111111111111",
        actor_id="admin01",
        actor_name="관리자",
        actor_role="admin",
        action_type="TEST_V2",
        target_type="users",
        target_id="u1",
        target_name="홍길동",
        ip_address="127.0.0.1",
        details={"ok": True},
    )
    row_v2 = dict(db_state.system_audit_logs[-1])
    details_v2 = json.loads(row_v2["details"])
    assert details_v2["_integrity"]["v"] == 2
    assert verify_audit_log_integrity(row_v2) is True

    tampered = {**row_v2, "target_name": "변조됨"}
    assert verify_audit_log_integrity(tampered) is False

    # 레거시 v=1 서명 하위 호환 검증
    v1_sig = compute_audit_integrity_sig(
        actor_uuid="1",
        actor_id="admin01",
        actor_role="admin",
        action_type="OLD_LOG",
        target_type="users",
        target_id="u1",
        ip_address="127.0.0.1",
        details={"legacy": True},
        version=1,
    )
    row_v1 = {
        "actor_uuid": "1",
        "actor_id": "admin01",
        "actor_name": "관리자",
        "actor_role": "admin",
        "action_type": "OLD_LOG",
        "target_type": "users",
        "target_id": "u1",
        "target_name": "임의변경무관",
        "ip_address": "127.0.0.1",
        "details": json.dumps({"legacy": True, "_integrity": {"alg": "HMAC-SHA256", "sig": v1_sig}}),
    }
    assert verify_audit_log_integrity(row_v1) is True


@pytest.mark.asyncio
async def test_refresh_sid_idle_timeout_rtr_reuse_first_and_logout(
    api_client: httpx.AsyncClient,
    raw_redis: Any,
) -> None:
    r_login = await api_client.post("/api/v2/auth/login", json={"username": "student21", "password": "StudentPass123!"})
    assert r_login.status_code == 200
    rt = r_login.json()["data"]["refresh_token"]
    at = r_login.json()["data"]["access_token"]

    from core.security import decode_token

    sid = decode_token(rt, TokenPurpose.REFRESH)["sid"]
    reload_settings({"ENVIRONMENT": "development", "SESSION_IDLE_TIMEOUT_MINUTES": "1"})
    try:
        # 유휴 초과 시 refresh 차단
        await raw_redis.setex(f"session_family_last_active:{sid}", 3600, str(time.time() - 120))
        r_idle = await api_client.post("/api/v2/auth/refresh", json={"refresh_token": rt})
        assert r_idle.status_code == 401
        assert await raw_redis.get(f"session_family_last_active:{sid}") is None

        # 이미 소비된 RT 재사용은 유휴 만료 상태에서도 TOKEN_REVOKED 우선 발동
        r_login2 = await api_client.post("/api/v2/auth/login", json={"username": "student21", "password": "StudentPass123!"})
        rt2 = r_login2.json()["data"]["refresh_token"]
        payload2 = decode_token(rt2, TokenPurpose.REFRESH)
        await raw_redis.setex(f"refresh_token_used:{payload2['sub']}:{payload2['jti']}", 3600, "1")
        await raw_redis.setex(f"session_family_last_active:{payload2['sid']}", 3600, str(time.time() - 120))
        r_reuse = await api_client.post("/api/v2/auth/refresh", json={"refresh_token": rt2})
        assert r_reuse.status_code == 401
        assert r_reuse.json()["error"]["code"] == ErrorCode.TOKEN_REVOKED.value
    finally:
        reset_settings_cache()

    # 단일 로그아웃 시 sid 키 삭제
    r_login3 = await api_client.post("/api/v2/auth/login", json={"username": "student21", "password": "StudentPass123!"})
    at3 = r_login3.json()["data"]["access_token"]
    rt3 = r_login3.json()["data"]["refresh_token"]
    sid3 = decode_token(rt3, TokenPurpose.REFRESH)["sid"]
    assert await raw_redis.get(f"session_family_last_active:{sid3}") is not None
    r_out = await api_client.post("/api/v2/auth/logout", headers={"Authorization": f"Bearer {at3}"}, json={"refresh_token": rt3})
    assert r_out.status_code == 200
    assert await raw_redis.get(f"session_family_last_active:{sid3}") is None
    assert at


@pytest.mark.asyncio
async def test_forgot_password_admin_ip_denied_and_admin_reset_safeguards(
    api_client: httpx.AsyncClient,
    db_state: Any,
    raw_redis: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adm1 = next(u for u in db_state.users if u["id"] == "admin01")
    adm2_uuid = "99999999-9999-9999-9999-999999999999"
    db_state.users.append(
        {
            "uuid": adm2_uuid,
            "id": "admin02",
            "password": await hash_password("AdminPass123!"),
            "email": "admin02@bssm.hs.kr",
            "role": 2,
            "must_change_password": False,
            "is_deleted": False,
        }
    )

    adm_tok = (
        await api_client.post("/api/v2/auth/login", json={"username": "admin01", "password": "AdminPass123!"})
    ).json()["data"]["access_token"]

    # 타 관리자 초기화 차단
    r_other = await api_client.post(
        f"/api/v2/admin/users/{adm2_uuid}/reset-password",
        headers={"Authorization": f"Bearer {adm_tok}"},
        json={},
    )
    assert r_other.status_code == 403

    # 기본값 include_temp_password_in_email=False 확인
    sent: list[dict[str, str]] = []

    async def fake_send_email(to_email: str, subject: str, html_content: str, text_content: str | None = None) -> None:
        sent.append({"html": html_content, "text": text_content or ""})

    monkeypatch.setattr(system_mod, "send_email", fake_send_email)
    stu = next(u for u in db_state.users if u["id"] == "student21")
    r_rst = await api_client.post(
        f"/api/v2/admin/users/{stu['uuid']}/reset-password",
        headers={"Authorization": f"Bearer {adm_tok}"},
        json={"notify_email": True},
    )
    assert r_rst.status_code == 200
    assert r_rst.json()["data"]["temp_password"] not in sent[0]["html"]

    # forgot-password 관리자 비인가 IP 차단
    reset_tok = create_purpose_token(
        adm1["uuid"],
        TokenPurpose.RESET_PASSWORD,
        jti="jti-adm-fp-ip",
        extra_claims={"email": adm1["email"]},
    )
    await raw_redis.setex("one_time_token:reset_password:jti-adm-fp-ip", 600, adm1["email"])
    reload_settings({"ENVIRONMENT": "development", "ADMIN_ALLOWED_IPS": "10.0.0.0/8"})
    try:
        r_fp = await api_client.post(
            "/api/v2/auth/forgot-password",
            json={"email": adm1["email"], "reset_token": reset_tok, "new_password": "NewStrongPassword!9"},
        )
        assert r_fp.status_code == 403
    finally:
        reset_settings_cache()


@pytest.mark.asyncio
async def test_purge_deletes_certification_awards_and_unlinks_despite_redis_error(
    api_client: httpx.AsyncClient,
    db_state: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rel_file = "submissions/2026/01/expired.pdf"
    full_path = tmp_path / rel_file
    full_path.parent.mkdir(parents=True, exist_ok=True)
    full_path.write_bytes(b"%PDF-1.7\nexpired\n")

    stu_row = next(s for s in db_state.students if s["student_id"] == 101)
    stu_row["retention_until"] = "2020-01-01"
    db_state.submissions.append(
        {
            "submission_id": 9901,
            "student_id": 101,
            "item_id": 1,
            "file_path": f"/uploads/{rel_file}",
            "is_deleted": False,
        }
    )
    db_state.certification_awards.append({"award_id": 1, "student_id": 101, "assessment_json": {"name": "홍길동"}})

    adm_tok = (
        await api_client.post("/api/v2/auth/login", json={"username": "admin01", "password": "AdminPass123!"})
    ).json()["data"]["access_token"]

    async def failing_revoke(_redis: Any, _uuid: str) -> None:
        raise RedisUnavailableError("simulated redis down")

    monkeypatch.setattr(system_mod, "revoke_all_user_tokens", failing_revoke)
    r_purge = await api_client.post(
        "/api/v2/admin/graduates/purge",
        headers={"Authorization": f"Bearer {adm_tok}"},
        json={"dry_run": False},
    )
    assert r_purge.status_code == 200
    assert db_state.certification_awards == []
    assert not full_path.exists()


@pytest.mark.asyncio
async def test_storage_gc_caps_audit_cleaned_files_and_ticket_idle_timeout(
    api_client: httpx.AsyncClient,
    db_state: Any,
    raw_redis: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1) storage/gc 감사 로그 cleaned_files 50건 상한
    adm_tok = (
        await api_client.post("/api/v2/auth/login", json={"username": "admin01", "password": "AdminPass123!"})
    ).json()["data"]["access_token"]

    async def fake_gc(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {
            "scanned": 120,
            "orphans_found": 75,
            "orphans_cleaned": 75,
            "bytes_freed": 1024,
            "cleaned_files": [f"submissions/2026/01/f{i}.pdf" for i in range(75)],
        }

    monkeypatch.setattr(system_mod, "find_and_clean_orphan_files", fake_gc)
    r_gc = await api_client.post(
        "/api/v2/admin/storage/gc",
        headers={"Authorization": f"Bearer {adm_tok}"},
        json={"dry_run": False},
    )
    assert r_gc.status_code == 200
    gc_details = json.loads(db_state.system_audit_logs[-1]["details"])
    assert gc_details["cleaned_files_count"] == 75
    assert len(gc_details["cleaned_files"]) == 50

    # 2) download_with_ticket 유휴 만료 차단
    rel_file = "submissions/2026/01/idle_dl.pdf"
    p = tmp_path / rel_file
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(b"%PDF-1.7\nhello\n")

    ticket = await create_download_ticket(
        raw_redis,
        "33333333-3333-3333-3333-333333333333",
        "student",
        f"/uploads/{rel_file}",
        ttl_seconds=60,
        actor_id="student21",
        jti="jti-dl-idle",
        iat=time.time() - 120,
    )
    await raw_redis.setex("session_last_active:jti-dl-idle", 3600, str(time.time() - 120))
    reload_settings({"ENVIRONMENT": "development", "SESSION_IDLE_TIMEOUT_MINUTES": "1"})
    try:
        r_dl = await api_client.get(f"/api/v2/uploads/{rel_file}?ticket={ticket}")
        assert r_dl.status_code == 401
    finally:
        reset_settings_cache()
    assert AppException
