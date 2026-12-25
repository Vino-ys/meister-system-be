"""
tests/test_security_remaining.py - security_fucked.md 남은 전 항목 회귀 검증 테스트.
(SEC-06, SEC-11a, SEC-11b, SEC-11c, SEC-11e, SEC-04, SEC-07, SEC-08, SEC-09, SEC-10,
 PERF-01, PERF-02, PERF-03, DATA-03, DATA-04, MAINT-01, MAINT-02)
"""

from __future__ import annotations

import io
import zipfile
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any, Self

import httpx
import pytest
import pytest_asyncio
from pydantic import ValidationError
from starlette.requests import Request

from core.audit import CRITICAL_AUDIT_ACTIONS, AuditAction
from core.config import get_settings, load_settings
from core.database import get_db, get_redis
from core.exceptions import AppException, ErrorCode
from core.pagination import PaginationParams
from core.security import (
    TokenPurpose,
    create_purpose_token,
    get_client_ip,
    revoke_all_user_tokens,
    store_refresh_token,
)
from core.security_utils import (
    contains_excel_formula,
    sanitize_excel_cell,
    validate_external_url,
    validate_external_url_async,
    validate_xlsx_workbook_limits,
    validate_zip_bomb,
)
from core.storage import save_upload_file
from main import app
from schemas.auth import StorageGcRequest, SystemPurgeRequest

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


class _DummyUpload:
    def __init__(self, filename: str, content: bytes, content_type: str = "application/zip") -> None:
        self.filename = filename
        self._buf = io.BytesIO(content)
        self.content_type = content_type

    async def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)

    async def seek(self, offset: int) -> None:
        self._buf.seek(offset)


@pytest.mark.security
def test_sec11a_excel_formula_newline_and_control_char_bypass() -> None:
    for payload in ("\n=HYPERLINK(\"http://evil\")", "\r\n+1+1", "\t@SUM(A1)", "\x00=cmd|' /C calc'!A0"):
        assert contains_excel_formula(payload) is True
        sanitized = sanitize_excel_cell(payload)
        assert sanitized.startswith("'")
        assert not sanitized.startswith("\n")


@pytest.mark.security
@pytest.mark.asyncio
async def test_sec11b_ssrf_trailing_dot_and_async_validation() -> None:
    with pytest.raises(AppException):
        validate_external_url("https://localhost./secret", resolve_dns=False)
    with pytest.raises(AppException):
        validate_external_url("https://internal.local/api", resolve_dns=False)
    with pytest.raises(AppException):
        await validate_external_url_async("https://169.254.169.254/latest/meta-data/", resolve_dns=False)
    url, host, ip = await validate_external_url_async("https://8.8.8.8/dns-query", resolve_dns=False)
    assert url == "https://8.8.8.8/dns-query"
    assert host == "8.8.8.8"
    assert ip == "8.8.8.8"


@pytest.mark.security
@pytest.mark.asyncio
async def test_sec09_streaming_zip_bomb_xlsx_dimension_and_upload_integration(tmp_path: Path) -> None:
    # 1) 실제 스트리밍 압축 해제 크기 초과 차단
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.txt", b"X" * 100_000)
    with pytest.raises(AppException) as e_big:
        validate_zip_bomb(buf.getvalue(), max_uncompressed_bytes=10_000, max_ratio=10000.0)
    assert e_big.value.error_code == ErrorCode.FILE_TOO_LARGE

    # 2) save_upload_file()에 Zip Bomb 자동 연동 검증
    bomb_buf = io.BytesIO()
    with zipfile.ZipFile(bomb_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.txt", b"A" * (1024 * 1024))  # 고압축률 (>100x)
    upload = _DummyUpload("bomb.zip", bomb_buf.getvalue())
    with pytest.raises(AppException) as e_up:
        await save_upload_file(upload, category="submissions", base_upload_dir=tmp_path)  # type: ignore[arg-type]
    assert e_up.value.error_code == ErrorCode.INVALID_FILE_TYPE

    # 3) 위조된 <dimension ref="A1:A1">을 가진 .xlsx라도 실제 행 수 초과 시 차단
    import openpyxl

    wb = openpyxl.Workbook()
    ws = wb.active
    for i in range(15):
        ws.append([i, f"row-{i}"])
    raw_xlsx = io.BytesIO()
    wb.save(raw_xlsx)
    # sheet1.xml의 <dimension ref="..."/>를 A1:A1로 위조
    tampered = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw_xlsx.getvalue()), "r") as zin, zipfile.ZipFile(tampered, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "xl/worksheets/sheet1.xml":
                import re

                data = re.sub(rb'<dimension ref="[^"]+"\s*/>', b'<dimension ref="A1:A1"/>', data)
            zout.writestr(item, data)
    with pytest.raises(AppException) as e_rows:
        validate_xlsx_workbook_limits(tampered.getvalue(), max_rows=10)
    assert e_rows.value.error_code == ErrorCode.VALIDATION_ERROR


@pytest.mark.security
def test_sec11c_smtp_tls_mode_guard_in_production() -> None:
    base_prod_env = {
        "ENVIRONMENT": "production",
        "JWT_SECRET_KEY": "A" * 40,
        "DATABASE_PASSWORD": "StrongDbPassword#2026",
        "REDIS_PASSWORD": "StrongRedisPassword#2026",
        "CORS_ORIGINS": "https://meister.bssm.hs.kr",
        "EMAIL_PROVIDER": "smtp",
        "SMTP_PORT": "2525",
        "SMTP_USER": "noreply@bssm.hs.kr",
        "SMTP_PASSWORD": "StrongSmtpPassword#2026",
    }
    # 비표준 포트 + auto -> 프로덕션 차단
    with pytest.raises(RuntimeError, match="평문 SMTP"):
        load_settings({**base_prod_env, "SMTP_TLS_MODE": "auto"})

    # 명시적 none -> 프로덕션 차단
    with pytest.raises(RuntimeError, match="평문 SMTP"):
        load_settings({**base_prod_env, "SMTP_PORT": "587", "SMTP_TLS_MODE": "none"})

    # 명시적 starttls -> 허용
    cfg = load_settings({**base_prod_env, "SMTP_TLS_MODE": "starttls"})
    assert cfg.SMTP_TLS_MODE == "starttls"


@pytest.mark.security
def test_sec07_audit_action_enum_alignment() -> None:
    for action in (
        AuditAction.ADMIN_RESET_PASSWORD,
        AuditAction.PASSWORD_CHANGE,
        AuditAction.FORCE_CHANGE_PASSWORD,
        AuditAction.PASSWORD_RESET_SELF,
        AuditAction.EMAIL_CHANGE,
        AuditAction.SYSTEM_PURGE,
        AuditAction.PII_PURGE,
    ):
        assert action.value in CRITICAL_AUDIT_ACTIONS


@pytest.mark.security
def test_sec08_ip_format_validation_and_proxy_hardening() -> None:
    def _make_req(client_host: str, headers: dict[str, str]) -> Request:
        scope = {
            "type": "http",
            "method": "GET",
            "path": "/health",
            "client": (client_host, 12345),
            "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        }
        return Request(scope)

    # 신뢰 프록시(127.0.0.1)에서 온 위조 문자열 X-Real-IP / XFF 무시 -> direct_ip 폴백
    req_bad = _make_req("127.0.0.1", {"X-Real-IP": "not-an-ip; DROP TABLE", "X-Forwarded-For": "evil, 203.0.113.5"})
    assert get_client_ip(req_bad) == "203.0.113.5"

    req_all_bad = _make_req("127.0.0.1", {"X-Real-IP": "spoofed", "X-Forwarded-For": "invalid-ip"})
    assert get_client_ip(req_all_bad) == "127.0.0.1"

    dockerfile_text = (_BE_ROOT / "Dockerfile").read_text(encoding="utf-8")
    compose_text = (_BE_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    env_example = (_BE_ROOT / ".env.example").read_text(encoding="utf-8")

    assert "--proxy-headers" not in dockerfile_text
    assert "172.16.0.0/12" not in dockerfile_text
    assert "172.16.0.0/12" not in compose_text
    assert "172.16.0.0/12" not in env_example
    # PERF-03: .env.example pool defaults synced with config.py
    assert "DATABASE_POOL_MAX=15" in env_example
    assert "REDIS_POOL_MAX=25" in env_example
    # DATA-04: tzdata + UTC
    assert "tzdata" in dockerfile_text
    assert "TZ=UTC" in dockerfile_text
    assert "time_zone = '+00:00'" in (_BE_ROOT / "core" / "database.py").read_text(encoding="utf-8")
    assert "time_zone = '+00:00'" in (_BE_ROOT / "alembic" / "env.py").read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_perf03_redis_set_based_refresh_revocation(raw_redis: Any, redis_wrapper: Any) -> None:
    await store_refresh_token(redis_wrapper, "user-1", "jti-a", ttl_seconds=300)
    await store_refresh_token(redis_wrapper, "user-1", "jti-b", ttl_seconds=300)
    assert await raw_redis.smembers("user_refresh_jtis:user-1") == {"jti-a", "jti-b"}

    await revoke_all_user_tokens(redis_wrapper, "user-1")
    assert await raw_redis.get("refresh_token:user-1:jti-a") is None
    assert await raw_redis.get("refresh_token:user-1:jti-b") is None
    assert await raw_redis.smembers("user_refresh_jtis:user-1") == set()


@pytest.mark.security
def test_perf01_perf02_data03_schema_and_pagination_bounds() -> None:
    with pytest.raises(ValidationError):
        PaginationParams(page=10001)
    assert PaginationParams(page=10000).page == 10000

    assert StorageGcRequest().dry_run is True
    assert StorageGcRequest(grace_period_hours=2).grace_period_hours == 2
    assert SystemPurgeRequest().dry_run is True

    ddl = (_BE_ROOT / "databases_v2.sql").read_text(encoding="utf-8")
    assert "idx_submissions_file_path" in ddl
    assert "idx_volunteer_plans_file_path" in ddl
    assert "idx_volunteer_records_file_path" in ddl
    assert "idx_audit_created_log_desc" in ddl
    assert "deleted_at" in ddl


@pytest.mark.security
@pytest.mark.asyncio
async def test_sec06_sec04_data03_sec11e_routes(
    api_client: httpx.AsyncClient,
    db_state: Any,
    raw_redis: Any,
) -> None:
    # 1) SEC-06: forgot_password 미존재 이메일도 200 반환 (404 계정 열거 차단)
    r_ghost = await api_client.post(
        "/api/v2/auth/send-otp",
        json={"email": "nonexistent_ghost@bssm.hs.kr", "purpose": "forgot_password"},
    )
    assert r_ghost.status_code == 200
    assert await raw_redis.get("otp:forgot_password:nonexistent_ghost@bssm.hs.kr") is None

    # 2) SEC-06: purpose별 쿨다운 격리 (register 쿨다운이 forgot_password 차단하지 않음)
    r_reg_otp = await api_client.post(
        "/api/v2/auth/send-otp",
        json={"email": "student21@bssm.hs.kr", "purpose": "register"},
    )
    assert r_reg_otp.status_code == 200
    r_fp_otp = await api_client.post(
        "/api/v2/auth/send-otp",
        json={"email": "student21@bssm.hs.kr", "purpose": "forgot_password"},
    )
    assert r_fp_otp.status_code == 200

    # 3) SEC-06: verify-otp(email_change) 비인증 호출 401 차단
    r_unauth_ver = await api_client.post(
        "/api/v2/auth/verify-otp",
        json={"email": "student21@bssm.hs.kr", "code": "123456", "purpose": "email_change"},
    )
    assert r_unauth_ver.status_code == 401

    # 4) SEC-06 + SEC-04: email_change_token sub 불일치 차단 & 중복 이메일 검사 선행(토큰 보존)
    r_login = await api_client.post("/api/v2/auth/login", json={"username": "student21", "password": "StudentPass123!"})
    stu_tok = r_login.json()["data"]["access_token"]
    stu_uuid = r_login.json()["data"]["user"]["uuid"]

    wrong_sub_tok = create_purpose_token(
        "other-user-uuid",
        TokenPurpose.EMAIL_CHANGE,
        jti="jti-wrong-sub",
        extra_claims={"email": "new21@bssm.hs.kr"},
    )
    await raw_redis.setex("one_time_token:email_change:jti-wrong-sub", 300, "new21@bssm.hs.kr")
    r_sub_mismatch = await api_client.patch(
        "/api/v2/auth/email",
        headers={"Authorization": f"Bearer {stu_tok}"},
        json={"new_email": "new21@bssm.hs.kr", "password": "StudentPass123!", "email_change_token": wrong_sub_tok},
    )
    assert r_sub_mismatch.status_code == 401

    # 중복 이메일(admin01@bssm.hs.kr) 시도 시 409 반환하되 1회성 토큰은 소비되지 않음
    dup_tok = create_purpose_token(
        stu_uuid,
        TokenPurpose.EMAIL_CHANGE,
        jti="jti-dup-check",
        extra_claims={"email": "admin01@bssm.hs.kr"},
    )
    await raw_redis.setex("one_time_token:email_change:jti-dup-check", 300, "admin01@bssm.hs.kr")
    r_dup = await api_client.patch(
        "/api/v2/auth/email",
        headers={"Authorization": f"Bearer {stu_tok}"},
        json={"new_email": "admin01@bssm.hs.kr", "password": "StudentPass123!", "email_change_token": dup_tok},
    )
    assert r_dup.status_code == 409
    assert await raw_redis.get("one_time_token:email_change:jti-dup-check") is not None

    # 5) SEC-11e: SSE 1회용 티켓 발급 및 /health/ready
    r_sse = await api_client.post(
        "/api/v2/notifications/stream-ticket",
        headers={"Authorization": f"Bearer {stu_tok}"},
    )
    assert r_sse.status_code == 200
    sse_ticket = r_sse.json()["data"]["ticket"]
    stored_sse_val = await raw_redis.get(f"sse_ticket:{sse_ticket}")
    assert stored_sse_val is not None
    assert stored_sse_val.startswith(f"{stu_uuid}:")

    r_ready = await api_client.get("/health/ready")
    assert r_ready.status_code == 200
    assert r_ready.json()["data"]["status"] == "READY"

    # 6) PERF-02: audit-logs page > 10000 차단
    r_adm = await api_client.post("/api/v2/auth/login", json={"username": "admin01", "password": "AdminPass123!"})
    adm_tok = r_adm.json()["data"]["access_token"]
    r_page_bad = await api_client.get(
        "/api/v2/admin/audit-logs?page=10001",
        headers={"Authorization": f"Bearer {adm_tok}"},
    )
    assert r_page_bad.status_code == 400

    # 7) DATA-03: 만료 학생 PII 실제 파기 및 익명화 검증
    db_state.students.append(
        {
            "student_id": 999,
            "uuid": "99999999-9999-9999-9999-999999999999",
            "student_uid": "S2020-999",
            "admission_year": 2020,
            "name": "만료졸업생",
            "email": "expired999@bssm.hs.kr",
            "enrollment_status": "GRADUATED",
            "retention_until": "2020-01-01",
            "is_deleted": False,
        }
    )
    db_state.users.append(
        {
            "uuid": "99999999-9999-9999-9999-999999999999",
            "id": "expired999",
            "password": "hash",
            "email": "expired999@bssm.hs.kr",
            "role": 0,
            "must_change_password": False,
            "is_deleted": False,
        }
    )
    db_state.submissions.append(
        {"submission_id": 999, "student_id": 999, "file_path": None, "is_deleted": False}
    )

    # 7a) DATA-03: target="soft_deleted" 지정 시 만료 학생은 파기 대상에서 제외되어야 함
    r_purge_soft_only = await api_client.post(
        "/api/v2/admin/system/purge",
        headers={"Authorization": f"Bearer {adm_tok}"},
        json={"retention_days": 730, "target": "soft_deleted", "dry_run": False},
    )
    assert r_purge_soft_only.status_code == 200
    assert r_purge_soft_only.json()["data"]["expired_students"] == 0
    assert next(s for s in db_state.students if s["student_id"] == 999)["is_deleted"] is False

    # 7b) DATA-03: target="expired_students" (또는 "all") 실행 시 만료 학생 파기 + NOT NULL 안전 이메일 익명화
    r_purge = await api_client.post(
        "/api/v2/admin/system/purge",
        headers={"Authorization": f"Bearer {adm_tok}"},
        json={"retention_days": 730, "target": "expired_students", "dry_run": False},
    )
    assert r_purge.status_code == 200
    assert r_purge.json()["data"]["expired_students"] == 1
    purged_stu = next(s for s in db_state.students if s["student_id"] == 999)
    assert purged_stu["name"] == "파기완료_999"
    assert purged_stu["email"] == "purged_999@deleted.invalid"
    assert purged_stu["is_deleted"] is True
    assert not any(sub["student_id"] == 999 for sub in db_state.submissions)


@pytest.mark.security
def test_sec10_sast_detects_app_exception_and_multi_resource_idor() -> None:
    import ast

    from scripts.sast_domain_check import check_endpoint_auth_and_idor, check_exception_exposure

    bad_err_code = """
from core.exceptions import AppException, ErrorCode
def f():
    try:
        1 / 0
    except Exception as exc:
        raise AppException(ErrorCode.INTERNAL_SERVER_ERROR, str(exc))
"""
    err_findings, _ = check_exception_exposure(ast.parse(bad_err_code), "routers/x.py", "x.py", {})
    assert any(f.rule_id == "BSSM-ERR-004" and f.symbol == "AppException" for f in err_findings)

    bad_idor_code = """
from fastapi import APIRouter, Depends
router = APIRouter()
@router.get("/submissions/{submission_id}")
async def get_sub(submission_id: int, actor=Depends(get_current_user)):
    return submission_id
"""
    idor_findings, _ = check_endpoint_auth_and_idor(ast.parse(bad_idor_code), "routers/x.py", "x.py", {})
    assert any(f.rule_id == "BSSM-IDOR-002" for f in idor_findings)


@pytest.mark.security
@pytest.mark.asyncio
async def test_review_regressions_sni_type_mysql_init_sse_revocation_optimistic_lock_and_xlsx_stream(
    monkeypatch: pytest.MonkeyPatch,
    db_conn: Any,
    raw_redis: Any,
    redis_wrapper: Any,
) -> None:
    from decimal import Decimal

    import openpyxl
    from anyio._core._sockets import idna2008_resolve

    from core.authorization import get_current_user_with_query_token
    from core.optimistic_lock import assert_optimistic_lock
    from core.security_utils import safe_http_request
    from services.calculator import _match_range_condition

    # 1) safe_http_request: sni_hostname must be str (anyio idna2008_resolve crashes on bytes) and follow_redirects forced False
    captured: dict[str, Any] = {}

    class _FakeAsyncClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            captured["client_follow_redirects"] = kwargs.get("follow_redirects")

        async def __aenter__(self) -> Self:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def request(self, method: str, url: str, **kwargs: Any) -> str:
            captured["url"] = url
            captured["headers"] = kwargs.get("headers")
            captured["extensions"] = kwargs.get("extensions")
            captured["req_follow_redirects"] = kwargs.get("follow_redirects")
            return "ok"

    async def _fake_resolve(hostname: str, port: int) -> list[str]:
        return ["93.184.216.34"]

    monkeypatch.setattr("core.security_utils._resolve_host_ips_async", _fake_resolve)
    monkeypatch.setattr("httpx.AsyncClient", _FakeAsyncClient)

    res = await safe_http_request("GET", "https://example.com/api", follow_redirects=True)
    assert res == "ok"
    sni = captured["extensions"]["sni_hostname"]
    assert isinstance(sni, str) and sni == "example.com"
    assert idna2008_resolve(sni) == b"example.com"
    assert captured["client_follow_redirects"] is False
    assert captured["req_follow_redirects"] is False

    # 2) database.py init_command uses valid MySQL 8.0 variable syntax
    db_src = (_BE_ROOT / "core" / "database.py").read_text(encoding="utf-8")
    assert "SET SESSION transaction_isolation = 'READ-COMMITTED', time_zone = '+00:00'" in db_src
    assert "TRANSACTION ISOLATION LEVEL READ COMMITTED, time_zone" not in db_src

    # 3) optimistic_lock rejects tables without version column in databases_v2.sql
    with pytest.raises(AppException) as exc_ol:
        await assert_optimistic_lock(db_conn, "merits", "merits_point_id", 1, 1, rowcount=0)
    assert exc_ol.value.error_code == ErrorCode.VALIDATION_ERROR

    # 4) SSE ticket must reject user after revoke_all_user_tokens
    stu_uuid = "33333333-3333-3333-3333-333333333333"
    await raw_redis.setex("sse_ticket:revoked-tkt", 60, f"{stu_uuid}:1000.0")
    await raw_redis.setex(f"user_token_revoked_at:{stu_uuid}", 60, "2000.0")
    scope = {"type": "http", "method": "GET", "path": "/api/v2/notifications/stream", "headers": []}
    with pytest.raises(AppException) as exc_sse:
        await get_current_user_with_query_token(
            request=Request(scope),
            ticket="revoked-tkt",
            token=None,
            credentials=None,
            conn=db_conn,
            redis=redis_wrapper,
        )
    assert exc_sse.value.error_code == ErrorCode.TOKEN_REVOKED

    # 5) validate_xlsx_workbook_limits works with io.BytesIO stream (seek(0) after zip validation)
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["A", "B"])
    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    stats = validate_xlsx_workbook_limits(buf, max_rows=10, max_cols=10)
    assert stats["max_rows"] == 1

    # 6) _match_range_condition handles 초과 with tilde
    assert _match_range_condition(Decimal(75), "70초과~89미만") is True
    assert _match_range_condition(Decimal(70), "70초과~89미만") is False
    assert _match_range_condition(Decimal(95), "70초과~89미만") is False
