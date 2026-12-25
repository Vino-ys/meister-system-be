"""
tests/test_security_audit_patches.py - 전체 보안 감사 15건(VULN-01 ~ VULN-15) 패치 회귀 테스트.
"""

from __future__ import annotations

import io
import struct
import zipfile
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Self

import httpx
import openpyxl
import pytest
import pytest_asyncio
from fastapi import Request

from core.audit import CRITICAL_AUDIT_ACTIONS, AuditAction
from core.authorization import (
    Actor,
    authorize_file_ownership,
    authorize_submission_access,
    get_current_user_with_query_token,
)
from core.circuit_breaker import StrictRedisWrapper
from core.config import get_settings, load_settings, reload_settings, reset_settings_cache
from core.database import get_db, get_redis
from core.email import send_email
from core.exceptions import AppException, ErrorCode
from core.security import (
    TokenPurpose,
    create_purpose_token,
    decode_token,
    get_client_ip,
    is_trusted_proxy,
)
from core.security_utils import (
    safe_http_request,
    validate_external_url,
    validate_xlsx_workbook_limits,
    validate_zip_bomb,
)
from main import app
from services.calculator import (
    SCORING_TYPE_COUNT_BASED,
    SCORING_TYPE_FIXED,
    SCORING_TYPE_LOOKUP_TABLE,
    SCORING_TYPE_MANUAL_RUBRIC,
    SCORING_TYPE_TIERED_DECAY,
    calculate_cumulative_certification,
    calculate_recommended_score,
    evaluate_composite_rule,
)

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


def _make_req(client_host: str, headers: dict[str, str] | None = None) -> Request:
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/health",
        "client": (client_host, 12345),
        "headers": [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()],
    }
    return Request(scope)


@pytest.mark.security
@pytest.mark.asyncio
async def test_vuln01_admin_registration_2fa_must_change_and_no_teacher_row(
    api_client: httpx.AsyncClient,
    db_state: Any,
    raw_redis: Any,
) -> None:
    db_state.invitations.append(
        {
            "invitation_id": 901,
            "code": "ADMIN-INV-2026",
            "role": 2,
            "target_year": 2026,
            "max_uses": 2,
            "used_count": 0,
            "is_used": False,
            "expires_at": datetime.now(UTC) + timedelta(days=1),
            "revoked_at": None,
        }
    )

    async def _get_reg_token(email: str) -> str:
        await raw_redis.delete(f"otp_cooldown:register:{email}")
        r1 = await api_client.post("/api/v2/auth/send-otp", json={"email": email, "purpose": "register"})
        assert r1.status_code == 200
        code = await raw_redis.get(f"otp:register:{email}")
        r2 = await api_client.post(
            "/api/v2/auth/verify-otp",
            json={"email": email, "code": code, "purpose": "register"},
        )
        assert r2.status_code == 200
        return r2.json()["data"]["reset_token"]

    reload_settings({"ENVIRONMENT": "development", "ADMIN_REGISTRATION_CODE": "SuperAdminSecret2026!"})
    try:
        tok = await _get_reg_token("newadmin@bssm.hs.kr")
        # 1) 2차 코드 누락 -> 403, 토큰 미소비
        r_no_code = await api_client.post(
            "/api/v2/auth/register",
            json={
                "invitation_code": "ADMIN-INV-2026",
                "id": "newadmin01",
                "password": "AdminPassword1!",
                "name": "신규관리자",
                "email": "newadmin@bssm.hs.kr",
                "register_token": tok,
                "terms_agreed": True,
                "terms_version": "2026-12-21",
                "privacy_agreed": True,
                "privacy_version": "2026-12-21",
            },
        )
        assert r_no_code.status_code == 403

        # 2) 잘못된 2차 코드 -> 403
        r_bad_code = await api_client.post(
            "/api/v2/auth/register",
            json={
                "invitation_code": "ADMIN-INV-2026",
                "id": "newadmin01",
                "password": "AdminPassword1!",
                "name": "신규관리자",
                "email": "newadmin@bssm.hs.kr",
                "register_token": tok,
                "terms_agreed": True,
                "terms_version": "2026-12-21",
                "privacy_agreed": True,
                "privacy_version": "2026-12-21",
                "admin_registration_code": "WrongCode!",
            },
        )
        assert r_bad_code.status_code == 403

        # 3) 올바른 2차 코드 -> 201, must_change_password=True, teachers 레코드 미생성
        teachers_before = len(db_state.teachers)
        r_ok = await api_client.post(
            "/api/v2/auth/register",
            json={
                "invitation_code": "ADMIN-INV-2026",
                "id": "newadmin01",
                "password": "AdminPassword1!",
                "name": "신규관리자",
                "email": "newadmin@bssm.hs.kr",
                "register_token": tok,
                "terms_agreed": True,
                "terms_version": "2026-12-21",
                "privacy_agreed": True,
                "privacy_version": "2026-12-21",
                "admin_registration_code": "SuperAdminSecret2026!",
            },
        )
        assert r_ok.status_code == 201
        created = next(u for u in db_state.users if u["id"] == "newadmin01")
        assert created["role"] == 2
        assert created["must_change_password"] is True
        assert len(db_state.teachers) == teachers_before
    finally:
        reset_settings_cache()


@pytest.mark.security
@pytest.mark.asyncio
async def test_vuln02_ssrf_subdomain_localhost_nonstandard_ip_port_and_safe_http(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for bad_url in (
        "https://evil.localhost/secret",
        "https://a.b.localhost./secret",
        "https://0177.0.0.1/admin",
        "https://2130706433/admin",
        "https://0x7f000001/admin",
        "https://127.1/admin",
        "https://example.com:99999/test",
        "https://example.com:0/test",
        "https://example.com:abc/test",
    ):
        for resolve_dns in (False, True):
            with pytest.raises(AppException) as exc:
                validate_external_url(bad_url, resolve_dns=resolve_dns)
            assert exc.value.error_code == ErrorCode.VALIDATION_ERROR, bad_url

    # safe_http_request: trust_env=False 및 소문자 host 헤더 중복 제거 확인
    captured: dict[str, Any] = {}

    class _DummyClient:
        def __init__(self, **kwargs: Any) -> None:
            captured["client_kwargs"] = kwargs

        async def __aenter__(self) -> Self:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def request(self, method: str, url: str, **kwargs: Any) -> dict[str, Any]:
            captured["method"] = method
            captured["url"] = url
            captured["request_kwargs"] = kwargs
            return {"ok": True}

    async def _fake_resolve(hostname: str, port: int) -> list[str]:
        return ["93.184.216.34"]

    monkeypatch.setattr("core.security_utils._resolve_host_ips_async", _fake_resolve)
    monkeypatch.setattr(httpx, "AsyncClient", _DummyClient)

    await safe_http_request(
        "GET",
        "https://example.com/path",
        headers={"host": "spoofed.internal", "X-Test": "1"},
    )
    assert captured["client_kwargs"]["trust_env"] is False
    assert captured["client_kwargs"]["follow_redirects"] is False
    req_headers = captured["request_kwargs"]["headers"]
    assert "host" not in req_headers
    assert req_headers["Host"] == "example.com"


@pytest.mark.security
def test_vuln03_proxy_ip_spoofing_testclient_and_cloudflare_check() -> None:
    # 1) X-Forwarded-For가 위조된 X-Real-IP보다 우선
    req = _make_req(
        "127.0.0.1",
        {"X-Real-IP": "198.51.100.99", "X-Forwarded-For": "203.0.113.7"},
    )
    assert get_client_ip(req) == "203.0.113.7"

    # 2) 운영 환경에서 testclient 차단 및 TRUSTED_PROXIES 미포함 루프백 차단
    reload_settings(
        {
            "ENVIRONMENT": "production",
            "JWT_SECRET_KEY": "A" * 40,
            "DATABASE_PASSWORD": "StrongDbPassword!2026",
            "REDIS_PASSWORD": "StrongRedisPassword!2026",
            "CORS_ORIGINS": "https://meister.bssm.hs.kr",
            "EMAIL_PROVIDER": "brevo",
            "BREVO_API_KEY": "test-brevo-api-key-2026",
            "TRUSTED_PROXIES": "10.0.0.5,testclient",
            "TRUST_CLOUDFLARE_HEADERS": "true",
        }
    )
    try:
        assert is_trusted_proxy("testclient") is False
        assert is_trusted_proxy("127.0.0.1") is False
        assert is_trusted_proxy("10.0.0.5") is True

        # 비-Cloudflare 프록시(10.0.0.5)에서 온 위조 CF-Connecting-IP 무시
        req_non_cf = _make_req(
            "10.0.0.5",
            {"CF-Connecting-IP": "198.51.100.1", "X-Forwarded-For": "203.0.113.42"},
        )
        assert get_client_ip(req_non_cf) == "203.0.113.42"

        # Cloudflare IP(173.245.48.10)를 경유한 경우 CF-Connecting-IP 신뢰
        req_cf = _make_req(
            "10.0.0.5",
            {"CF-Connecting-IP": "198.51.100.1", "X-Forwarded-For": "173.245.48.10"},
        )
        assert get_client_ip(req_cf) == "198.51.100.1"
    finally:
        reset_settings_cache()


@pytest.mark.security
@pytest.mark.asyncio
async def test_vuln04_volunteer_file_year_isolation_and_past_homeroom_review(
    db_conn: Any,
    db_state: Any,
) -> None:
    # 2025년(year_id=99) student 101은 1학년 1반, 2026년(year_id=1)에는 2학년 1반
    db_state.academic_years.append({"year_id": 99, "year": 2025, "is_activated": False, "status": "CLOSED"})
    db_state.student_academic_records.append(
        {"record_id": 99, "student_id": 101, "year_id": 99, "grade": 1, "class": 1, "number": 1, "record_status": "PROMOTED"}
    )
    # 2025년 봉사 계획서 파일 (year_id=99)
    db_state.volunteer_plans.append(
        {
            "plan_id": 501,
            "student_id": 101,
            "year_id": 99,
            "file_path": "/uploads/volunteer_plans/2025/plan501.pdf",
            "is_deleted": False,
        }
    )

    # 현재 2026년(year_id=1) 2학년 1반 정담임(teacher_id=10)은 2025년 1학년 1반 담임이 아니므로 차단되어야 함
    homeroom_2026 = Actor(
        uuid="22222222-2222-2222-2222-222222222222",
        id="teacher21",
        name="이담임",
        role="teacher",
        role_code=1,
        teachers_id=10,
        position="정담임",
        grade=2,
        class_no=1,
        year_id=1,
    )
    with pytest.raises(AppException) as exc:
        await authorize_file_ownership(homeroom_2026, "/uploads/volunteer_plans/2025/plan501.pdf", db_conn)
    assert exc.value.error_code == ErrorCode.FORBIDDEN_CLASS_ACCESS
    assert any(log["action_type"] == AuditAction.CLASS_SCOPE_VIOLATION.value for log in db_state.system_audit_logs)

    # 과거(2025년) 1학년 1반 담임이었던 교사(teacher_id=12, 현재 2026년은 일반교사)는 2025년 제출물의 score_modify/appeal_review 허용
    db_state.teacher_yearly_assignments.append(
        {"teacher_id": 12, "year_id": 99, "position": "정담임", "grade": 1, "class": 1, "is_active": True}
    )
    db_state.submissions.append(
        {
            "submission_id": 601,
            "student_id": 101,
            "item_id": 1,
            "activity_year_id": 99,
            "status_code": 6,
            "granted_score": 10.0,
            "reviewer_id": 999,
            "registered_by_uuid": None,
            "data_source": "STUDENT_SUBMISSION",
            "approval_stage": "HOMEROOM",
            "file_path": None,
            "version": 1,
            "is_deleted": False,
        }
    )
    past_homeroom_now_normal = Actor(
        uuid="22222222-2222-2222-2222-222222222224",
        id="normal_t",
        name="최일반",
        role="teacher",
        role_code=1,
        teachers_id=12,
        position="일반교사",
        grade=None,
        class_no=None,
        year_id=1,
    )
    res_mod = await authorize_submission_access(past_homeroom_now_normal, 601, db_conn, action="score_modify")
    assert res_mod["submission_id"] == 601
    res_app = await authorize_submission_access(past_homeroom_now_normal, 601, db_conn, action="appeal_review")
    assert res_app["submission_id"] == 601


@pytest.mark.security
def test_vuln05_zip_compress_size_spoof_and_xlsx_total_cells() -> None:
    # 1) info.compress_size 헤더 위조 우회 차단
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.txt", b"A" * 500_000)
    raw = bytearray(buf.getvalue())
    # Central Directory의 compress_size 필드를 400_000으로 위조 (ratio가 1.25처럼 보이게 조작)
    cd_sig = raw.rfind(b"PK\x01\x02")
    assert cd_sig != -1
    struct.pack_into("<I", raw, cd_sig + 20, 400_000)
    with pytest.raises(AppException) as exc_zip:
        validate_zip_bomb(bytes(raw), max_ratio=50.0)
    assert exc_zip.value.error_code == ErrorCode.INVALID_FILE_TYPE

    # 2) xlsx 총 셀 수 상한 검증
    wb = openpyxl.Workbook()
    ws = wb.active
    for _ in range(15):
        ws.append([1] * 10)  # 150 cells
    xbuf = io.BytesIO()
    wb.save(xbuf)
    with pytest.raises(AppException) as exc_xlsx:
        validate_xlsx_workbook_limits(xbuf.getvalue(), max_total_cells=100)
    assert exc_xlsx.value.error_code == ErrorCode.VALIDATION_ERROR


@pytest.mark.security
@pytest.mark.asyncio
async def test_vuln06_lockout_daily_otp_dummy_domain_and_purpose_ttl(
    api_client: httpx.AsyncClient,
    raw_redis: Any,
) -> None:
    # 1) 로그인 5회 실패 -> 계정 잠금(429)
    for idx in range(5):
        r = await api_client.post(
            "/api/v2/auth/login",
            json={"username": "student21", "password": f"WrongPass{idx}!"},
        )
        assert r.status_code == (429 if idx == 4 else 401)

    r_locked = await api_client.post(
        "/api/v2/auth/login",
        json={"username": "student21", "password": "StudentPass123!"},
    )
    assert r_locked.status_code == 429

    # 2) PURPOSE_TOKEN_EXPIRE_MINUTES 설정 반영 확인
    reload_settings({"ENVIRONMENT": "development", "PURPOSE_TOKEN_EXPIRE_MINUTES": "25"})
    try:
        tok = create_purpose_token("u-1", TokenPurpose.RESET_PASSWORD)
        payload = decode_token(tok, TokenPurpose.RESET_PASSWORD)
        ttl = int(payload["exp"] - payload["iat"])
        assert 24 * 60 <= ttl <= 25 * 60 + 2
    finally:
        reset_settings_cache()

    # 3) 프로덕션 더미 도메인 이메일 차단
    reload_settings(
        {
            "ENVIRONMENT": "production",
            "JWT_SECRET_KEY": "B" * 40,
            "DATABASE_PASSWORD": "StrongDbPassword!2026",
            "REDIS_PASSWORD": "StrongRedisPassword!2026",
            "CORS_ORIGINS": "https://meister.bssm.hs.kr",
            "EMAIL_PROVIDER": "brevo",
            "BREVO_API_KEY": "fake-key",
        }
    )
    try:
        with pytest.raises(AppException) as exc_mail:
            await send_email("user@example.com", "제목", "<p>본문</p>")
        assert exc_mail.value.error_code == ErrorCode.VALIDATION_ERROR
    finally:
        reset_settings_cache()


@pytest.mark.security
def test_vuln07_vuln08_ci_pyproject_config_and_compose_hardening() -> None:
    ci_text = (_BE_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "permissions:" in ci_text
    assert "contents: read" in ci_text
    assert "pip-audit --strict || true" not in ci_text
    assert "pip-audit --strict" in ci_text
    assert "--exclude-editable" in ci_text

    pyproject_text = (_BE_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "defusedxml" in pyproject_text

    compose_text = (_BE_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    compose_non_comment = "\n".join(
        line for line in compose_text.splitlines() if not line.strip().startswith("#")
    )
    assert "--requirepass" not in compose_non_comment
    assert "env_file:" not in compose_non_comment
    assert "MYSQL_ROOT_PASSWORD:-${DATABASE_PASSWORD" not in compose_non_comment
    assert ",nginx" not in compose_non_comment

    # 비대칭 JWT 알고리즘 및 프로덕션 http/localhost CORS 차단
    base_prod = {
        "ENVIRONMENT": "production",
        "JWT_SECRET_KEY": "C" * 40,
        "DATABASE_PASSWORD": "StrongDbPassword!2026",
        "REDIS_PASSWORD": "StrongRedisPassword!2026",
        "CORS_ORIGINS": "https://meister.bssm.hs.kr",
        "EMAIL_PROVIDER": "brevo",
    }
    with pytest.raises(RuntimeError):
        load_settings({**base_prod, "JWT_ALGORITHM": "RS256"})
    with pytest.raises(RuntimeError):
        load_settings({**base_prod, "CORS_ORIGINS": "http://meister.bssm.hs.kr"})
    with pytest.raises(RuntimeError):
        load_settings({**base_prod, "CORS_ORIGINS": "https://localhost:3000"})


@pytest.mark.security
@pytest.mark.asyncio
async def test_vuln09_email_change_otp_isolated_by_actor_uuid(
    api_client: httpx.AsyncClient,
    raw_redis: Any,
) -> None:
    r1 = await api_client.post("/api/v2/auth/login", json={"username": "student21", "password": "StudentPass123!"})
    r2 = await api_client.post("/api/v2/auth/login", json={"username": "student22", "password": "StudentPass123!"})
    tok1, uuid1 = r1.json()["data"]["access_token"], r1.json()["data"]["user"]["uuid"]
    tok2, uuid2 = r2.json()["data"]["access_token"], r2.json()["data"]["user"]["uuid"]

    target_email = "shared_target@bssm.hs.kr"
    res1 = await api_client.post(
        "/api/v2/auth/send-otp",
        headers={"Authorization": f"Bearer {tok1}"},
        json={"email": target_email, "purpose": "email_change"},
    )
    res2 = await api_client.post(
        "/api/v2/auth/send-otp",
        headers={"Authorization": f"Bearer {tok2}"},
        json={"email": target_email, "purpose": "email_change"},
    )
    assert res1.status_code == 200
    assert res2.status_code == 200
    otp1 = await raw_redis.get(f"otp:email_change:{uuid1}:{target_email}")
    otp2 = await raw_redis.get(f"otp:email_change:{uuid2}:{target_email}")
    assert otp1 is not None and otp2 is not None


@pytest.mark.security
@pytest.mark.asyncio
async def test_vuln10_sse_ticket_auth_and_single_logout_blacklist(
    api_client: httpx.AsyncClient,
    db_conn: Any,
    db_state: Any,
    raw_redis: Any,
) -> None:
    redis = StrictRedisWrapper(raw_redis)
    r_login = await api_client.post("/api/v2/auth/login", json={"username": "student21", "password": "StudentPass123!"})
    tok = r_login.json()["data"]["access_token"]
    ref = r_login.json()["data"]["refresh_token"]

    # 1) 정상 SSE 티켓 인증 성공 (NameError 없이 Actor 반환)
    r_t1 = await api_client.post("/api/v2/notifications/stream-ticket", headers={"Authorization": f"Bearer {tok}"})
    assert r_t1.status_code == 200
    ticket1 = r_t1.json()["data"]["ticket"]
    actor = await get_current_user_with_query_token(
        request=_make_req("127.0.0.1"),
        ticket=ticket1,
        token=None,
        credentials=None,
        conn=db_conn,
        redis=redis,
    )
    assert actor.id == "student21"

    # 2) 단일 로그아웃(refresh_token 포함) 후 해당 세션의 SSE 티켓은 blacklist:{jti}로 즉시 차단
    r_t2 = await api_client.post("/api/v2/notifications/stream-ticket", headers={"Authorization": f"Bearer {tok}"})
    ticket2 = r_t2.json()["data"]["ticket"]
    r_out = await api_client.post(
        "/api/v2/auth/logout",
        headers={"Authorization": f"Bearer {tok}"},
        json={"refresh_token": ref},
    )
    assert r_out.status_code == 200
    with pytest.raises(AppException) as exc_bl:
        await get_current_user_with_query_token(
            request=_make_req("127.0.0.1"),
            ticket=ticket2,
            token=None,
            credentials=None,
            conn=db_conn,
            redis=redis,
        )
    assert exc_bl.value.error_code == ErrorCode.UNAUTHORIZED


@pytest.mark.security
def test_vuln11_calculator_fail_closed_negative_count_and_3year_cumulative_cap() -> None:
    # Fail-Closed: 미매칭/미정의 유형은 만점이 아닌 0.0 반환
    assert calculate_recommended_score(
        SCORING_TYPE_FIXED, 50, detail_text="미매칭", scoring_rules=[{"condition_value": "대상", "score": 50}]
    ) == 0.0
    assert calculate_recommended_score(SCORING_TYPE_TIERED_DECAY, 50) == 0.0
    assert calculate_recommended_score(SCORING_TYPE_MANUAL_RUBRIC, 50) == 0.0
    assert calculate_recommended_score(None, 50, rule_config={"type": "UNKNOWN_FUTURE_TYPE"}) == 0.0

    # COUNT_BASED 음수 입력 시 감점이 가산으로 반전되지 않음
    assert calculate_recommended_score(
        SCORING_TYPE_COUNT_BASED,
        20,
        rule_config={"type": "COUNT_BASED", "base_score": 10, "penalty_per_unit": 2},
        numeric_value=-5,
    ) == 10.0

    # TIERED_DECAY 빈 설정에서도 기본 감쇄율 [1.0, 0.5, 0.25] 적용
    assert evaluate_composite_rule([40, 20], rule_config=None, item_max_limit=100, scoring_type=SCORING_TYPE_TIERED_DECAY) == 50.0

    # LOOKUP_TABLE 상한 전용 구간 지원
    assert calculate_recommended_score(
        SCORING_TYPE_LOOKUP_TABLE,
        30,
        rule_config={"type": "LOOKUP_TABLE", "table": [{"max": 50, "score": 15}]},
        numeric_value=30,
    ) == 15.0

    # 3년 누적 상한: 학년별 max_score_per_grade=20 적용 후 3년 누적 item_max_score=50 적용
    areas = [{"area_id": 1, "name": "전공역량", "max_score": 100, "thresholds": {"s_threshold_pct": 90, "a_threshold_pct": 80, "b_threshold_pct": 70}}]
    subs = [
        {"area_id": 1, "item_id": 10, "activity_year_id": 1, "status_code": 3, "granted_score": 30, "max_score_per_grade": 20, "item_max_score": 50},
        {"area_id": 1, "item_id": 10, "activity_year_id": 2, "status_code": 3, "granted_score": 30, "max_score_per_grade": 20, "item_max_score": 50},
        {"area_id": 1, "item_id": 10, "activity_year_id": 3, "status_code": 3, "granted_score": 30, "max_score_per_grade": 20, "item_max_score": 50},
    ]
    cum = calculate_cumulative_certification(areas, subs, [])
    # 학년별 20 + 20 + 20 = 60 -> 3년 누적 상한 50 적용
    assert cum["areas"][0]["score"] == 50.0

    # 3년 누적 BEST_ONLY / BEST_WITH_BONUS는 학년별 합산이 아닌 최고점/가산 규칙 적용
    best_only_subs = [
        {"area_id": 1, "item_id": 11, "activity_year_id": 1, "status_code": 3, "granted_score": 80, "scoring_type": SCORING_TYPE_MANUAL_RUBRIC, "item_max_score": 100},
        {"area_id": 1, "item_id": 11, "activity_year_id": 2, "status_code": 3, "granted_score": 90, "scoring_type": SCORING_TYPE_MANUAL_RUBRIC, "item_max_score": 100},
    ]
    cum_best = calculate_cumulative_certification(areas, best_only_subs, [])
    assert cum_best["areas"][0]["score"] == 90.0

    bwb_subs = [
        {"area_id": 1, "item_id": 12, "activity_year_id": 1, "status_code": 3, "granted_score": 80, "rule_config": {"type": "BEST_WITH_BONUS", "bonus_per_extra": 2, "bonus_cap": 4}, "item_max_score": 100},
        {"area_id": 1, "item_id": 12, "activity_year_id": 2, "status_code": 3, "granted_score": 90, "rule_config": {"type": "BEST_WITH_BONUS", "bonus_per_extra": 2, "bonus_cap": 4}, "item_max_score": 100},
    ]
    cum_bwb = calculate_cumulative_certification(areas, bwb_subs, [])
    assert cum_bwb["areas"][0]["score"] == 92.0


@pytest.mark.security
@pytest.mark.asyncio
async def test_vuln12_pii_complete_purge_session_revoke_and_storage_gc_critical(
    api_client: httpx.AsyncClient,
    db_state: Any,
    raw_redis: Any,
) -> None:
    assert AuditAction.STORAGE_GC.value in CRITICAL_AUDIT_ACTIONS

    r_adm = await api_client.post("/api/v2/auth/login", json={"username": "admin01", "password": "AdminPass123!"})
    adm_tok = r_adm.json()["data"]["access_token"]

    exp_uuid = "88888888-8888-8888-8888-888888888888"
    db_state.users.append(
        {
            "uuid": exp_uuid,
            "id": "grad_student_998",
            "password": "hashed_pw_value",
            "email": "grad998@bssm.hs.kr",
            "role": 0,
            "must_change_password": False,
            "is_deleted": False,
        }
    )
    db_state.students.append(
        {
            "student_id": 998,
            "uuid": exp_uuid,
            "student_uid": "S2021-998",
            "admission_year": 2021,
            "name": "졸업만료생",
            "email": "grad998@bssm.hs.kr",
            "enrollment_status": "GRADUATED",
            "retention_until": "2024-01-01",
            "is_deleted": False,
        }
    )
    db_state.student_academic_records.append(
        {"record_id": 998, "student_id": 998, "year_id": 2, "grade": 3, "class": 1, "number": 1, "record_status": "GRADUATED"}
    )

    r_purge = await api_client.post(
        "/api/v2/admin/graduates/purge",
        headers={"Authorization": f"Bearer {adm_tok}"},
        json={"dry_run": False},
    )
    assert r_purge.status_code == 200
    purged_user = next(u for u in db_state.users if u["uuid"] == exp_uuid)
    purged_stu = next(s for s in db_state.students if s["student_id"] == 998)
    assert purged_user["id"] == f"purged_{exp_uuid}"
    assert purged_user["password"] == "!PURGED!"
    assert purged_user["email"] is None
    assert purged_stu["student_uid"] == "PURGED-998"
    assert not any(r["student_id"] == 998 for r in db_state.student_academic_records)
    assert await raw_redis.get(f"user_token_revoked_at:{exp_uuid}") is not None


@pytest.mark.security
@pytest.mark.asyncio
async def test_vuln13_force_change_password_refresh_token_works_immediately(
    api_client: httpx.AsyncClient,
    db_state: Any,
) -> None:
    stu_u = next(u for u in db_state.users if u["id"] == "student21")
    stu_u["must_change_password"] = True

    r_l = await api_client.post("/api/v2/auth/login", json={"username": "student21", "password": "StudentPass123!"})
    assert r_l.status_code == 200
    tok = r_l.json()["data"]["access_token"]

    r_fc = await api_client.patch(
        "/api/v2/auth/force-change-password",
        headers={"Authorization": f"Bearer {tok}"},
        json={"current_password": "StudentPass123!", "new_password": "BrandNewPass1!"},
    )
    assert r_fc.status_code == 200
    new_refresh = r_fc.json()["data"]["refresh_token"]

    # 첫 갱신이 401 TOKEN_REVOKED가 아니라 200 OK로 성공해야 함
    r_ref = await api_client.post("/api/v2/auth/refresh", json={"refresh_token": new_refresh})
    assert r_ref.status_code == 200


@pytest.mark.security
@pytest.mark.asyncio
async def test_vuln14_vuln15_profile_deletion_oracle_and_full_logout_revocation(
    api_client: httpx.AsyncClient,
    db_conn: Any,
    db_state: Any,
) -> None:
    # 1) VULN-15: 전체 로그아웃(refresh_token 미전달) 시 타 기기 Access Token 즉시 무효화 + 비유효 refresh_token 401
    r_d1 = await api_client.post("/api/v2/auth/login", json={"username": "student21", "password": "StudentPass123!"})
    r_d2 = await api_client.post("/api/v2/auth/login", json={"username": "student21", "password": "StudentPass123!"})
    tok_d1 = r_d1.json()["data"]["access_token"]
    tok_d2 = r_d2.json()["data"]["access_token"]

    r_bad_out = await api_client.post(
        "/api/v2/auth/logout",
        headers={"Authorization": f"Bearer {tok_d1}"},
        json={"refresh_token": "invalid.refresh.token"},
    )
    assert r_bad_out.status_code == 401

    r_full_out = await api_client.post("/api/v2/auth/logout", headers={"Authorization": f"Bearer {tok_d1}"})
    assert r_full_out.status_code == 200
    r_d2_me = await api_client.get("/api/v2/auth/me", headers={"Authorization": f"Bearer {tok_d2}"})
    assert r_d2_me.status_code == 401

    # 2) VULN-14: 부분 소프트 삭제(students.is_deleted=True, users.is_deleted=False) 시 로그인/토큰/리프레시 차단
    r_l = await api_client.post("/api/v2/auth/login", json={"username": "student22", "password": "StudentPass123!"})
    tok22 = r_l.json()["data"]["access_token"]
    ref22 = r_l.json()["data"]["refresh_token"]
    stu22 = next(s for s in db_state.students if s["student_id"] == 102)
    stu22["is_deleted"] = True

    assert (await api_client.get("/api/v2/auth/me", headers={"Authorization": f"Bearer {tok22}"})).status_code == 401
    assert (await api_client.post("/api/v2/auth/refresh", json={"refresh_token": ref22})).status_code == 401

    # 3) VULN-14: 제출물 삭제 상태 오라클 차단 (비소유자가 status_code=7 제출물 삭제 시 409가 아닌 403 반환)
    db_state.submissions.append(
        {
            "submission_id": 701,
            "student_id": 101,
            "item_id": 1,
            "activity_year_id": 2,
            "status_code": 7,
            "granted_score": 10.0,
            "reviewer_id": 10,
            "registered_by_uuid": None,
            "data_source": "STUDENT_SUBMISSION",
            "approval_stage": "COMMITTEE",
            "file_path": None,
            "version": 1,
            "is_deleted": False,
        }
    )
    other_teacher = Actor(
        uuid="22222222-2222-2222-2222-222222222224",
        id="normal_t",
        name="최일반",
        role="teacher",
        role_code=1,
        teachers_id=12,
        position="일반교사",
        year_id=2,
    )
    with pytest.raises(AppException) as exc_del:
        await authorize_submission_access(other_teacher, 701, db_conn, action="delete")
    assert exc_del.value.error_code == ErrorCode.FORBIDDEN


@pytest.mark.security
@pytest.mark.asyncio
async def test_vuln05_upload_atomic_byte_quota_and_orphan_rollback(
    api_client: httpx.AsyncClient,
    raw_redis: Any,
    tmp_path: Path,
) -> None:
    r_login = await api_client.post("/api/v2/auth/login", json={"username": "student21", "password": "StudentPass123!"})
    tok = r_login.json()["data"]["access_token"]
    user_uuid = r_login.json()["data"]["user"]["uuid"]

    # 이미 500MB - 5바이트를 사용한 상태 (TTL 3600초 남음)
    quota_key = f"quota:upload:bytes:{user_uuid}"
    await raw_redis.setex(quota_key, 3600, str(500 * 1024 * 1024 - 5))

    pdf_bytes = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n"
    r_over = await api_client.post(
        "/api/v2/uploads",
        headers={"Authorization": f"Bearer {tok}"},
        files={"file": ("over.pdf", pdf_bytes, "application/pdf")},
        data={"category": "submissions"},
    )
    assert r_over.status_code == 429
    # 초과 시 방금 저장된 고아 파일이 디스크에서 삭제되어야 하며, 기존 쿼터와 TTL(<=3600)이 유지되어야 함
    remaining_files = [p for p in tmp_path.rglob("*") if p.is_file()]
    assert remaining_files == []
    assert int(await raw_redis.get(quota_key)) == 500 * 1024 * 1024 - 5
    assert 0 < await raw_redis.ttl(quota_key) <= 3600
