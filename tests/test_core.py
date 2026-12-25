"""
tests/test_core.py - Frozen Core(`be/core/`) 보안 불변성 · Fail-Closed · RBAC · 스토리지 단위 테스트.
"""

from __future__ import annotations

import io
import os
from datetime import datetime
from pathlib import Path
from typing import Any

import jwt
import pytest

from core.audit import redact_sensitive_data, write_audit_log
from core.authorization import (
    Actor,
    authorize_point_grant,
    authorize_point_mutation,
    authorize_student_access,
    authorize_submission_access,
    authorize_submission_review,
    resolve_teacher_scope,
)
from core.circuit_breaker import CircuitBreaker, CircuitState, StrictRedisWrapper
from core.config import get_settings, load_settings
from core.exceptions import AppException, ErrorCode, RedisUnavailableError
from core.optimistic_lock import assert_optimistic_lock
from core.pagination import validate_sort_order
from core.security import (
    TokenPurpose,
    check_rate_limit,
    constant_time_equals,
    consume_download_ticket,
    consume_refresh_token_rtr,
    create_download_ticket,
    create_refresh_token,
    decode_token,
    ensure_password_complexity,
    hash_password_sync,
    store_refresh_token,
    verify_and_track_otp_attempt,
    verify_dummy_password,
    verify_password_sync,
)
from core.storage import (
    find_and_clean_orphan_files,
    open_download_stream,
    save_upload_file,
    validate_file_path_under_root,
    validate_magic_bytes,
)
from schemas.common import SrFormat


class _DummyUpload:
    """FastAPI UploadFile 호환 테스트 래퍼."""

    def __init__(self, filename: str, payload: bytes, content_type: str = "application/octet-stream") -> None:
        self._buf = io.BytesIO(payload)
        self.filename = filename
        self.content_type = content_type

    async def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)

    async def seek(self, offset: int) -> None:
        self._buf.seek(offset)


def test_config_production_fail_fast() -> None:
    with pytest.raises(RuntimeError):
        load_settings({"ENVIRONMENT": "production", "JWT_SECRET_KEY": "short"}).validate_production_secrets()

    with pytest.raises(RuntimeError):
        load_settings(
            {
                "ENVIRONMENT": "production",
                "JWT_SECRET_KEY": "a" * 40,
                "DATABASE_PASSWORD": "change_this_pw",
                "REDIS_PASSWORD": "real-redis-password",
            }
        ).validate_production_secrets()

    with pytest.raises(RuntimeError):
        load_settings(
            {
                "ENVIRONMENT": "production",
                "JWT_SECRET_KEY": "a" * 40,
                "DATABASE_PASSWORD": "real-db-password",
                "REDIS_PASSWORD": "",
            }
        ).validate_production_secrets()


def test_sr_format_dual_fields() -> None:
    ok = SrFormat.ok(data={"x": 1}, message="ok", status_code=201).model_dump()
    assert ok["status"] == 201 and ok["status_code"] == 201
    assert ok["success"] is True and ok["error"] is None and ok["data"] == {"x": 1}

    fail = SrFormat.fail(ErrorCode.FORBIDDEN_CLASS_ACCESS, "금지", status_code=403).model_dump()
    assert fail["status"] == 403 and fail["status_code"] == 403
    assert fail["success"] is False and fail["error"]["code"] == "FORBIDDEN_CLASS_ACCESS"


@pytest.mark.asyncio
async def test_redis_fail_closed_circuit_breaker(raw_redis: Any) -> None:
    breaker = CircuitBreaker("test_redis", failure_threshold=5, window_seconds=5.0, recovery_timeout_sec=30.0)
    wrapper = StrictRedisWrapper(raw_redis, breaker=breaker, timeout_seconds=0.5)

    raw_redis.fail_with = ConnectionError("Redis down")
    for _ in range(5):
        with pytest.raises(RedisUnavailableError):
            await wrapper.get("blacklist:abc")

    assert breaker.state == CircuitState.OPEN

    # 복구되어도 OPEN 기간에는 즉시 차단 (Fail-Closed)
    raw_redis.fail_with = None
    with pytest.raises(RedisUnavailableError):
        await wrapper.get("blacklist:abc")

    # HALF_OPEN 복구 타임아웃 시뮬레이션
    breaker._opened_at = breaker._opened_at - 35.0
    assert await wrapper.get("missing") is None
    assert breaker.state == CircuitState.CLOSED


@pytest.mark.asyncio
async def test_security_jwt_rtr_and_otp(redis_wrapper: StrictRedisWrapper) -> None:
    # Complexity & bcrypt & constant-time
    with pytest.raises(AppException) as e:
        ensure_password_complexity("weakpass")
    assert e.value.error_code == ErrorCode.INVALID_PASSWORD_FORMAT

    ensure_password_complexity("StrongPass1!")
    h = hash_password_sync("StrongPass1!")
    assert verify_password_sync("StrongPass1!", h) is True
    assert await verify_dummy_password("anything") is False
    assert constant_time_equals("123456", "123456") is True

    # JWT purpose pinning
    refresh = create_refresh_token("uuid-1", jti="rj-1")
    with pytest.raises(AppException) as e_purpose:
        decode_token(refresh, TokenPurpose.ACCESS)
    assert e_purpose.value.error_code == ErrorCode.UNAUTHORIZED

    cfg = get_settings()
    forged_none = jwt.encode({"sub": "uuid-1", "jti": "x", "purpose": "access", "iat": 1, "exp": 9999999999}, "", algorithm="none")
    with pytest.raises(AppException):
        decode_token(forged_none, TokenPurpose.ACCESS)
    _ = cfg  # keep reference valid

    # RTR 1회 소비 + 재사용 감지 시 전역 무효화
    await store_refresh_token(redis_wrapper, "uuid-1", "rj-1")
    await consume_refresh_token_rtr(redis_wrapper, "uuid-1", "rj-1", token_iat=100.0)
    with pytest.raises(AppException) as e_reused:
        await consume_refresh_token_rtr(redis_wrapper, "uuid-1", "rj-1", token_iat=100.0)
    assert e_reused.value.error_code == ErrorCode.TOKEN_REVOKED
    assert await redis_wrapper.get("user_token_revoked_at:uuid-1") is not None

    # Rate limit
    for _ in range(3):
        await check_rate_limit(redis_wrapper, "rl:test", limit=3, window_seconds=60)
    with pytest.raises(AppException) as e_rl:
        await check_rate_limit(redis_wrapper, "rl:test", limit=3, window_seconds=60)
    assert e_rl.value.error_code == ErrorCode.RATE_LIMIT_EXCEEDED

    # OTP 5회 초과 자동 삭제
    await redis_wrapper.setex("otp:k", 300, "654321")
    for _ in range(4):
        with pytest.raises(AppException) as e_otp:
            await verify_and_track_otp_attempt(redis_wrapper, "otp:k", "otp:att", "000000", max_attempts=5)
        assert e_otp.value.error_code == ErrorCode.INVALID_OTP_CODE
    with pytest.raises(AppException) as e_max:
        await verify_and_track_otp_attempt(redis_wrapper, "otp:k", "otp:att", "000000", max_attempts=5)
    assert e_max.value.error_code == ErrorCode.OTP_MAX_ATTEMPTS_EXCEEDED
    assert await redis_wrapper.get("otp:k") is None


@pytest.mark.asyncio
async def test_authorization_v2_rbac_policies(db_conn: Any, db_state: Any) -> None:
    homeroom_2_1 = Actor(
        uuid="11111111-1111-1111-1111-111111111111",
        id="homeroom21",
        name="김담임",
        role="teacher",
        role_code=1,
        teachers_id=11,
        position="정담임",
        grade=2,
        class_no=1,
        delegated_permissions=("BATCH_CONFIRM",),
    )
    normal_teacher = Actor(
        uuid="22222222-2222-2222-2222-222222222222",
        id="normal_t",
        name="이일반",
        role="teacher",
        role_code=1,
        teachers_id=12,
        position="일반교사",
    )
    admin_actor = Actor(
        uuid="00000000-0000-0000-0000-000000000001",
        id="admin01",
        name="관리자",
        role="admin",
        role_code=2,
        teachers_id=1,
        position="일반교사",
    )
    student_101 = Actor(
        uuid="33333333-3333-3333-3333-333333333333",
        id="student21",
        name="홍길동",
        role="student",
        role_code=0,
        student_id=101,
        grade=2,
        class_no=1,
    )

    # Bug 8: 타 학급 조회 및 all=true 차단 + 감사로그
    scope = await resolve_teacher_scope(homeroom_2_1, db_conn, requested_grade=2, requested_class=1)
    assert scope["grade"] == 2 and scope["class_no"] == 1

    with pytest.raises(AppException) as e_cls:
        await resolve_teacher_scope(homeroom_2_1, db_conn, requested_grade=2, requested_class=2)
    assert e_cls.value.error_code == ErrorCode.FORBIDDEN_CLASS_ACCESS
    assert any(l["action_type"] == "FORBIDDEN_CLASS_ACCESS" for l in db_state.system_audit_logs)

    assert await authorize_student_access(homeroom_2_1, 101, db_conn, action="read") == 101
    with pytest.raises(AppException) as e_cross_stu:
        await authorize_student_access(homeroom_2_1, 102, db_conn, action="read")
    assert e_cross_stu.value.error_code == ErrorCode.FORBIDDEN_CLASS_ACCESS

    # 교사 임의 부여(teacher_direct_grant)는 타 학급/일반교사도 가능
    assert await authorize_student_access(normal_teacher, 102, db_conn, action="teacher_direct_grant") == 102

    # SUB-06/07 학생 제출 심사: 정담임/부담임 본인 학급 전용
    db_state.submissions.append(
        {
            "submission_id": 201,
            "student_id": 101,
            "item_id": 1,
            "activity_year_id": 1,
            "status_code": 1,
            "granted_score": None,
            "reviewer_id": None,
            "registered_by_uuid": None,
            "data_source": "STUDENT_SUBMISSION",
            "approval_stage": "SUBMITTED",
            "file_path": "/uploads/submissions/2026/04/a.pdf",
            "version": 1,
            "is_deleted": False,
        }
    )
    await authorize_submission_review(homeroom_2_1, 201, db_conn)
    for unauthorized in (normal_teacher, admin_actor, student_101):
        with pytest.raises(AppException) as e_eval:
            await authorize_submission_review(unauthorized, 201, db_conn)
        assert e_eval.value.error_code == ErrorCode.FORBIDDEN_EVALUATOR

    # 교사 직접 부여 건 본인 수정/삭제 (SUB-08, SUB-05)
    db_state.submissions.append(
        {
            "submission_id": 202,
            "student_id": 102,
            "item_id": 1,
            "activity_year_id": 1,
            "status_code": 3,
            "granted_score": 30.0,
            "reviewer_id": 12,
            "registered_by_uuid": normal_teacher.uuid,
            "data_source": "TEACHER_DIRECT",
            "approval_stage": "TEACHER_CONFIRMED",
            "file_path": None,
            "version": 1,
            "is_deleted": False,
        }
    )
    await authorize_submission_access(normal_teacher, 202, db_conn, action="score_modify")
    await authorize_submission_access(normal_teacher, 202, db_conn, action="delete")
    with pytest.raises(AppException):
        await authorize_submission_access(homeroom_2_1, 202, db_conn, action="delete")

    # PNT-02 / PNT-04 / PNT-05: 교사 전용 부여 + 본인 수정/삭제 + 삭제 교사 admin 이관
    authorize_point_grant(normal_teacher)
    with pytest.raises(AppException):
        authorize_point_grant(admin_actor)

    active_point = {"merits_point_id": 1, "teachers_id": 12}
    await authorize_point_mutation(normal_teacher, active_point, db_conn)
    with pytest.raises(AppException):
        await authorize_point_mutation(admin_actor, active_point, db_conn)  # 재직 교사 건 admin 불가

    deleted_teacher_point = {"merits_point_id": 2, "teachers_id": 13}
    await authorize_point_mutation(admin_actor, deleted_teacher_point, db_conn)  # 삭제 교사 건 admin 이관 허용


@pytest.mark.asyncio
async def test_storage_magic_bytes_ticket_and_orphan_gc(
    tmp_path: Path,
    db_conn: Any,
    db_state: Any,
    redis_wrapper: StrictRedisWrapper,
) -> None:
    assert validate_magic_bytes(b"%PDF-1.7 test content", ".pdf") is True
    assert validate_magic_bytes(b"MZfake-exe-disguised-as-pdf", ".pdf") is False

    # 1. 가짜 PDF 업로드 거부 및 잔여 파일 0 확인
    fake_pdf = _DummyUpload("evil.pdf", b"MZ\x90\x00\x03\x00\x00\x00not a pdf" * 4)
    with pytest.raises(AppException) as e_type:
        await save_upload_file(fake_pdf, category="submissions", base_upload_dir=tmp_path)  # type: ignore[arg-type]
    assert e_type.value.error_code == ErrorCode.INVALID_FILE_TYPE
    assert list(tmp_path.rglob("*.tmp")) == []

    # 2. 용량 초과 거부
    oversized = _DummyUpload("big.pdf", b"%PDF-1.7\n" + b"0" * 64)
    with pytest.raises(AppException) as e_size:
        await save_upload_file(oversized, category="submissions", max_size_bytes=32, base_upload_dir=tmp_path)  # type: ignore[arg-type]
    assert e_size.value.error_code == ErrorCode.FILE_TOO_LARGE

    # 3. 정상 PDF 업로드 -> Lua 60s 티켓 1회 소비 + 경로 변조 거부
    good_pdf = _DummyUpload("cert.pdf", b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n")
    saved = await save_upload_file(good_pdf, category="submissions", base_upload_dir=tmp_path)  # type: ignore[arg-type]
    rel = saved["relative_path"]

    ticket = await create_download_ticket(redis_wrapper, "u1", "student", rel, ttl_seconds=60)
    consumed = await consume_download_ticket(redis_wrapper, ticket, rel)
    assert consumed["file_path"] == rel

    # 2회차 재사용 차단
    with pytest.raises(AppException) as e_reuse:
        await consume_download_ticket(redis_wrapper, ticket, rel)
    assert e_reuse.value.error_code == ErrorCode.INVALID_DOWNLOAD_TICKET

    # 경로 불일치 시 티켓 즉시 소비 및 차단
    ticket2 = await create_download_ticket(redis_wrapper, "u1", "student", rel, ttl_seconds=60)
    with pytest.raises(AppException):
        await consume_download_ticket(redis_wrapper, ticket2, "submissions/other.pdf")
    with pytest.raises(AppException):
        await consume_download_ticket(redis_wrapper, ticket2, rel)

    # 경로 순회 차단
    with pytest.raises(AppException):
        validate_file_path_under_root("../../etc/passwd", base_upload_dir=tmp_path)

    # 스트리밍 다운로드 보안 헤더
    stream_resp = open_download_stream(rel, original_filename="한글증빙.pdf", base_upload_dir=tmp_path)
    assert stream_resp.headers["X-Content-Type-Options"] == "nosniff"
    assert "attachment;" in stream_resp.headers["Content-Disposition"]

    # 고아 파일 GC (참조 파일 보존, 2시간 경과 미참조 파일만 삭제)
    db_state.submissions.append({"submission_id": 1, "student_id": 101, "file_path": rel, "is_deleted": False})
    orphan_file = tmp_path / "submissions" / "2026" / "01" / "orphan.pdf"
    orphan_file.parent.mkdir(parents=True, exist_ok=True)
    orphan_file.write_bytes(b"%PDF-1.7\norphan")
    old_mtime = datetime.now().timestamp() - 7200
    os.utime(orphan_file, (old_mtime, old_mtime))

    gc_res = await find_and_clean_orphan_files(db_conn, base_upload_dir=tmp_path, max_age_seconds=3600, dry_run=False)
    assert gc_res["orphans_cleaned"] == 1
    assert not orphan_file.exists()
    assert (tmp_path / rel).exists()


@pytest.mark.asyncio
async def test_audit_redaction_pagination_and_optimistic_lock(db_conn: Any, db_state: Any) -> None:
    redacted = redact_sensitive_data(
        {"password": "123", "nested": {"access_token": "jwt", "otp_code": "111111"}, "safe": "ok"}
    )
    assert redacted["password"] == "[REDACTED]"
    assert redacted["nested"]["access_token"] == "[REDACTED]"
    assert redacted["nested"]["otp_code"] == "[REDACTED]"
    assert redacted["safe"] == "ok"

    await write_audit_log(
        db_conn,
        actor_uuid="u1",
        actor_role="teacher",
        action_type="LOGIN",
        target_type="users",
        details={"password": "secret-val", "ip": "1.2.3.4"},
    )
    assert "[REDACTED]" in db_state.system_audit_logs[-1]["details"]
    assert "secret-val" not in db_state.system_audit_logs[-1]["details"]

    assert validate_sort_order("created_at", "asc", {"created_at": "created_at"}, "created_at") == "created_at ASC"
    with pytest.raises(AppException):
        validate_sort_order("id; DROP TABLE users;--", "asc", {"created_at": "created_at"}, "created_at")

    await assert_optimistic_lock(db_conn, "submissions", "submission_id", 1, 1, rowcount=1)
    with pytest.raises(AppException) as e_lock:
        await assert_optimistic_lock(db_conn, "submissions", "submission_id", 999, 1, rowcount=0)
    assert e_lock.value.error_code == ErrorCode.SUBMISSION_NOT_FOUND

    db_state.submissions.append({"submission_id": 55, "student_id": 101, "is_deleted": False})
    with pytest.raises(AppException) as e_conflict:
        await assert_optimistic_lock(db_conn, "submissions", "submission_id", 55, 1, rowcount=0)
    assert e_conflict.value.error_code == ErrorCode.OPTIMISTIC_LOCK_CONFLICT


@pytest.mark.security
@pytest.mark.asyncio
async def test_audit_critical_action_raises_on_db_error() -> None:
    class _BrokenConn:
        def cursor(self) -> Any:
            raise RuntimeError("db down")

    # 비핵심 액션은 기본적으로 예외를 삼켜 서비스 중단을 방지
    await write_audit_log(
        _BrokenConn(),
        actor_uuid="u1",
        action_type="LOGIN",
        target_type="users",
    )

    # 민감 액션(CRITICAL_AUDIT_ACTIONS) 또는 raise_on_error=True는 즉시 실패 전파
    with pytest.raises(AppException) as e_crit:
        await write_audit_log(
            _BrokenConn(),
            actor_uuid="u1",
            action_type="ADMIN_RESET_PASSWORD",
            target_type="users",
        )
    assert e_crit.value.error_code == ErrorCode.INTERNAL_SERVER_ERROR

    with pytest.raises(AppException) as e_forced:
        await write_audit_log(
            _BrokenConn(),
            actor_uuid="u1",
            action_type="CUSTOM_ACTION",
            target_type="users",
            raise_on_error=True,
        )
    assert e_forced.value.error_code == ErrorCode.INTERNAL_SERVER_ERROR


@pytest.mark.security
def test_trusted_proxy_does_not_trust_arbitrary_docker_subnet() -> None:
    from core.security import is_trusted_proxy

    assert is_trusted_proxy("127.0.0.1") is True
    assert is_trusted_proxy("::1") is True
    # 기본 설정(TRUSTED_PROXIES에 172.16.0.0/12 미포함)에서 임의 172.x 사설망은 신뢰하지 않아야 함
    assert is_trusted_proxy("172.18.0.5") is False


@pytest.mark.security
def test_security_utils_excel_zipbomb_and_ssrf() -> None:
    import zipfile
    from decimal import Decimal

    from core.security_utils import (
        contains_excel_formula,
        is_blocked_ip,
        sanitize_excel_cell,
        sanitize_excel_row,
        validate_external_url,
        validate_zip_bomb,
    )

    # 1) Excel 수식 인젝션 방어
    assert contains_excel_formula("=cmd|'/C calc'!A0") is True
    assert sanitize_excel_cell("=SUM(A1:A2)") == "'=SUM(A1:A2)"
    assert sanitize_excel_cell("+1+1") == "'+1+1"
    assert sanitize_excel_cell("@SUM(1,1)") == "'@SUM(1,1)"
    assert sanitize_excel_cell(-10) == -10
    assert sanitize_excel_cell(Decimal("-5.50")) == Decimal("-5.50")
    assert sanitize_excel_row(["홍길동", "=1+1", 95]) == ["홍길동", "'=1+1", 95]

    # 2) Zip Bomb & 경로순회 방어
    buf_bomb = io.BytesIO()
    with zipfile.ZipFile(buf_bomb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.txt", b"A" * (1024 * 512))
    with pytest.raises(AppException) as e_ratio:
        validate_zip_bomb(buf_bomb.getvalue(), max_ratio=10.0)
    assert e_ratio.value.error_code == ErrorCode.INVALID_FILE_TYPE

    buf_trav = io.BytesIO()
    with zipfile.ZipFile(buf_trav, "w") as zf:
        zf.writestr("../../evil.txt", b"hello")
    with pytest.raises(AppException) as e_trav:
        validate_zip_bomb(buf_trav.getvalue())
    assert e_trav.value.error_code == ErrorCode.INVALID_FILE_TYPE

    # 3) SSRF 방어 (사설·루프백·메타데이터·IPv4-mapped IPv6·비허용 스킴 차단)
    assert is_blocked_ip("127.0.0.1") is True
    assert is_blocked_ip("169.254.169.254") is True
    assert is_blocked_ip("10.0.0.1") is True
    assert is_blocked_ip("::ffff:127.0.0.1") is True
    assert is_blocked_ip("8.8.8.8") is False

    for bad_url in (
        "file:///etc/passwd",
        "http://open.neis.go.kr/hub/schoolInfo",
        "https://localhost/admin",
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1:8000/health",
    ):
        with pytest.raises(AppException):
            validate_external_url(bad_url, resolve_dns=False)

    assert (
        validate_external_url(
            "https://open.neis.go.kr/hub/schoolInfo",
            allowed_hosts=["open.neis.go.kr"],
            resolve_dns=False,
        )
        == "https://open.neis.go.kr/hub/schoolInfo"
    )


@pytest.mark.asyncio
async def test_performance_redis_mget_get_db_skip_rollback_and_pool_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    from core import database as db_mod
    from tests.conftest import InMemoryRawRedis

    # 1) StrictRedisWrapper.mget 정상 반환 및 장애 시 Fail-Closed
    raw = InMemoryRawRedis()
    await raw.set("k1", "v1")
    await raw.set("k3", "v3")
    wrapper = StrictRedisWrapper(raw, breaker=CircuitBreaker(failure_threshold=2, window_seconds=5.0))
    assert await wrapper.mget("k1", "k2", "k3") == ["v1", None, "v3"]
    assert await wrapper.mget() == []

    raw.fail_with = TimeoutError("redis timeout")
    with pytest.raises(RedisUnavailableError):
        await wrapper.mget("k1", "k2")

    # 2) get_db()가 autocommit=True 커넥션에서 불필요한 rollback/autocommit(True) 왕복을 생략하는지 검증
    class _SpyConn:
        def __init__(self, autocommit_state: bool) -> None:
            self._ac = autocommit_state
            self.rollback_calls = 0
            self.autocommit_calls = 0

        def get_autocommit(self) -> bool:
            return self._ac

        async def rollback(self) -> None:
            self.rollback_calls += 1

        async def autocommit(self, flag: bool) -> None:
            self.autocommit_calls += 1
            self._ac = flag

    class _FakePool:
        def __init__(self, conn_obj: _SpyConn) -> None:
            self._conn = conn_obj

        def acquire(self) -> Any:
            conn_obj = self._conn

            class _Ctx:
                async def __aenter__(self) -> _SpyConn:
                    return conn_obj

                async def __aexit__(self, *_args: object) -> None:
                    return None

            return _Ctx()

    read_conn = _SpyConn(autocommit_state=True)
    monkeypatch.setattr(db_mod, "pool", _FakePool(read_conn))
    gen = db_mod.get_db()
    yielded = await anext(gen)
    assert yielded is read_conn
    with pytest.raises(StopAsyncIteration):
        await anext(gen)
    assert read_conn.rollback_calls == 0
    assert read_conn.autocommit_calls == 0

    tx_conn = _SpyConn(autocommit_state=False)
    monkeypatch.setattr(db_mod, "pool", _FakePool(tx_conn))
    gen2 = db_mod.get_db()
    yielded2 = await anext(gen2)
    assert yielded2 is tx_conn
    with pytest.raises(StopAsyncIteration):
        await anext(gen2)
    assert tx_conn.rollback_calls == 1
    assert tx_conn.autocommit_calls == 1

    # 3) 4워커 기준 기본 커넥션 풀 상한 검증
    cfg = load_settings({})
    assert cfg.DATABASE_POOL_MIN == 2
    assert cfg.DATABASE_POOL_MAX == 15
    assert cfg.REDIS_POOL_MAX == 25


@pytest.mark.asyncio
async def test_dynamic_settings_reload_and_consume_one_time_key() -> None:
    from core.config import reload_settings, reset_settings_cache
    from core.security import consume_one_time_key
    from tests.conftest import InMemoryRawRedis

    try:
        reloaded = reload_settings(
            {
                "AI_PROVIDER": "gemini",
                "AI_MODEL": "gemini-2.5-pro",
                "AI_TIMEOUT_SECONDS": "15",
            }
        )
        assert reloaded.AI_PROVIDER == "gemini"
        assert reloaded.AI_MODEL == "gemini-2.5-pro"
        assert reloaded.AI_TIMEOUT_SECONDS == 15.0
        assert get_settings().AI_PROVIDER == "gemini"
    finally:
        reset_settings_cache()

    assert get_settings().AI_PROVIDER == "none"

    raw = InMemoryRawRedis()
    await raw.set("one_time_token:reset_password:jti1", "u-123")
    wrapper = StrictRedisWrapper(raw, breaker=CircuitBreaker(failure_threshold=2, window_seconds=5.0))
    assert await consume_one_time_key(wrapper, "one_time_token:reset_password:jti1") == "u-123"
    assert await consume_one_time_key(wrapper, "one_time_token:reset_password:jti1") is None


@pytest.mark.asyncio
async def test_sec05_no_hardcoded_admin_seed_and_bootstrap_cli(db_conn: Any, db_state: Any) -> None:
    from scripts.bootstrap_admin import bootstrap_admin

    sql_path = Path(__file__).resolve().parents[1] / "databases_v2.sql"
    sql_text = sql_path.read_text(encoding="utf-8")
    assert "admin123!" not in sql_text
    assert "00000000-0000-0000-0000-000000000001" not in sql_text

    for bad_pw in ("", "admin123!", "change_this_pw", "weakpass"):
        with pytest.raises(RuntimeError):
            await bootstrap_admin(db_conn, admin_password=bad_pw)

    db_state.users = [u for u in db_state.users if u["role"] != 2]
    created = await bootstrap_admin(
        db_conn,
        admin_id="initadmin",
        admin_email="initadmin@bssm.hs.kr",
        admin_name="초기관리자",
        admin_password="StrongAdminPass1!",
    )
    assert created["created"] is True
    new_admin = next(u for u in db_state.users if u["id"] == "initadmin")
    assert new_admin["role"] == 2 and new_admin["must_change_password"] is True

    skipped = await bootstrap_admin(db_conn, admin_password="StrongAdminPass1!")
    assert skipped["created"] is False
    assert skipped["uuid"] == created["uuid"]


@pytest.mark.asyncio
async def test_sec02_cross_year_homeroom_idor_and_inactive_assignment_fallback(
    db_conn: Any,
    db_state: Any,
) -> None:
    from core.authorization import _load_actor_from_db

    # 1) teacher_yearly_assignments 비활성화 시 teachers 구 컬럼으로 폴백하지 않고 일반교사로 강등
    db_state.teacher_yearly_assignments[0]["is_active"] = False
    demoted_actor = await _load_actor_from_db(
        db_conn,
        "11111111-1111-1111-1111-111111111111",
        jti="jti-demoted",
        iat=100.0,
        exp=9999999999,
        token="tok",
    )
    assert demoted_actor.position == "일반교사"
    assert demoted_actor.grade is None and demoted_actor.class_no is None

    # 2) 2026년 2-1 정담임 교사가 학생(101)의 2025년(year=2025, year_id=2) 2-1 학적/제출물에 교차 접근 시 차단
    db_state.teacher_yearly_assignments[0]["is_active"] = True
    active_actor = await _load_actor_from_db(
        db_conn,
        "11111111-1111-1111-1111-111111111111",
        jti="jti-active",
        iat=100.0,
        exp=9999999999,
        token="tok",
    )
    assert active_actor.position == "정담임" and active_actor.year_id == 1

    db_state.student_academic_records.append(
        {"record_id": 99, "student_id": 101, "year_id": 2, "grade": 2, "class": 1, "number": 5, "record_status": "PROMOTED"}
    )
    db_state.submissions.append(
        {
            "submission_id": 301,
            "student_id": 101,
            "item_id": 1,
            "activity_year_id": 2,
            "status_code": 1,
            "granted_score": None,
            "reviewer_id": None,
            "registered_by_uuid": None,
            "data_source": "STUDENT_SUBMISSION",
            "approval_stage": "SUBMITTED",
            "file_path": "/uploads/submissions/2025/04/old.pdf",
            "version": 1,
            "is_deleted": False,
        }
    )

    assert await authorize_student_access(active_actor, 101, db_conn, year=2026, action="read") == 101

    with pytest.raises(AppException) as e_cross_year_stu:
        await authorize_student_access(active_actor, 101, db_conn, year=2025, action="read")
    assert e_cross_year_stu.value.error_code == ErrorCode.FORBIDDEN_CLASS_ACCESS

    with pytest.raises(AppException) as e_cross_year_sub:
        await authorize_submission_review(active_actor, 301, db_conn)
    assert e_cross_year_sub.value.error_code == ErrorCode.FORBIDDEN_CLASS_ACCESS


@pytest.mark.asyncio
async def test_sec11d_production_config_and_email_guard() -> None:
    from core.config import reload_settings, reset_settings_cache
    from core.email import send_email

    with pytest.raises(RuntimeError):
        load_settings({"ENVIRONMENT": "development", "JWT_ALGORITHM": "none"})

    base_prod = {
        "ENVIRONMENT": "production",
        "JWT_SECRET_KEY": "a" * 40,
        "DATABASE_PASSWORD": "real-db-password",
        "REDIS_PASSWORD": "real-redis-password",
        "CORS_ORIGINS": "https://meister.bssm.hs.kr",
        "EMAIL_PROVIDER": "smtp",
        "SMTP_USER": "noreply@bssm.hs.kr",
        "SMTP_PASSWORD": "StrongSmtpPassword123!",
    }
    valid_cfg = load_settings(base_prod)
    assert valid_cfg.is_production is True

    with pytest.raises(RuntimeError):
        load_settings({**base_prod, "CORS_ORIGINS": "*"})

    with pytest.raises(RuntimeError):
        load_settings({**base_prod, "EMAIL_PROVIDER": "console"})

    with pytest.raises(RuntimeError):
        load_settings({**base_prod, "EMAIL_PROVIDER": "mock"})

    try:
        reload_settings({**base_prod, "EMAIL_PROVIDER": "console"}, validate=False)
        with pytest.raises(AppException) as e_mail:
            await send_email("user@bssm.hs.kr", "제목", "<p>본문</p>")
        assert e_mail.value.error_code == ErrorCode.SERVICE_UNAVAILABLE
    finally:
        reset_settings_cache()


@pytest.mark.asyncio
async def test_data02_gc_protects_soft_deleted_system_exports_and_failed_unlink(
    tmp_path: Path,
    db_conn: Any,
    db_state: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from schemas.auth import StorageGcRequest

    assert StorageGcRequest().dry_run is True

    old_mtime = datetime.now().timestamp() - 7200

    # 1) 소프트 삭제(2년 보관) 대상 제출 파일은 GC에서 보존되어야 함
    soft_deleted_rel = "submissions/2026/01/kept_soft_deleted.pdf"
    soft_deleted_file = tmp_path / soft_deleted_rel
    soft_deleted_file.parent.mkdir(parents=True, exist_ok=True)
    soft_deleted_file.write_bytes(b"%PDF-1.7\nsoft-deleted")
    os.utime(soft_deleted_file, (old_mtime, old_mtime))
    db_state.submissions.append(
        {"submission_id": 777, "student_id": 101, "file_path": f"/uploads/{soft_deleted_rel}", "is_deleted": True}
    )

    # 2) system/ 및 exports/ 디렉토리 파일은 GC 대상에서 완전 제외되어야 함
    sys_file = tmp_path / "system" / "2026" / "01" / "notice.pdf"
    sys_file.parent.mkdir(parents=True, exist_ok=True)
    sys_file.write_bytes(b"%PDF-1.7\nsys")
    os.utime(sys_file, (old_mtime, old_mtime))

    exp_file = tmp_path / "exports" / "2026" / "01" / "report.xlsx"
    exp_file.parent.mkdir(parents=True, exist_ok=True)
    exp_file.write_bytes(b"PK\x03\x04export")
    os.utime(exp_file, (old_mtime, old_mtime))

    gc_res = await find_and_clean_orphan_files(db_conn, base_upload_dir=tmp_path, max_age_seconds=3600, dry_run=False)
    assert gc_res["orphans_found"] == 0
    assert gc_res["orphans_cleaned"] == 0
    assert soft_deleted_file.exists()
    assert sys_file.exists()
    assert exp_file.exists()

    # 3) 실제 고아 파일 unlink() 실패 시 orphans_cleaned=0 및 cleaned_files=[] 반환
    orphan_file = tmp_path / "submissions" / "2026" / "01" / "locked_orphan.pdf"
    orphan_file.write_bytes(b"%PDF-1.7\nlocked")
    os.utime(orphan_file, (old_mtime, old_mtime))

    orig_unlink = Path.unlink

    def _fail_unlink(self: Path, missing_ok: bool = False) -> None:
        if self == orphan_file:
            raise OSError("permission denied")
        orig_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", _fail_unlink)

    gc_fail = await find_and_clean_orphan_files(db_conn, base_upload_dir=tmp_path, max_age_seconds=3600, dry_run=False)
    assert gc_fail["orphans_found"] == 1
    assert gc_fail["orphans_cleaned"] == 0
    assert gc_fail["cleaned_files"] == []
    assert orphan_file.exists()


def test_sec01_infra01_infra02_container_hardening() -> None:
    be_root = Path(__file__).resolve().parents[1]

    dockerignore = (be_root / ".dockerignore").read_text(encoding="utf-8")
    for pattern in (".env", ".env.*", ".git", "tests/", "docs/"):
        assert pattern in dockerignore

    dockerfile = (be_root / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY --chown=root:root . /app" in dockerfile
    assert "chown -R appuser:appgroup /app\n" not in dockerfile
    assert "chown -R appuser:appgroup /app/uploads" in dockerfile

    compose = (be_root / "docker-compose.yml").read_text(encoding="utf-8")
    assert "MYSQL_PWD" in compose
    assert "REDISCLI_AUTH" in compose
    assert "--maxmemory 512mb" in compose
    assert "--maxmemory-policy noeviction" in compose
    assert "redis://redis:6379/0" in compose
    assert "-p$${MYSQL_ROOT_PASSWORD}" not in compose
    assert '"redis-cli", "-a"' not in compose





