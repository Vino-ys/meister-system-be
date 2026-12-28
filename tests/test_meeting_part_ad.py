"""Meeting Sprint Part A/D tests: homonym strip, email-first signup, single user create, AI report upgrade."""

from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from pydantic import ValidationError

from core.database import get_db, get_redis
from core.exceptions import AppException, ErrorCode
from core.name_utils import (
    derive_login_id_from_email,
    derive_student_placeholder_email,
    derive_student_placeholder_id,
    is_placeholder_email,
    is_placeholder_login_id,
    strip_homonym_suffix,
)
from core.security import TokenPurpose, create_access_token, create_purpose_token
from main import app
from routers import auth as auth_router
from schemas.accounts import CreatedStudent, CreatedTeacher, StudentCreate, TeacherCreate
from schemas.auth import RegisterRequest
from services import accounts as account_service
from services import advice, advice_provider
from services.account_imports import INVITE_ONLY_MARKER


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("홍길동(1)", "홍길동"),
        ("김철수 (2)", "김철수"),
        ("박영희(12)", "박영희"),
        ("이순신", "이순신"),
        ("  최민수 (3)  ", "최민수"),
    ],
)
def test_strip_homonym_suffix(raw, expected):
    assert strip_homonym_suffix(raw) == expected


def test_placeholder_and_email_id_helpers():
    assert derive_login_id_from_email("Hong.Gil-Dong+1@bssm.hs.kr") == "Hong.Gil-Dong_1"
    assert derive_login_id_from_email("a@bssm.hs.kr") == "a_0"
    assert derive_student_placeholder_id("202600001") == "pre_202600001"
    assert is_placeholder_login_id("pre_202600001") is True
    assert is_placeholder_login_id("stu2107") is False
    email = derive_student_placeholder_email("202600001")
    assert email == "pending-202600001@pending.local"
    assert is_placeholder_email(email) is True
    assert is_placeholder_email("s@bssm.hs.kr") is False


def test_student_and_teacher_create_schemas():
    stu = StudentCreate(
        name="홍길동(1)",
        student_uid="202600123",
        grade=1,
        class_no=2,
        number=3,
        target_year=2026,
        email="",
        id="  ",
    )
    assert stu.name == "홍길동"
    assert stu.email is None and stu.id is None

    tch = TeacherCreate(name="김선생(2)", email="Teacher.Kim@BSSM.HS.KR", position="정담임", grade=1, class_no=2)
    assert tch.name == "김선생"
    assert tch.email == "teacher.kim@bssm.hs.kr"

    with pytest.raises(ValidationError):
        TeacherCreate(name="김선생", email="t@bssm.hs.kr", position="정담임", grade=1)
    with pytest.raises(ValidationError):
        TeacherCreate(name="김선생", email="t@bssm.hs.kr", position="일반교사", grade=1)
    with pytest.raises(ValidationError):
        TeacherCreate(name="김선생", email="t@bssm.hs.kr", grade=1, class_no=2)


def test_register_request_allows_omitted_or_blank_id():
    base = {
        "password": "StrongPassword!1",
        "name": "홍길동(1)",
        "email": "hong@bssm.hs.kr",
        "register_token": "tok",
        "terms_agreed": True,
        "terms_version": "2026-01-01",
        "privacy_agreed": True,
        "privacy_version": "2026-01-01",
    }
    assert RegisterRequest(**base).id is None
    assert RegisterRequest(**base, id="   ").id is None
    assert RegisterRequest(**base, id="hong01").id == "hong01"


class _ScriptedCursor:
    def __init__(self, responses: list):
        self._responses = list(responses)
        self.executed: list[tuple[str, tuple]] = []
        self.rowcount = 1
        self.lastrowid = 42

    async def execute(self, sql: str, params=()):
        self.executed.append((sql, tuple(params)))

    async def fetchone(self):
        return self._responses.pop(0) if self._responses else None

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return False


class _ScriptedConn:
    def __init__(self, cur: _ScriptedCursor):
        self._cur = cur
        self.committed = False
        self.rolled_back = False

    def cursor(self, **_kwargs):
        return self._cur

    async def autocommit(self, _flag: bool):
        return None

    async def commit(self):
        self.committed = True

    async def rollback(self):
        self.rolled_back = True


async def test_email_first_freshman_placeholder_activation_and_homonym_strip(monkeypatch, redis_wrapper):
    audit = AsyncMock()
    monkeypatch.setattr(auth_router, "record_audit_log", audit)
    monkeypatch.setitem(app.dependency_overrides, get_redis, lambda: redis_wrapper)

    email = "freshman.hong@bssm.hs.kr"
    jti = str(uuid.uuid4())
    await redis_wrapper.setex(f"one_time_token:{TokenPurpose.REGISTER.value}:{jti}", 600, email)
    reg_token = create_purpose_token(email, TokenPurpose.REGISTER, jti=jti, extra_claims={"email": email})
    existing_uuid = str(uuid.uuid4())

    cur = _ScriptedCursor(
        [
            {
                "roster_pk": 15,
                "uuid": existing_uuid,
                "name": "홍길동(1)",
                "email": "pending-202600001@pending.local",
                "existing_id": "pre_202600001",
                "user_password": INVITE_ONLY_MARKER,
                "user_deleted": 0,
            },
            None,  # email not taken by another user
            {"uuid": "taken"},  # derived base id collision
            None,  # suffixed derived id available
        ]
    )
    conn = _ScriptedConn(cur)
    monkeypatch.setitem(app.dependency_overrides, get_db, lambda: conn)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        res = await client.post(
            "/api/v2/auth/register",
            json={
                "password": "StrongPassword!1",
                "name": "홍길동(2)",
                "email": email,
                "register_token": reg_token,
                "terms_agreed": True,
                "terms_version": "2026-01-01",
                "privacy_agreed": True,
                "privacy_version": "2026-01-01",
                "student_number": "1101",
                "roster_role": "student",
            },
        )
    assert res.status_code == 201
    data = res.json()["data"]
    assert data["uuid"] == existing_uuid
    assert data["email"] == email
    assert data["id"].startswith("freshman.hong_")
    assert conn.committed is True
    assert any("UPDATE users" in sql and "email = %s" in sql for sql, _ in cur.executed)
    assert any("UPDATE students SET email = %s" in sql for sql, _ in cur.executed)
    # Query normalized homonym name
    roster_select_params = cur.executed[0][1]
    assert roster_select_params[2] == "홍길동"


async def test_email_first_invitation_register_derives_id(monkeypatch, redis_wrapper):
    audit = AsyncMock()
    monkeypatch.setattr(auth_router, "record_audit_log", audit)
    monkeypatch.setitem(app.dependency_overrides, get_redis, lambda: redis_wrapper)

    email = "newbie@bssm.hs.kr"
    jti = str(uuid.uuid4())
    await redis_wrapper.setex(f"one_time_token:{TokenPurpose.REGISTER.value}:{jti}", 600, email)
    reg_token = create_purpose_token(email, TokenPurpose.REGISTER, jti=jti, extra_claims={"email": email})

    cur = _ScriptedCursor(
        [
            {
                "invitation_id": 1,
                "code": "INV-EMAIL-FIRST",
                "role": 0,
                "target_year": 2026,
                "max_uses": 1,
                "used_count": 0,
                "is_used": False,
                "expires_at": None,
                "revoked_at": None,
                "is_expired": False,
            },
            None,  # email dup check
            None,  # derived id check -> free
            {"year_id": 10},  # student year_id lookup
        ]
    )
    conn = _ScriptedConn(cur)
    monkeypatch.setitem(app.dependency_overrides, get_db, lambda: conn)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        res = await client.post(
            "/api/v2/auth/register",
            json={
                "invitation_code": "INV-EMAIL-FIRST",
                "password": "StrongPassword!1",
                "name": "신입생",
                "email": email,
                "register_token": reg_token,
                "terms_agreed": True,
                "terms_version": "2026-01-01",
                "privacy_agreed": True,
                "privacy_version": "2026-01-01",
            },
        )
    assert res.status_code == 201
    assert res.json()["data"]["id"] == "newbie"
    assert conn.committed is True


async def test_create_student_and_teacher_services(monkeypatch):
    actor = SimpleNamespace(uuid=str(uuid.uuid4()), id="admin01", name="관리자", role="admin")

    stu_cur = _ScriptedCursor(
        [
            {"year_id": 10, "year": 2026, "status": "ACTIVE"},  # school_year
            None,  # uid unique
            None,  # seat unique
            None,  # login id unique
            None,  # users.email unique
            None,  # students.email unique
        ]
    )

    @asynccontextmanager
    async def fake_stu_op(*_args, **_kwargs):
        yield object(), stu_cur

    monkeypatch.setattr(account_service, "operation", fake_stu_op)
    stu_body = StudentCreate(
        name="홍길동(1)",
        student_uid="202600009",
        grade=1,
        class_no=2,
        number=3,
        target_year=2026,
    )
    created_stu = CreatedStudent.model_validate(await account_service.create_student(actor, "127.0.0.1", stu_body))
    assert created_stu.name == "홍길동"
    assert created_stu.id == "pre_202600009"
    assert created_stu.email == "pending-202600009@pending.local"
    assert created_stu.must_change_password is True
    # INVITE_ONLY_MARKER used when initial_password omitted
    insert_user_params = next(p for sql, p in stu_cur.executed if "INSERT INTO users" in sql)
    assert insert_user_params[3] == INVITE_ONLY_MARKER

    # Create teacher with initial password & homeroom assignment
    tch_cur = _ScriptedCursor(
        [
            {"year_id": 10, "year": 2026, "status": "ACTIVE"},  # target year
            None,  # id unique
            None,  # users.email unique
            None,  # teachers.email unique
        ]
    )

    @asynccontextmanager
    async def fake_tch_op(*_args, **_kwargs):
        yield object(), tch_cur

    monkeypatch.setattr(account_service, "operation", fake_tch_op)
    tch_body = TeacherCreate(
        name="이교사(1)",
        email="lee.t@bssm.hs.kr",
        position="정담임",
        grade=1,
        class_no=2,
        initial_password="StrongPassword!1",
    )
    created_tch = CreatedTeacher.model_validate(await account_service.create_teacher(actor, "127.0.0.1", tch_body))
    assert created_tch.name == "이교사"
    assert created_tch.id == "lee.t"
    assert created_tch.position == "정담임"
    assert created_tch.year == 2026
    tch_user_params = next(p for sql, p in tch_cur.executed if "INSERT INTO users" in sql)
    assert tch_user_params[3] != INVITE_ONLY_MARKER and tch_user_params[3].startswith("$2")
    assert any("SET is_active=FALSE" in sql for sql, _ in tch_cur.executed)
    assert any("INSERT INTO teacher_yearly_assignments" in sql for sql, _ in tch_cur.executed)


async def test_create_student_rejects_duplicate_uid(monkeypatch):
    actor = SimpleNamespace(uuid=str(uuid.uuid4()), id="admin01", name="관리자", role="admin")
    cur = _ScriptedCursor(
        [
            {"year_id": 10, "year": 2026, "status": "ACTIVE"},
            {"student_id": 99},  # duplicate student_uid
        ]
    )

    @asynccontextmanager
    async def fake_op(*_args, **_kwargs):
        yield object(), cur

    monkeypatch.setattr(account_service, "operation", fake_op)
    with pytest.raises(AppException) as err:
        await account_service.create_student(
            actor,
            "127.0.0.1",
            StudentCreate(name="중복", student_uid="202600009", grade=1, class_no=1, number=1, target_year=2026),
        )
    assert err.value.error_code == ErrorCode.CONFLICT


@pytest.mark.security
async def test_create_student_and_teacher_endpoints_require_admin(monkeypatch, db_conn, redis_wrapper):
    from services import volunteer_db

    async def session():
        yield db_conn

    monkeypatch.setattr(volunteer_db, "get_db", session)
    monkeypatch.setitem(app.dependency_overrides, get_redis, lambda: redis_wrapper)

    stu_payload = {
        "name": "홍길동",
        "student_uid": "202600099",
        "grade": 1,
        "class_no": 1,
        "number": 1,
        "target_year": 2026,
    }
    tch_payload = {"name": "김교사", "email": "k@bssm.hs.kr"}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        assert (await client.post("/api/v2/admin/users/students", json=stu_payload)).status_code == 401
        assert (await client.post("/api/v2/admin/users/teachers", json=tch_payload)).status_code == 401

        for login_id in ("student21", "homeroom21"):
            user = next(u for u in db_conn.state.users if u["id"] == login_id)
            hdr = {"Authorization": f"Bearer {create_access_token(user['uuid'])}"}
            assert (await client.post("/api/v2/admin/users/students", json=stu_payload, headers=hdr)).status_code == 403
            assert (await client.post("/api/v2/admin/users/teachers", json=tch_payload, headers=hdr)).status_code == 403


async def test_ai_provider_defaults_openai_model_and_markdown_guards(monkeypatch, redis_wrapper):
    cfg = SimpleNamespace(
        AI_PROVIDER="openai",
        AI_MODEL="",
        OPENAI_API_KEY="sk-test",
        GEMINI_API_KEY="",
        AI_TIMEOUT_SECONDS=5,
    )
    monkeypatch.setattr(advice_provider, "get_settings", lambda: cfg)
    captured = {}
    long_md = "## 핵심 요약\n- " + ("우수 달성 " * 250)  # > 1500 chars, <= 4000 chars

    async def ok_request(method, url, **kw):
        captured["model"] = kw["json"]["model"]
        captured["max_completion_tokens"] = kw["json"]["max_completion_tokens"]
        return httpx.Response(
            200,
            request=httpx.Request(method, url),
            json={"choices": [{"message": {"content": long_md}}]},
        )

    monkeypatch.setattr(advice_provider, "safe_http_request", ok_request)
    res = await advice_provider.generate("학교 인증 개선 제안", {"total": 100}, redis=redis_wrapper, uid="u1")
    assert captured == {"model": "gpt-4o-mini", "max_completion_tokens": 1024}
    assert res is not None and res[0] == "LLM_OPENAI" and len(res[1]) > 1500

    # Reject raw HTML and raw URLs
    for unsafe in ("<script>alert(1)</script>", "<iframe src=x></iframe>", "자세한 내용 https://example.com"):
        async def bad_request(method, url, *, _text=unsafe, **_kw):
            return httpx.Response(
                200,
                request=httpx.Request(method, url),
                json={"choices": [{"message": {"content": _text}}]},
            )

        monkeypatch.setattr(advice_provider, "safe_http_request", bad_request)
        assert await advice_provider.generate("요약", {}, redis=redis_wrapper, uid="u2") is None


async def test_advice_report_and_dynamic_volunteer_goal():
    cur = _ScriptedCursor([{"graduation_goal_hours": 60.0}])
    assert await advice.volunteer_goal(cur, 10) == 60.0
    cur_empty = _ScriptedCursor([None])
    assert await advice.volunteer_goal(cur_empty, 10) == 85.0

    reply = advice.student_reply(
        {"demerit_total": 0, "areas": [{"name": "인성", "score": 10, "grade": "B"}], "pending_count": 1},
        hours=20.0,
        focus=["봉사"],
        goal_hours=60.0,
    )
    assert "목표 60시간까지 40시간" in reply

    md = advice.report(
        {
            "year": 2026,
            "total_students": 100,
            "certifiable_count": 70,
            "reviewing_count": 10,
            "unmet_count": 20,
            "area_stats": [
                {"area_name": "외국어", "pass_rate": 45.0},
                {"area_name": "전문기술", "pass_rate": 85.0},
                {"area_name": "인성", "pass_rate": 60.0},
            ],
        },
        grade=2,
        goal_hours=60.0,
        at_risk_count=5,
    )
    assert "| 전체 학생 | 인증 달성 | 심사 중 | 미달성 | 달성률 |" in md
    assert "| 외국어 | 45.0% | 집중 지도 |" in md
    assert "## 미달 영역 Top" in md
    assert "## 위험군 및 지도 포인트" in md
    assert "목표 60시간의 30%=18시간 미만" in md
    assert "## 실행 제안" in md


def test_generate_initial_password_complexity():
    from core.security import generate_initial_password, validate_password_complexity

    seen = set()
    for _ in range(30):
        pw = generate_initial_password(12)
        assert len(pw) == 12
        assert validate_password_complexity(pw)
        assert not any(ch in pw for ch in "0O1lI")
        seen.add(pw)
    assert len(seen) == 30


async def test_email_only_teacher_and_student_batch_import_issue_credentials(monkeypatch):
    from io import BytesIO

    from openpyxl import Workbook

    from core.security import verify_password_sync
    from schemas.accounts import Imported, StudentsImported
    from services import account_imports

    def make_xlsx(*rows):
        wb = Workbook()
        for r in rows:
            wb.active.append(r)
        buf = BytesIO()
        wb.save(buf)
        return buf.getvalue()

    actor = SimpleNamespace(uuid=str(uuid.uuid4()), id="admin01", role="admin", token="tok")
    monkeypatch.setattr(account_imports, "authenticate_bearer_token", AsyncMock(return_value=actor))
    monkeypatch.setattr(account_imports, "require_admin", AsyncMock(return_value=None))
    monkeypatch.setattr(account_imports, "school_year", AsyncMock(return_value={"year_id": 10, "year": 2026}))

    # 1) Email-only teacher batch (no 아이디 column)
    t_cur = _ScriptedCursor([None, None])  # id unique checks
    t_cur.executemany = AsyncMock()
    t_op_details = {}

    @asynccontextmanager
    async def fake_t_op(_actor, _ip, _action, _kind, _year, details=None):
        if details:
            t_op_details.update(details)
        yield object(), t_cur

    monkeypatch.setattr(account_imports, "operation", fake_t_op)
    teacher_xlsx = make_xlsx(
        ["이메일", "이름"],
        ["kim@bssm.hs.kr", "김교사(1)"],
        ["park@bssm.hs.kr", "박교사"],
    )
    t_res = Imported.model_validate(
        await account_imports.import_accounts(actor, "127.0.0.1", teacher_xlsx, redis=None, request=None)
    )
    assert t_res.created_count == 2
    assert len(t_res.issued_credentials) == 2
    assert t_res.issued_credentials[0].name == "김교사"
    assert t_res.issued_credentials[0].id == "kim"
    assert t_res.issued_credentials[0].email == "kim@bssm.hs.kr"
    assert len(t_res.issued_credentials[0].initial_password) == 12
    # Plaintext password never present in audit details or inserted SQL params
    assert t_res.issued_credentials[0].initial_password not in str(t_op_details)
    insert_users_args = t_cur.executemany.await_args_list[0].args[1]
    assert verify_password_sync(t_res.issued_credentials[0].initial_password, insert_users_args[0][3])

    # 2) Email-only student batch (no 아이디 column) issues credentials; 15-col placeholder keeps INVITE_ONLY_MARKER
    class _StudentCur(_ScriptedCursor):
        async def fetchall(self):
            return []

    s_cur = _StudentCur([None, None, None, None])  # id checks + place_student checks

    @asynccontextmanager
    async def fake_s_op(*_args, **_kwargs):
        yield object(), s_cur

    monkeypatch.setattr(account_imports, "operation", fake_s_op)
    student_xlsx = make_xlsx(
        ["이메일", "이름", "학생고유번호", "학년", "반", "번호"],
        ["stu1@bssm.hs.kr", "홍길동", "202600111", 1, 1, 1],
    )
    s_res = StudentsImported.model_validate(
        await account_imports.import_accounts(actor, "127.0.0.1", student_xlsx, year=2026, redis=None, request=None)
    )
    assert s_res.created_count == 1
    assert len(s_res.issued_credentials) == 1
    assert s_res.issued_credentials[0].id == "stu1"
    assert s_res.issued_credentials[0].student_uid == "202600111"
    stu_pw_hash = next(p for sql, p in s_cur.executed if "INSERT INTO users" in sql)[3]
    assert verify_password_sync(s_res.issued_credentials[0].initial_password, stu_pw_hash)

    # Portfolio without real email keeps INVITE_ONLY_MARKER and empty issued_credentials
    p_cur = _StudentCur([None, None, None, None])

    @asynccontextmanager
    async def fake_p_op(*_args, **_kwargs):
        yield object(), p_cur

    monkeypatch.setattr(account_imports, "operation", fake_p_op)
    portfolio_xlsx = make_xlsx(
        ["학생개인번호", "학과", "학년", "반", "번호", "이름"],
        ["202600222", "공통과정", 1, 1, 2, "신입생"],
    )
    p_res = StudentsImported.model_validate(
        await account_imports.import_accounts(actor, "127.0.0.1", portfolio_xlsx, year=2026, redis=None, request=None)
    )
    assert p_res.created_count == 1
    assert p_res.issued_credentials == []
    p_pw = next(p for sql, p in p_cur.executed if "INSERT INTO users" in sql)[3]
    assert p_pw == INVITE_ONLY_MARKER


async def test_single_create_student_and_teacher_auto_issue_password(monkeypatch):
    from core.security import verify_password_sync

    actor = SimpleNamespace(uuid=str(uuid.uuid4()), id="admin01", name="관리자", role="admin")
    audit_details = {}

    stu_cur = _ScriptedCursor(
        [
            {"year_id": 10, "year": 2026, "status": "ACTIVE"},
            None,
            None,
            None,
            None,
            None,
        ]
    )

    @asynccontextmanager
    async def fake_stu_op(_actor, _ip, _action, _kind, _target, details=None):
        if details:
            audit_details.update(details)
        yield object(), stu_cur

    monkeypatch.setattr(account_service, "operation", fake_stu_op)
    stu = CreatedStudent.model_validate(
        await account_service.create_student(
            actor,
            "127.0.0.1",
            StudentCreate(
                name="김신입",
                student_uid="202600333",
                grade=1,
                class_no=1,
                number=3,
                target_year=2026,
                email="kim.new@bssm.hs.kr",
            ),
        )
    )
    assert stu.initial_password is not None and len(stu.initial_password) == 12
    assert stu.must_change_password is True
    assert stu.initial_password not in str(audit_details)
    stu_hash = next(p for sql, p in stu_cur.executed if "INSERT INTO users" in sql)[3]
    assert verify_password_sync(stu.initial_password, stu_hash)

    tch_audit = {}
    tch_cur = _ScriptedCursor([None, None, None])

    @asynccontextmanager
    async def fake_tch_op(_actor, _ip, _action, _kind, _target, details=None):
        if details:
            tch_audit.update(details)
        yield object(), tch_cur

    monkeypatch.setattr(account_service, "operation", fake_tch_op)
    tch = CreatedTeacher.model_validate(
        await account_service.create_teacher(
            actor,
            "127.0.0.1",
            TeacherCreate(name="최선생", email="choi@bssm.hs.kr"),
        )
    )
    assert tch.initial_password is not None and len(tch.initial_password) == 12
    assert tch.must_change_password is True
    assert tch.initial_password not in str(tch_audit)
    tch_hash = next(p for sql, p in tch_cur.executed if "INSERT INTO users" in sql)[3]
    assert verify_password_sync(tch.initial_password, tch_hash)

