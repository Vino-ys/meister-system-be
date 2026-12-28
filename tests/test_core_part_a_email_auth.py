"""Core + Part A tests: homonym suffix strip, email-first signup, and pending roster activation."""

from __future__ import annotations

import uuid
from unittest.mock import AsyncMock

import httpx
import pytest

from core.database import get_db, get_redis
from core.name_utils import (
    derive_login_id_from_email,
    derive_student_placeholder_email,
    derive_student_placeholder_id,
    is_placeholder_email,
    is_placeholder_login_id,
    strip_homonym_suffix,
)
from core.security import TokenPurpose, create_purpose_token
from main import app
from routers import auth as auth_router
from schemas.auth import RegisterRequest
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
