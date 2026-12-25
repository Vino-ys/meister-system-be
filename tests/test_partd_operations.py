import json
import re
from io import BytesIO
from pathlib import Path
from time import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from openpyxl import Workbook, load_workbook
from pydantic import TypeAdapter, ValidationError
from pypdf import PdfReader

from core.exceptions import AppException, ErrorCode
from core.middleware import DEFAULT_MAX_BODY_BYTES, _resolve_body_limit
from main import app
from schemas.accounts import Invitation
from schemas.tasks import Task
from services import advice_provider, neis, school_exports, streams, tasks
from services.account_imports import MAX_BYTES, parse_accounts


def test_partd_contract_routes_registered_once():
    text = Path("docs/V2_API_CONTRACT.md").read_text()
    sections = re.findall(
        r"^### \[((?:GRAD-01|USER-0[1-8]|NEIS-0[1-4]|TASK-0[1-4]|STAT-0[1-3]|AI-0[1-7]))\][^\n]+\n- .*?: `([A-Z]+) (/api/v2/[^\x60]+)`",
        text,
        re.MULTILINE,
    )
    assert len(sections) == 27
    schema = app.openapi()["paths"]
    for code, verb, path in sections:
        assert verb.lower() in schema[path], code
        assert schema[path][verb.lower()]["security"], code


def book(*rows):
    stream = BytesIO()
    workbook = Workbook()
    for row in rows:
        workbook.active.append(row)
    workbook.save(stream)
    return stream.getvalue()


@pytest.mark.security
@pytest.mark.parametrize("value", ["=1+2", " +2", "@SUM(1)", "-1", "\t안녕"])
def test_untrusted_workbook(value):
    with pytest.raises(AppException):
        parse_accounts(book(["아이디", "이름", "이메일"], ["abc", value, "student@example.org"]), False)


@pytest.mark.security
@pytest.mark.parametrize("kind", ["students", "teachers"])
def test_account_upload_limits(kind):
    path = "/api/v2/admin/users/batch/" + kind
    assert MAX_BYTES < _resolve_body_limit("POST", path) <= MAX_BYTES + 65536
    assert _resolve_body_limit("POST", path + "/") == _resolve_body_limit("POST", path)
    assert _resolve_body_limit("PUT", path) == DEFAULT_MAX_BODY_BYTES
    assert _resolve_body_limit("POST", path + "/extra") == DEFAULT_MAX_BODY_BYTES
    with pytest.raises(AppException) as exc:
        parse_accounts(bytes(MAX_BYTES + 1), kind == "students")
    assert exc.value.status_code == 413 and exc.value.error_code == ErrorCode.FILE_TOO_LARGE


def test_student_identifiers_and_duplicate_seats():
    headers = ["아이디", "이름", "이메일", "학생고유번호", "학년", "반", "번호"]
    first = ["s01", "동명", "one@example.org", "001", 2.0, 2, 1]
    second = ["s02", "동명", "two@example.org", "002", 2, 2, 2]
    rows = parse_accounts(book(headers, first, second), True)
    assert [r.student_uid for r in rows] == ["001", "002"]
    for index in [0, 2, 3, 6]:
        conflict = second.copy()
        conflict[index] = first[index]
        with pytest.raises(AppException) as err:
            parse_accounts(book(headers, first, conflict), True)
        assert err.value.error_code == ErrorCode.CONFLICT


@pytest.mark.security
def test_batch_and_invitation_boundaries():
    with pytest.raises(ValidationError):
        Invitation(role="admin", count=1)
    adapter = TypeAdapter(Task)
    with pytest.raises(ValidationError):
        adapter.validate_python({"task_type": "STORAGE_GC", "payload": {"path": "untrusted"}})
    teacher = SimpleNamespace(role="teacher")
    for task, payload in [
        ("STORAGE_GC", {}),
        ("NEIS_SYNC", {"year": 2026, "grade": 1}),
        ("SCORE_RECALCULATE", {"year": 2026}),
        ("ANNUAL_PROMOTION", {"target_year": 2027, "roster_token": "test"}),
        ("EXCEL_UPLOAD", {"file_base64": "abcd"}),
    ]:
        with pytest.raises(AppException) as err:
            tasks.authorize_task(teacher, adapter.validate_python({"task_type": task, "payload": payload}))
        assert err.value.error_code == ErrorCode.FORBIDDEN
    tasks.authorize_task(
        teacher, adapter.validate_python({"task_type": "EXCEL_UPLOAD", "payload": {"preview_token": "a" * 64}})
    )


@pytest.mark.security
async def test_slot_exhaustion_and_logout(redis_wrapper):
    for i in range(4):
        await tasks.reserve(redis_wrapper, str(i))
    with pytest.raises(AppException) as err:
        await tasks.reserve(redis_wrapper, "overflow")
    assert err.value.error_code == ErrorCode.SERVICE_UNAVAILABLE
    actor = SimpleNamespace(jti="xyz", uuid="a", role="student", exp=4102444800, iat=time())
    assert await streams.alive(actor, redis_wrapper, None)
    await redis_wrapper.setex("blacklist:xyz", 60, "1")
    assert not await streams.alive(actor, redis_wrapper, None)


@pytest.mark.security
async def test_auth_before_multipart_and_sse(redis_wrapper, monkeypatch):
    from core.database import get_redis

    monkeypatch.setitem(app.dependency_overrides, get_redis, lambda: redis_wrapper)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        for path in ("students", "teachers"):
            response = await client.post(
                "/api/v2/admin/users/batch/" + path, content=b"invalid", headers={"Content-Type": "multipart/form-data"}
            )
            assert response.status_code == 401
        assert (await client.get("/api/v2/notifications/stream")).status_code == 401


@pytest.mark.security
def test_stats_export_grade_separation_and_safe_cells():
    students = [
        {"grade": grade, "cert_status": "달성", "areas": [{"name": "=formula", "status": "달성"}]}
        for grade in [1, 1, 2]
    ]
    rows = list(school_exports.stats_rows(2026, students))
    assert [r[2] for r in rows[1:]] == [2, 1]
    content = school_exports.render(rows, "xlsx")
    assert load_workbook(BytesIO(content)).active["G2"].value == "'=formula"
    assert "'=formula" in school_exports.render(rows, "csv").decode("utf-8-sig")
    assert school_exports.render(rows, "pdf").startswith(b"%PDF")


@pytest.mark.security
def test_stats_pdf_korean_text_and_page_boundary():
    label = "직업기초능력 (실습) > Tj ET"
    rows = [[2026, 1, 10, 8, 1, 1, f"{label} {i}", 80.0] for i in range(25)]
    document = PdfReader(BytesIO(school_exports.render(iter(rows), "pdf")), strict=True)
    first, second = document.pages
    assert first.mediabox.width == 842 and first.mediabox.height == 595
    assert first.extract_text().count(label) == 24
    assert f"{label} 24" in second.extract_text()
    assert "80.0" in second.extract_text()


@pytest.mark.security
@pytest.mark.parametrize("provider", ["openai", "gemini"])
async def test_advice_allowlist_and_fallback(monkeypatch, provider, redis_wrapper):
    config = SimpleNamespace(
        AI_PROVIDER=provider, AI_MODEL="test-model", OPENAI_API_KEY="test", GEMINI_API_KEY="test", AI_TIMEOUT_SECONDS=1
    )
    monkeypatch.setattr(advice_provider, "get_settings", lambda: config)

    async def request(method, url, **kw):
        assert method == "POST" and url.startswith("https://" + kw["allowed_hosts"][0] + "/")
        assert "secret@example.org" not in json.dumps(kw["json"])
        return httpx.Response(
            200,
            request=httpx.Request(method, url),
            json={
                "choices": [{"message": {"content": "안내"}}],
                "candidates": [{"content": {"parts": [{"text": "안내"}]}}],
            },
        )

    monkeypatch.setattr(advice_provider, "safe_http_request", request)
    focus = advice_provider.topics("봉사 secret@example.org")
    result = await advice_provider.advise({"reply": "답변"}, "reply", "상담", focus, redis=redis_wrapper, uid="test")
    assert not result["fallback_used"] and "안내" in result["reply"]
    monkeypatch.setattr(advice_provider, "safe_http_request", AsyncMock(side_effect=TimeoutError))
    result = await advice_provider.advise({"reply": "답변"}, "reply", "상담", focus, redis=redis_wrapper, uid="test")
    assert result["fallback_used"] and result["reply"] == "답변"


async def test_neis_missing_configuration(monkeypatch, tmp_path):
    monkeypatch.setattr(neis, "get_settings", lambda: SimpleNamespace(NEIS_API_KEY=""))
    monkeypatch.setattr(neis, "INBOX", tmp_path)
    with pytest.raises(AppException) as err:
        await neis.school_info()
    assert err.value.error_code == ErrorCode.SERVICE_UNAVAILABLE
    with pytest.raises(AppException) as missing:
        neis.roster(2026)
    assert missing.value.status_code == 503
    data = book(["아이디", "이름", "이메일"])
    (tmp_path / "2026.xlsx").write_bytes(data)
    assert neis.roster(2026) == data
    (tmp_path / "2025.xlsx").symlink_to(tmp_path / "2026.xlsx")
    with pytest.raises(AppException) as linked:
        neis.roster(2025)
    assert linked.value.status_code == 503


@pytest.mark.security
async def test_role_isolation_and_fail_closed(monkeypatch, db_conn, redis_wrapper, raw_redis):
    from core.database import get_redis
    from core.security import create_access_token
    from services import volunteer_db

    async def session():
        yield db_conn

    monkeypatch.setattr(volunteer_db, "get_db", session)
    monkeypatch.setitem(app.dependency_overrides, get_redis, lambda: redis_wrapper)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:

        def login(login_id):
            user = next(u for u in db_conn.state.users if u["id"] == login_id)
            client.headers["Authorization"] = "Bearer " + create_access_token(user["uuid"])
            return user

        login("student21")
        assert (await client.get("/api/v2/admin/users")).status_code == 403
        assert (await client.post("/api/v2/ai/teacher/review-draft", json={"submission_id": 1})).status_code == 403
        login("homeroom21")
        assert (await client.get("/api/v2/admin/overview")).status_code == 403
        admin = login("admin01")
        assert (await client.post("/api/v2/ai/teacher/review-draft", json={"submission_id": 1})).status_code == 403
        result = await client.post("/api/v2/admin/recalculate", json={"year": 2026, "granted_score": 90})
        assert result.status_code == 400
        admin["must_change_password"] = True
        assert (await client.get("/api/v2/admin/users")).status_code == 403
        admin["must_change_password"] = False
        raw_redis.fail_with = TimeoutError()
        assert (await client.get("/api/v2/admin/users")).status_code == 503


@pytest.mark.security
async def test_stream_lease_and_revocation(redis_wrapper):
    actor = SimpleNamespace(uuid="viewer", role="student", jti="test", iat=42, exp=4102444800)
    for i in range(4):
        await redis_wrapper.setex(f"partd:sse:viewer:{i}", 600, "busy")
    response = streams.LimitedStream(iter(()), actor, redis_wrapper)
    with pytest.raises(AppException) as error:
        await response({}, AsyncMock(), AsyncMock())
    assert error.value.error_code == ErrorCode.RATE_LIMIT_EXCEEDED
    await redis_wrapper.setex("session_last_active:test", 60, str(time()))
    for timestamp in ("bad", "NaN", "42"):
        await redis_wrapper.setex("user_token_revoked_at:viewer", 60, timestamp)
        assert not await streams.alive(actor, redis_wrapper, None)
    await redis_wrapper.setex("token_exempt:test", 60, "42")
    assert await streams.alive(actor, redis_wrapper, None)


@pytest.mark.security
def test_log_arguments_exclude_credentials_and_search_terms():
    import logging

    from services.operation_logs import OperationLogFilter

    for path in (
        httpx.URL("https://open.neis.go.kr/hub/classInfo?KEY=sensitive"),
        "/api/v2/admin/users/invitations/sensitive",
        "/api/v2/admin/users?search=sensitive",
        "/api/v2/notifications/stream?ticket=sensitive",
        "/api/v2/uploads/exports/r.csv?ticket=sensitive",
    ):
        record = logging.LogRecord("uvicorn.access", 20, "", 0, "%s %s %d", ("GET", path, 200), None)
        assert OperationLogFilter().filter(record)
        assert "sensitive" not in record.getMessage()
        assert record.getMessage().endswith(" 200")


@pytest.mark.security
async def test_no_export_left_on_ticket_failure(monkeypatch, tmp_path):
    from core import storage

    monkeypatch.setattr(storage, "get_settings", lambda: SimpleNamespace(UPLOAD_ROOT=str(tmp_path)))
    monkeypatch.setattr(
        school_exports, "create_download_ticket", AsyncMock(side_effect=AppException(ErrorCode.SERVICE_UNAVAILABLE))
    )
    from contextlib import nullcontext

    monkeypatch.setattr(school_exports, "operation", lambda *args: nullcontext())
    for fmt in ("csv", "xlsx"):
        with pytest.raises(AppException) as err:
            await school_exports.export(
                SimpleNamespace(uuid="u", id="admin", role="admin"), None, 2026, None, [], fmt, ip="127.0.0.1"
            )
        assert err.value.error_code == ErrorCode.SERVICE_UNAVAILABLE
    assert not any(p.is_file() for p in tmp_path.rglob("*"))


@pytest.mark.security
@pytest.mark.parametrize(
    "task_type,payload", [("SCORE_RECALCULATE", {"year": 2026, "fix_anomalies": "yes"}), ("STORAGE_GC", {"dry_run": 0})]
)
def test_task_rejects_implicit_destructive_flags(task_type, payload):
    with pytest.raises(ValidationError):
        TypeAdapter(Task).validate_python({"task_type": task_type, "payload": payload})


async def test_duplicate_evidence_independent_of_link_or_file():
    from schemas.advice import AnomalyAudit
    from services.anomalies import audit

    sub = {
        "submission_id": 1,
        "student_name": "a",
        "item_name": "b",
        "reviewer_name": None,
        "status_code": 1,
        "file_copies": 1,
        "link_copies": 2,
    }
    cur = AsyncMock()
    cur.fetchall.side_effect = [[sub], []]
    result = await audit(cur, 1, AnomalyAudit(year=2026))
    assert result["anomalies"][0]["type"] == "DUPLICATE_EVIDENCE"
