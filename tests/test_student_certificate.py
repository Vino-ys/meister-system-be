import json
from datetime import date
from unittest.mock import AsyncMock, MagicMock

import pytest
from starlette.requests import Request

from core.authorization import Actor
from core.exceptions import AppException, ErrorCode
from routers import student_certificate as route

NAMES = ["직업기초능력", "전문기술역량", "인성/직업의식", "인문학적 소양", "외국어 능력"]


@pytest.fixture(autouse=True)
def dependencies(monkeypatch):
    monkeypatch.setattr(route, "check_rate_limit", AsyncMock())
    monkeypatch.setattr(route, "authorize_student_access", AsyncMock())
    monkeypatch.setattr(route, "record_audit_log", AsyncMock())
    monkeypatch.setattr(route, "resolve_annual_year", AsyncMock(return_value=2026))
    monkeypatch.setattr(route, "student_year_record", AsyncMock(return_value={
        "name": "현재 이름", "grade": 3, "class_no": 1, "number": 5,
    }))


def actor(role="student"):
    return Actor(uuid="user", id="user", name="사용자", role=role, role_code=0 if role == "student" else 1,
                 student_id=12 if role == "student" else None)


def request():
    return Request({"type": "http", "headers": [], "client": ("127.0.0.1", 1234)})


async def test_yearly_uses_annual_print_eligibility(monkeypatch):
    annual = {"can_print_evaluation": True, "total_score": 450,
              "areas": [{"name": name, "score": 90} for name in NAMES]}
    monkeypatch.setattr(route, "load_annual_status", AsyncMock(return_value=annual))
    result = await route.student_certificate(request(), 12, "yearly", actor(), object(), None)
    assert result.data.scores.major_tech == 90
    assert result.data.certificate_no is None and result.data.awarded_date is None
    assert result.data.birth_date is None


async def test_yearly_denies_unqualified(monkeypatch):
    monkeypatch.setattr(route, "load_annual_status", AsyncMock(return_value={"can_print_evaluation": False}))
    with pytest.raises(AppException) as error:
        await route.student_certificate(request(), 12, "yearly", actor(), object(), None)
    assert error.value.error_code == ErrorCode.FORBIDDEN


async def test_graduation_uses_award_snapshot_and_historical_scope():
    conn, cur = MagicMock(), AsyncMock()
    conn.cursor.return_value.__aenter__.return_value = cur
    cur.fetchone.return_value = {
        "serial_no": "BSSM-0001", "award_date": date(2027, 2, 10), "year": 2026,
        "assessment_json": json.dumps({"name": "수여 당시 이름", "graduation_cert_eligible": True,
            "cumulative_score": 450, "area_cumulative": [
                {"area_name": name, "total_score": 90} for name in NAMES
            ]}),
    }
    teacher = actor("teacher")
    result = await route.student_certificate(request(), 12, "graduation", teacher, conn, None)
    assert result.data.student_name == "수여 당시 이름"
    assert result.data.certificate_no == "BSSM-0001"
    assert result.data.scores.total == 450
    assert route.authorize_student_access.await_args.kwargs["year"] == 2026


async def test_missing_award_is_not_invented():
    conn, cur = MagicMock(), AsyncMock()
    conn.cursor.return_value.__aenter__.return_value = cur
    cur.fetchone.return_value = None
    with pytest.raises(AppException) as error:
        await route.student_certificate(request(), 12, "graduation", actor(), conn, None)
    assert error.value.error_code == ErrorCode.NOT_FOUND


def test_missing_or_duplicate_official_area_is_rejected():
    areas = [{"name": name, "score": 1} for name in NAMES]
    with pytest.raises(AppException):
        route.certificate_scores(areas[:-1], 4)
    with pytest.raises(AppException):
        route.certificate_scores(areas + [areas[0]], 6)


async def test_http_default_type_and_response(monkeypatch):
    import httpx
    from fastapi import FastAPI

    from core.authorization import get_current_user
    from core.database import get_db, get_redis

    app = FastAPI()
    app.include_router(route.router, prefix="/api/v2")
    app.dependency_overrides[get_current_user] = lambda: actor()
    app.dependency_overrides[get_db] = lambda: object()
    app.dependency_overrides[get_redis] = lambda: object()
    annual = {"can_print_evaluation": True, "total_score": 450,
              "areas": [{"name": name, "score": 90} for name in NAMES]}
    monkeypatch.setattr(route, "load_annual_status", AsyncMock(return_value=annual))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/api/v2/students/12/certificate")
    assert response.status_code == 200
    assert response.json()["data"]["scores"]["total"] == 450
    assert response.json()["data"]["birth_date"] is None
