"""Part B 검토 의견 1~7번(Core/Part A 소관) 회귀 테스트."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import pytest_asyncio

import routers.system as system_mod
from core.config import get_settings
from core.database import get_db, get_redis
from core.exceptions import AppException, ErrorCode
from main import app
from services.calculator import (
    calculate_area_grade,
    calculate_cumulative_certification,
)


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


def test_item1_cert_policy_sql_default_is_b() -> None:
    """항목 1: certification_policies.required_min_area_grade 기본값이 B인지 검증."""
    sql_text = Path("databases_v2.sql").read_text(encoding="utf-8")
    assert "required_min_area_grade VARCHAR(10)  NOT NULL DEFAULT 'B'" in sql_text

    mig_text = Path("alembic/versions/0002_cert_policy_default_b.py").read_text(encoding="utf-8")
    assert "DEFAULT 'B'" in mig_text


def test_item2_and_item3_thresholds_and_rules_and_strict_compatibility() -> None:
    """항목 2·3: 비율+절대점수 AND 규칙, strict_thresholds=False 하위 호환, strict_thresholds=True fail-closed."""
    # 백분율 90% 이상이어도 절대점수 하한(s_min_score=95) 미달이면 A/B로 강등
    assert calculate_area_grade(90, 100, {"s_threshold_pct": 90, "s_min_score": 95}) == "A"
    assert calculate_area_grade(95, 100, {"s_threshold_pct": 90, "s_min_score": 95}) == "S"
    # 절대점수는 충족해도 백분율 미달이면 강등
    assert calculate_area_grade(85, 100, {"s_threshold_pct": 90, "s_min_score": 80}) == "A"

    # strict_thresholds=False (기본값): 급간 미전달 시 기존 90/80/70 폴백 유지 (Part D 호환)
    assert calculate_area_grade(90, 100) == "S"
    assert calculate_area_grade(80, 100) == "A"
    assert calculate_area_grade(70, 100) == "B"

    # strict_thresholds=True: 급간 누락 시 409 CONFLICT fail-closed
    with pytest.raises(AppException) as exc_missing:
        calculate_area_grade(90, 100, None, strict_thresholds=True)
    assert exc_missing.value.error_code == ErrorCode.CONFLICT

    # 두 모드 모두 역전 급간은 409 CONFLICT 차단
    with pytest.raises(AppException) as exc_rev:
        calculate_area_grade(90, 100, {"s_threshold_pct": 70, "a_threshold_pct": 80, "b_threshold_pct": 60})
    assert exc_rev.value.error_code == ErrorCode.CONFLICT


def test_item4_cumulative_cross_year_id_normalization_and_grade0_threshold() -> None:
    """항목 4: 학년도별 다른 area_id/item_id/group_id 정규화 및 grade=0 누적 공통 급간 적용 검증."""
    # 기준 학년도(3학년 졸업 시점) 영역/그룹/급간
    areas = [{"area_id": 301, "name": "전문기술역량", "max_score": 270}]
    item_groups = {
        3001: {"name": "자격증통합그룹", "max_score": 100, "aggregation_type": "SUM_CAP"},
    }
    # 1·2·3학년 서로 다른 area_id(101,201,301), item_id(11,21,31), group_id(1001,2001,3001) 제출물
    submissions = [
        {
            "area_id": 101,
            "area_name": "전문기술역량",
            "item_id": 11,
            "item_name": "정보처리기능사",
            "group_id": 1001,
            "group_name": "자격증통합그룹",
            "activity_year_id": 1,
            "status_code": 3,
            "granted_score": 60,
            "max_score_per_grade": 60,
            "item_max_score": 100,
        },
        {
            "area_id": 201,
            "area_name": "전문기술역량",
            "item_id": 21,
            "item_name": "정보처리기능사",
            "group_id": 2001,
            "group_name": "자격증통합그룹",
            "activity_year_id": 2,
            "status_code": 3,
            "granted_score": 60,
            "max_score_per_grade": 60,
            "item_max_score": 100,
        },
        {
            "area_id": 301,
            "area_name": "전문기술역량",
            "item_id": 31,
            "item_name": "정보처리산업기사",
            "group_id": 3001,
            "group_name": "자격증통합그룹",
            "activity_year_id": 3,
            "status_code": 3,
            "granted_score": 80,
            "item_max_score": 80,
        },
    ]
    # (area_id, grade) 맵에서 grade=0 공통 급간이 1~3학년 급간보다 우선 선택되어야 함 (S>=50% 검증용)
    thresholds = {
        (301, 3): {"grade": 3, "s_threshold_pct": 95, "a_threshold_pct": 85, "b_threshold_pct": 75},
        (301, 0): {"grade": 0, "s_threshold_pct": 35, "a_threshold_pct": 30, "b_threshold_pct": 25},
    }
    res = calculate_cumulative_certification(
        areas,
        submissions,
        [],
        [],
        thresholds_by_area=thresholds,
        item_groups=item_groups,
    )
    # 정보처리기능사 2개년(60+60)은 item_max_score=100 캡, 산업기사(80) 합산 후 group max_score=100 캡
    assert res["areas"][0]["areaId"] == 301
    assert res["areas"][0]["score"] == 100.0
    assert res["areas"][0]["grade"] == "S"


@pytest.mark.asyncio
async def test_item5_graduates_purge_cutoff_date_alias_and_future_guard(
    api_client: httpx.AsyncClient,
    db_state: Any,
) -> None:
    """항목 5: /admin/graduates/purge cutoff_date / retention_cutoff_date 별칭 및 미래일 차단."""
    adm_tok = (
        await api_client.post("/api/v2/auth/login", json={"username": "admin01", "password": "AdminPass123!"})
    ).json()["data"]["access_token"]

    db_state.students.append(
        {
            "student_id": 881,
            "uuid": "88888888-8888-8888-8888-888888888881",
            "student_uid": "S2022-881",
            "admission_year": 2022,
            "name": "기준일테스트생",
            "email": "grad881@bssm.hs.kr",
            "enrollment_status": "GRADUATED",
            "retention_until": "2025-06-01",
            "is_deleted": False,
        }
    )

    # 미래 기준일은 400 VALIDATION_ERROR
    tomorrow = (date.today() + timedelta(days=2)).isoformat()
    r_future = await api_client.post(
        "/api/v2/admin/graduates/purge",
        headers={"Authorization": f"Bearer {adm_tok}"},
        json={"dry_run": True, "cutoff_date": tomorrow},
    )
    assert r_future.status_code == 400

    # cutoff_date=2025-05-01이면 2025-06-01 만료생 제외(0건)
    r_before = await api_client.post(
        "/api/v2/admin/graduates/purge",
        headers={"Authorization": f"Bearer {adm_tok}"},
        json={"dry_run": True, "cutoff_date": "2025-05-01"},
    )
    assert r_before.status_code == 200
    assert r_before.json()["data"]["cutoff_date"] == "2025-05-01"
    assert r_before.json()["data"]["expired_students"] == 0

    # OpenAPI 하위 호환 별칭 retention_cutoff_date=2025-07-01 수용 및 대상 1건 확인
    r_alias = await api_client.post(
        "/api/v2/admin/graduates/purge",
        headers={"Authorization": f"Bearer {adm_tok}"},
        json={"dry_run": True, "retention_cutoff_date": "2025-07-01"},
    )
    assert r_alias.status_code == 200
    assert r_alias.json()["data"]["cutoff_date"] == "2025-07-01"
    assert r_alias.json()["data"]["expired_students"] == 1


@pytest.mark.asyncio
async def test_item6_admin_reset_password_notify_email_and_graceful_fallback(
    api_client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """항목 6: /admin/users/{uuid}/reset-password notify_email 동작 및 메일 실패 시 graceful 처리."""
    adm_tok = (
        await api_client.post("/api/v2/auth/login", json={"username": "admin01", "password": "AdminPass123!"})
    ).json()["data"]["access_token"]
    stu_uuid = "33333333-3333-3333-3333-333333333333"

    sent_calls: list[dict[str, str]] = []

    async def fake_send_email(to_email: str, subject: str, html_content: str, text_content: str | None = None) -> None:
        sent_calls.append({"to": to_email, "subject": subject, "html": html_content, "text": text_content or ""})

    monkeypatch.setattr(system_mod, "send_email", fake_send_email)

    # 1) 기본값(notify_email=True, include_temp_password_in_email=False): 안내 메일 발송 및 평문 임시 비밀번호 미노출
    r1 = await api_client.post(
        f"/api/v2/admin/users/{stu_uuid}/reset-password",
        headers={"Authorization": f"Bearer {adm_tok}"},
    )
    assert r1.status_code == 200
    assert r1.json()["data"]["email_notified"] is True
    assert len(sent_calls) == 1
    assert sent_calls[0]["to"] == "student21@bssm.hs.kr"
    assert r1.json()["data"]["temp_password"] not in sent_calls[0]["text"]

    # 2) notify_email=False: 메일 미발송 및 email_notified=False
    r2 = await api_client.post(
        f"/api/v2/admin/users/{stu_uuid}/reset-password",
        headers={"Authorization": f"Bearer {adm_tok}"},
        json={"notify_email": False},
    )
    assert r2.status_code == 200
    assert r2.json()["data"]["email_notified"] is False
    assert len(sent_calls) == 1

    # 3) 메일 공급자 장애 시에도 비밀번호 초기화 자체는 200 유지 + email_notified=False
    async def failing_send_email(*_args: Any, **_kwargs: Any) -> None:
        raise AppException(ErrorCode.SERVICE_UNAVAILABLE, "메일 발송 실패")

    monkeypatch.setattr(system_mod, "send_email", failing_send_email)
    r3 = await api_client.post(
        f"/api/v2/admin/users/{stu_uuid}/reset-password",
        headers={"Authorization": f"Bearer {adm_tok}"},
        json={"notify_email": True},
    )
    assert r3.status_code == 200
    assert r3.json()["data"]["email_notified"] is False


@pytest.mark.asyncio
async def test_item7_system_purge_defaults_and_contract(api_client: httpx.AsyncClient) -> None:
    """항목 7: /admin/system/purge 빈 JSON({}) 시 서버 안전 기본값(dry_run=True, target='all', retention_days=730) 확인."""
    adm_tok = (
        await api_client.post("/api/v2/auth/login", json={"username": "admin01", "password": "AdminPass123!"})
    ).json()["data"]["access_token"]

    r = await api_client.post(
        "/api/v2/admin/system/purge",
        headers={"Authorization": f"Bearer {adm_tok}"},
        json={},
    )
    assert r.status_code == 200
    data = r.json()["data"]
    assert data["dry_run"] is True
    assert "deleted_submissions" in data
    assert "expired_students" in data
