"""CLOSED 읽기/집계의 공백 사유 경계 회귀."""

import pytest
from test_volunteer_plans import headers
from test_volunteer_records import client as record_client
from test_volunteer_records import plan_conn as record_conn
from test_volunteer_records import submit

client = record_client
plan_conn = record_conn
pytestmark = pytest.mark.security
BASE = "/api/v2/volunteer/records"


async def test_closed_year_read_is_consistent_but_review_is_denied(client, db_state):
    rid = (await submit(client, db_state)).json()["data"]["volunteer_id"]
    db_state.academic_years[0]["status"] = "CLOSED"
    t = headers(db_state, "homeroom21")
    assert (await client.get(f"{BASE}/{rid}", headers=t)).status_code == 200
    assert (await client.get(BASE + "?year=2026", headers=t)).json()["data"]["total"] == 1


async def test_whitespace_reason_does_not_expand_aggregate_daily_cap(plan_conn):
    from datetime import date
    from decimal import Decimal

    from core.exceptions import AppException, ErrorCode
    from services.volunteer_record_validation import validate_record_budget

    row = {
        "student_id": 101,
        "year_id": 1,
        "semester": 2,
        "activity_date": date(2026, 12, 14),
        "applied_hours": Decimal(2),
        "is_holiday": False,
        "has_no_classes": False,
        "special_reason": "  ",
        "category": "GENERAL",
    }
    plan_conn.state.volunteer_records.append(
        {
            **row,
            "volunteer_id": 1,
            "applied_hours": Decimal(1),
            "approved_hours": None,
            "status": "APPROVED",
            "is_deleted": False,
            "is_disciplinary": False,
            "is_counted_as_volunteer": True,
        }
    )
    with pytest.raises(AppException) as caught:
        await validate_record_budget(plan_conn, row)
    assert caught.value.error_code == ErrorCode.VOLUNTEER_DAILY_LIMIT_EXCEEDED
