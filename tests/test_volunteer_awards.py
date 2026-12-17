"""실제 인증·스토리지와 SQL 더블로 심사/직접 부여/징계의 권한·롤백을 검증합니다."""

from datetime import datetime

import pytest
from test_volunteer_plans import headers
from test_volunteer_records import RecordConn, RecordCursor, submit
from test_volunteer_records import client as record_client

client = record_client
pytestmark = pytest.mark.security
BASE = "/api/v2/volunteer/records"


class AwardCursor(RecordCursor):
    async def execute(self, sql, params=()):
        norm = " ".join(sql.upper().split())
        state = self.conn.state
        self._results, self.rowcount = [], 0
        if "SUM(APPROVED_HOURS)" in norm and len(params) == 1:
            self._results = [
                {
                    "hours": sum(
                        r["approved_hours"]
                        for r in state.volunteer_records
                        if r["student_id"] == params[0]
                        and r["status"] == "APPROVED"
                        and not r["is_deleted"]
                        and not r["is_disciplinary"]
                        and r["is_counted_as_volunteer"]
                        and r["approved_hours"] is not None
                    )
                }
            ]
        elif "INSERT INTO VOLUNTEER_RECORDS" in norm and "'APPROVED'" in norm:
            fields = [
                "student_id",
                "year_id",
                "semester",
                "title",
                "location_type",
                "category",
                "assistant_type",
                "organization",
                "activity_date",
                "applied_hours",
                "approved_hours",
                "is_holiday",
                "has_no_classes",
                "special_reason",
                "activity_content",
                "source",
                "is_counted_as_volunteer",
                "is_disciplinary",
                "reviewer_id",
                "registered_by_uuid",
            ]
            self.lastrowid = max((r["volunteer_id"] for r in state.volunteer_records), default=0) + 1
            state.volunteer_records.append(
                {
                    **dict(zip(fields, params)),
                    "volunteer_id": self.lastrowid,
                    "plan_id": None,
                    "status": "APPROVED",
                    "version": 1,
                    "is_deleted": False,
                    "file_path": None,
                    "original_filename": None,
                    "review_comment": None,
                    "reviewed_at": datetime(2026, 12, 17),
                    "created_at": datetime(2026, 12, 17),
                    "updated_at": datetime(2026, 12, 17),
                }
            )
            self.rowcount = 1
        elif norm.startswith("UPDATE VOLUNTEER_RECORDS SET STATUS='REJECTED'"):
            rid, version = params[-2:]
            row = next(
                (
                    r
                    for r in state.volunteer_records
                    if r["volunteer_id"] == rid and r["version"] == version and not r["is_deleted"]
                ),
                None,
            )
            if row is not None:
                row.update(
                    status="REJECTED",
                    approved_hours=None,
                    review_comment=params[0],
                    reviewer_id=params[1],
                    reviewed_at=datetime(2026, 12, 17),
                    version=version + 1,
                )
                self.rowcount = 1
        elif norm.startswith("UPDATE VOLUNTEER_RECORDS SET STATUS=%S"):
            rid, version = params[-2:]
            row = next(
                (
                    r
                    for r in state.volunteer_records
                    if r["volunteer_id"] == rid and r["version"] == version and not r["is_deleted"]
                ),
                None,
            )
            if row is not None:
                row.update(
                    status=params[0],
                    approved_hours=params[1],
                    review_comment=params[2],
                    reviewer_id=params[3],
                    is_holiday=params[4],
                    has_no_classes=params[5],
                    special_reason=params[6],
                    reviewed_at=datetime(2026, 12, 17),
                    version=version + 1,
                )
                self.rowcount = 1
        elif "SELECT S.STUDENT_ID FROM STUDENTS S JOIN USERS" in norm:
            sid, yid = params
            self._results = [
                {"student_id": sid}
                for s in state.students
                if s["student_id"] == sid
                and not s["is_deleted"]
                and s["enrollment_status"] in {"ENROLLED", "RETAINED"}
                and any(u["uuid"] == s["uuid"] and not u["is_deleted"] and u["role"] == 0 for u in state.users)
                and any(
                    ar["student_id"] == sid
                    and ar["year_id"] == yid
                    and ar["record_status"] in {"ACTIVE", "RETAINED", "TRANSFERRED_IN"}
                    for ar in state.student_academic_records
                )
            ]
        elif "INSERT INTO NOTIFICATIONS" in norm and "FROM STUDENTS WHERE STUDENT_ID" in norm:
            student = next(s for s in state.students if s["student_id"] == params[1])
            state.notifications.append(
                {
                    "notification_id": len(state.notifications) + 1,
                    "recipient_uuid": student["uuid"],
                    "category": "VOLUNTEER",
                    "title": "봉사활동 처리 결과",
                    "message": "봉사활동 처리 결과를 확인해 주세요.",
                    "created_at": datetime(2026, 12, 17),
                    "read_at": None,
                    "target_type": "VOLUNTEER_RECORD",
                    "target_id": params[0],
                    "is_read": False,
                }
            )
            self.rowcount = 1
        else:
            return await super().execute(sql, params)
        self.conn.queries.append(norm)


class AwardConn(RecordConn):
    def cursor(self, *args, **kwargs):
        return AwardCursor(self)


@pytest.fixture
def plan_conn(db_state):
    db_state.notifications.clear()
    return AwardConn(db_state)


def grant(**changes):
    return {
        "student_id": 101,
        "title": "교내 행사 지원",
        "location_type": "INSCHOOL",
        "category": "GENERAL",
        "organization": "학교",
        "activity_date": "2026-12-14",
        "approved_hours": 1,
        "activity_content": "안전한 행사 지원",
        **changes,
    }


async def test_review_requires_teacher_verified_exception_and_notifies(client, db_state):
    r = await submit(client, db_state, applied_hours="8", is_holiday="true")
    rid = r.json()["data"]["volunteer_id"]
    t = headers(db_state, "homeroom21")
    r = await client.patch(
        f"{BASE}/{rid}/review", headers=t, json={"status": "APPROVED", "approved_hours": 8, "version": 1}
    )
    assert r.status_code == 400 and r.json()["code"] == "VOLUNTEER_DAILY_LIMIT_EXCEEDED"
    assert db_state.volunteer_records[0]["status"] == "SUBMITTED" and not db_state.notifications
    r = await client.patch(
        f"{BASE}/{rid}/review",
        headers=t,
        json={"status": "APPROVED", "approved_hours": 8, "version": 1, "verified_is_holiday": True},
    )
    assert r.status_code == 200, r.text
    assert r.json()["data"]["approved_hours"] == 8 and r.json()["data"]["version"] == 2
    assert db_state.notifications[-1]["recipient_uuid"] == next(
        u["uuid"] for u in db_state.users if u["id"] == "student21"
    )
    assert (
        await client.patch(
            f"{BASE}/{rid}/review",
            headers=t,
            json={"status": "APPROVED", "approved_hours": 8, "version": 1, "verified_is_holiday": True},
        )
    ).status_code == 409
    assert len(db_state.notifications) == 1
    import json
    from decimal import Decimal

    detail = json.loads(db_state.system_audit_logs[-1]["details"])
    assert Decimal(detail["after"]["approved_hours"]) == Decimal(8)
    assert detail["after"]["is_holiday"] is True
    assert "review_comment" not in detail["after"]


async def test_foreign_and_general_teacher_cannot_review(client, db_state):
    rid = (await submit(client, db_state, "student22")).json()["data"]["volunteer_id"]
    for login, code in [("homeroom21", 404), ("normal_t", 403), ("student22", 403)]:
        r = await client.patch(
            f"{BASE}/{rid}/review",
            headers=headers(db_state, login),
            json={"status": "APPROVED", "approved_hours": 1, "version": 1},
        )
        assert r.status_code == code, r.text
    assert not db_state.notifications


async def test_review_audit_failure_rolls_back_record_and_notification(client, db_state, plan_conn):
    rid = (await submit(client, db_state)).json()["data"]["volunteer_id"]
    plan_conn.fail_audit = True
    r = await client.patch(
        f"{BASE}/{rid}/review",
        headers=headers(db_state, "homeroom21"),
        json={"status": "REJECTED", "review_comment": "증빙 보완", "version": 1},
    )
    assert r.status_code == 500
    assert db_state.volunteer_records[0]["status"] == "SUBMITTED" and db_state.volunteer_records[0]["version"] == 1
    assert not db_state.notifications


async def test_general_teacher_grant_and_atomic_batch(client, db_state):
    r = await client.post(BASE + "/grant", headers=headers(db_state, "normal_t"), json=grant(student_id=102))
    assert r.status_code == 201, r.text
    assert r.json()["data"]["status"] == "APPROVED" and r.json()["data"]["source"] == "TEACHER"
    batch = grant()
    batch.pop("student_id")
    batch["student_ids"] = [101, 102]
    r = await client.post(BASE + "/batch-grant", headers=headers(db_state, "normal_t"), json=batch)
    assert r.status_code == 200 and r.json()["data"]["success_count"] == 2, r.text
    before = len(db_state.volunteer_records)
    batch["student_ids"] = [101, 999999]
    assert (
        await client.post(BASE + "/batch-grant", headers=headers(db_state, "normal_t"), json=batch)
    ).status_code == 404
    assert len(db_state.volunteer_records) == before
    assert (await client.post(BASE + "/grant", headers=headers(db_state), json=grant())).status_code == 403


async def test_disciplinary_is_always_excluded_and_class_scoped(client, db_state):
    data = {"student_id": 101, "volunteer_hours": 5, "activity_date": "2026-12-14", "reason": "선도 이수"}
    r = await client.post("/api/v2/volunteer/penalty-offset", headers=headers(db_state, "homeroom21"), json=data)
    assert r.status_code == 201, r.text
    assert r.json()["data"]["is_disciplinary"] and not r.json()["data"]["is_counted_as_volunteer"]
    data["student_id"] = 102
    assert (
        await client.post("/api/v2/volunteer/penalty-offset", headers=headers(db_state, "homeroom21"), json=data)
    ).status_code == 403
    assert (await client.post(BASE + "/grant", headers=headers(db_state, "normal_t"), json=grant())).status_code == 201


async def test_record_specific_ticket_is_owned_and_one_time(client, db_state):
    rid = (await submit(client, db_state)).json()["data"]["volunteer_id"]
    assert (
        await client.post(f"{BASE}/{rid}/download-ticket", headers=headers(db_state, "student22"))
    ).status_code == 404
    r = await client.post(f"{BASE}/{rid}/download-ticket", headers=headers(db_state, "homeroom21"))
    assert r.status_code == 200, r.text
    url = r.json()["data"]["download_url"]
    assert (await client.get(url)).content == b"safe confirmation"
    assert (await client.get(url)).status_code == 401


async def test_rejected_claim_can_be_corrected_but_never_auto_approved(client, db_state):
    rid = (await submit(client, db_state, applied_hours="8", is_holiday="true")).json()["data"]["volunteer_id"]
    teacher = headers(db_state, "homeroom21")
    r = await client.patch(
        f"{BASE}/{rid}/review",
        headers=teacher,
        json={"status": "REJECTED", "review_comment": "증빙을 보완해 주세요", "version": 1},
    )
    assert r.status_code == 200 and r.json()["data"]["is_holiday"] is True, r.text
    r = await client.patch(f"{BASE}/{rid}", headers=headers(db_state), json={"version": 2, "content": "보완 내용"})
    assert r.status_code == 200 and r.json()["data"]["status"] == "SUBMITTED", r.text
    r = await client.patch(
        f"{BASE}/{rid}/review", headers=teacher, json={"status": "APPROVED", "approved_hours": 8, "version": 3}
    )
    assert r.status_code == 400 and db_state.volunteer_records[0]["version"] == 3


async def test_batch_audit_failure_after_first_insert_rolls_back_everything(client, db_state, monkeypatch):
    from core.exceptions import AppException, ErrorCode
    from services import volunteer_awards as service

    original = service.audit
    calls = 0

    async def fail_second(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise AppException(ErrorCode.INTERNAL_SERVER_ERROR)
        return await original(*args, **kwargs)

    monkeypatch.setattr(service, "audit", fail_second)
    data = grant()
    data.pop("student_id")
    data["student_ids"] = [101, 102]
    r = await client.post(BASE + "/batch-grant", headers=headers(db_state, "normal_t"), json=data)
    assert r.status_code == 500 and calls == 2
    assert not db_state.volunteer_records and not db_state.notifications and not db_state.system_audit_logs


def test_staff_and_notification_contracts_are_strict_and_documented():
    from pathlib import Path

    import yaml

    from main import app

    runtime = app.openapi()
    published = yaml.safe_load(Path("docs/openapi_v2.yaml").read_text())
    expected = {
        "/volunteer/records/{record_id}/review": "patch",
        "/volunteer/records/grant": "post",
        "/volunteer/records/batch-grant": "post",
        "/volunteer/records/{record_id}/download-ticket": "post",
        "/volunteer/penalty-offset": "post",
        "/notifications": "get",
        "/notifications/{notification_id}/read": "patch",
        "/notifications/read-all": "patch",
    }
    for path, method in expected.items():
        assert method in runtime["paths"]["/api/v2" + path]
        assert method in published["paths"][path]
    schemas = published["components"]["schemas"]
    assert schemas["PartCRecordReview"]["additionalProperties"] is False
    assert "verified_is_holiday" in schemas["PartCRecordReview"]["properties"]
    assert "is_holiday" not in schemas["PartCRecordReview"]["properties"]
    assert "source" not in schemas["PartCRecordGrant"]["properties"]
    assert "recipient_uuid" not in schemas["PartCNotificationView"]["properties"]
