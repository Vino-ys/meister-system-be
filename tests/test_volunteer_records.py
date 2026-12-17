"""VOL-07~11 HTTP 보안 회귀. 실제 인증/파일 코어와 결정론적 DB 더블 사용."""

from datetime import date, datetime
from decimal import Decimal

import pytest
from test_volunteer_plans import PlanConn, PlanCursor, headers
from test_volunteer_plans import client as plan_client

client = plan_client

BASE = "/api/v2/volunteer/records"
pytestmark = pytest.mark.security


def form(**changes):
    return {
        "title": "봉사 실적",
        "location_type": "OUTSCHOOL",
        "category": "GENERAL",
        "organization": "지역 센터",
        "activity_date": "2026-12-14",
        "applied_hours": "1",
        "activity_content": "안전한 봉사 실적",
        "confirmation_number": "1365-test",
        **changes,
    }


async def submit(client, state, login="student21", **changes):
    return await client.post(
        BASE,
        headers=headers(state, login),
        data=form(**changes),
        files={"file": ("confirm.txt", b"safe confirmation", "text/plain")},
    )


class RecordCursor(PlanCursor):
    async def execute(self, sql, params=()):
        norm = " ".join(sql.upper().split())
        state = self.conn.state
        self._results, self.rowcount = [], 0
        if "INSERT INTO VOLUNTEER_RECORDS" in norm:
            names = [
                "student_id",
                "year_id",
                "semester",
                "plan_id",
                "title",
                "location_type",
                "category",
                "assistant_type",
                "organization",
                "activity_date",
                "applied_hours",
                "is_holiday",
                "has_no_classes",
                "special_reason",
                "activity_content",
                "confirmation_number",
                "file_path",
                "original_filename",
                "registered_by_uuid",
            ]
            self.lastrowid = max((r["volunteer_id"] for r in state.volunteer_records), default=0) + 1
            state.volunteer_records.append(
                {
                    **dict(zip(names, params)),
                    "volunteer_id": self.lastrowid,
                    "source": "STUDENT",
                    "status": "SUBMITTED",
                    "approved_hours": None,
                    "is_counted_as_volunteer": True,
                    "is_disciplinary": False,
                    "version": 1,
                    "is_deleted": False,
                    "review_comment": None,
                    "reviewed_at": None,
                    "reviewer_id": None,
                    "created_at": datetime(2026, 12, 14),
                    "updated_at": datetime(2026, 12, 14),
                }
            )
            self.rowcount = 1
        elif norm.startswith("SELECT STUDENT_ID FROM STUDENTS") and "FOR UPDATE" in norm:
            self._results = [{"student_id": s["student_id"]} for s in state.students if s["student_id"] == params[0]]
        elif "FROM VOLUNTEER_PLANS" in norm and "AND STATUS = 'APPROVED'" in norm:
            self._results = [
                p.copy()
                for p in state.volunteer_plans
                if p["plan_id"] == params[0]
                and p["student_id"] == params[1]
                and p["year_id"] == params[2]
                and p["status"] == "APPROVED"
                and not p["is_deleted"]
            ]
        elif "AS HOURS" in norm and "FROM VOLUNTEER_RECORDS" in norm:
            if "ACTIVITY_DATE = %S" in norm:
                sid, day, excluded = params
                rows = [r for r in state.volunteer_records if r["student_id"] == sid and r["activity_date"] == day]
            else:
                sid, year, semester, excluded = params
                rows = [
                    r
                    for r in state.volunteer_records
                    if r["student_id"] == sid
                    and r["year_id"] == year
                    and r["semester"] == semester
                    and r["category"] == "ASSISTANT"
                ]
            total = sum(
                (
                    r["approved_hours"]
                    if r["status"] == "APPROVED" and r["approved_hours"] is not None
                    else r["applied_hours"]
                )
                for r in rows
                if r["volunteer_id"] != excluded
                and r["status"] in {"SUBMITTED", "APPROVED"}
                and not r["is_deleted"]
                and not r["is_disciplinary"]
                and r["is_counted_as_volunteer"]
            )
            self._results = [{"hours": Decimal(total)}]
        elif "FROM VOLUNTEER_RECORDS VR JOIN STUDENTS" in norm:
            detail = "WHERE VR.VOLUNTEER_ID" in norm
            if detail:
                rid, role, _, own, _, tid = params
                filters = (None,) * 5
            else:
                sid, _, status, _, year, _, source, _, semester, _, role, _, own, _, tid = params[:15]
                filters = (sid, status, year, source, semester)
            rows = []
            for r in state.volunteer_records:
                s = next(s for s in state.students if s["student_id"] == r["student_id"])
                if (
                    r["is_deleted"]
                    or s["is_deleted"]
                    or any(u["uuid"] == s["uuid"] and u["is_deleted"] for u in state.users)
                ):
                    continue
                if detail and r["volunteer_id"] != rid:
                    continue
                sid, status, year, source, semester = filters
                ay = next(y for y in state.academic_years if y["year_id"] == r["year_id"])
                if (
                    (sid and sid != r["student_id"])
                    or (status and status != r["status"])
                    or (year and year != ay["year"])
                    or (source and source != r["source"])
                    or (semester and semester != r["semester"])
                ):
                    continue
                if role == "student" and r["student_id"] != own:
                    continue
                if role == "teacher" and not any(
                    a["teacher_id"] == tid
                    and a["year_id"] == r["year_id"]
                    and a["is_active"]
                    and a["position"] in {"정담임", "부담임"}
                    and any(
                        ar["student_id"] == r["student_id"]
                        and ar["year_id"] == r["year_id"]
                        and ar["grade"] == a["grade"]
                        and ar["class"] == a["class"]
                        for ar in state.student_academic_records
                    )
                    for a in state.teacher_yearly_assignments
                ):
                    continue
                rows.append(r.copy())
            if detail:
                self._results = rows[:1]
            elif "COUNT(*)" in norm:
                self._results = [{"total": len(rows)}]
            else:
                self._results = sorted(rows, key=lambda r: -r["volunteer_id"])[params[16] : params[16] + params[15]]
        elif "FROM VOLUNTEER_RECORDS WHERE VOLUNTEER_ID" in norm:
            self._results = [
                r.copy() for r in state.volunteer_records if r["volunteer_id"] == params[0] and not r["is_deleted"]
            ]
        elif norm.startswith("UPDATE VOLUNTEER_RECORDS SET"):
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
                if "IS_DELETED=TRUE" in norm:
                    row.update(status="CANCELLED", is_deleted=True)
                else:
                    row.update(
                        title=params[0],
                        organization=params[1],
                        applied_hours=params[2],
                        activity_content=params[3],
                        status="SUBMITTED",
                        approved_hours=None,
                        reviewer_id=None,
                        review_comment=None,
                        reviewed_at=None,
                    )
                row["version"] += 1
                self.rowcount = 1
        else:
            return await super().execute(sql, params)
        self.conn.queries.append(norm)


class RecordConn(PlanConn):
    def cursor(self, *args, **kwargs):
        return RecordCursor(self)


@pytest.fixture
def plan_conn(db_state):
    return RecordConn(db_state)


async def test_record_lifecycle_version_and_audit(client, db_state, tmp_path):
    r = await submit(client, db_state)
    assert r.status_code == 201, r.text
    row = r.json()["data"]
    rid = row["volunteer_id"]
    assert row["status"] == "SUBMITTED" and row["semester"] == 2
    assert row["source"] == "STUDENT" and row["applied_hours"] == 1
    assert row["approved_hours"] is None and row["attachment_path"].startswith("/uploads/volunteer_records/")
    assert "confirmation_number" not in row and "original_filename" not in row
    assert len([p for p in tmp_path.rglob("*") if p.is_file()]) == 1
    assert (await client.get(f"{BASE}/{rid}", headers=headers(db_state, "homeroom21"))).status_code == 200
    listed = await client.get(BASE + "?status=PENDING&source=STUDENT&semester=2", headers=headers(db_state))
    assert listed.json()["data"]["total"] == 1
    r = await client.patch(
        f"{BASE}/{rid}",
        headers=headers(db_state),
        json={"version": 1, "activity_name": "수정", "hours": 1.5, "content": "보완"},
    )
    assert r.status_code == 200 and r.json()["data"]["version"] == 2, r.text
    stale = await client.patch(f"{BASE}/{rid}", headers=headers(db_state), json={"version": 1, "title": "충돌"})
    assert stale.status_code == 409
    assert (await client.delete(f"{BASE}/{rid}?version=2", headers=headers(db_state))).status_code == 200
    assert (await client.get(f"{BASE}/{rid}", headers=headers(db_state))).status_code == 404
    logs = [a for a in db_state.system_audit_logs if a["target_type"] == "VOLUNTEER_RECORD"]
    assert len(logs) == 5
    assert all(a["ip_address"] and a["details"] for a in logs)


@pytest.mark.parametrize(
    "field,value",
    [
        ("student_id", "102"),
        ("approved_hours", "8"),
        ("source", "TEACHER"),
        ("is_disciplinary", "true"),
        ("file_path", "../evil"),
        ("status", "APPROVED"),
    ],
)
async def test_mass_assignment_is_rejected(client, db_state, field, value):
    r = await submit(client, db_state, **{field: value})
    assert r.status_code == 400 and not db_state.volunteer_records, r.text


async def test_visibility_filters_general_teacher_and_oracle(client, db_state):
    rid = (await submit(client, db_state)).json()["data"]["volunteer_id"]
    other_id = (await submit(client, db_state, "student22")).json()["data"]["volunteer_id"]
    for target_id, login in [(rid, "student22"), (other_id, "homeroom21")]:
        hidden = await client.get(f"{BASE}/{target_id}", headers=headers(db_state, login))
        missing = await client.get(f"{BASE}/2147483647", headers=headers(db_state, login))
        assert hidden.status_code == missing.status_code == 404
        assert hidden.json() == missing.json()
    for path in [BASE, BASE + "/1"]:
        assert (await client.get(path, headers=headers(db_state, "normal_t"))).status_code == 403
    assert (await client.get(BASE, headers=headers(db_state, "homeroom21"))).json()["data"]["total"] == 1
    db_state.students[1]["is_deleted"] = True
    assert (await client.get(BASE, headers=headers(db_state, "admin01"))).json()["data"]["total"] == 1


async def test_daily_budget_and_edit_excludes_self(client, db_state, tmp_path):
    rid = (await submit(client, db_state)).json()["data"]["volunteer_id"]
    assert (await submit(client, db_state)).status_code == 201
    rejected = await submit(client, db_state, applied_hours="0.5")
    assert rejected.status_code == 400 and rejected.json()["code"] == "VOLUNTEER_DAILY_LIMIT_EXCEEDED"
    assert len([p for p in tmp_path.rglob("*") if p.is_file()]) == 2
    r = await client.patch(f"{BASE}/{rid}", headers=headers(db_state), json={"version": 1, "hours": 1})
    assert r.status_code == 200, r.text
    r = await client.patch(f"{BASE}/{rid}", headers=headers(db_state), json={"version": 2, "hours": 1.5})
    assert r.status_code == 400 and db_state.volunteer_records[0]["version"] == 2


async def test_assistant_semester_limit_excludes_disciplinary(client, db_state):
    r = await submit(client, db_state, category="ASSISTANT", assistant_type="LIBRARY", location_type="INSCHOOL")
    assert r.status_code == 201, r.text
    original = db_state.volunteer_records[0]
    old = dict(original, volunteer_id=50, activity_date=date(2026, 10, 1), applied_hours=Decimal(19))
    db_state.volunteer_records.append(old)
    r = await submit(client, db_state, category="ASSISTANT", assistant_type="LIBRARY", location_type="INSCHOOL")
    assert r.status_code == 400 and r.json()["code"] == "VOLUNTEER_ASSISTANT_SEMESTER_LIMIT_EXCEEDED"
    next(r for r in db_state.volunteer_records if r["volunteer_id"] == 50).update(
        is_disciplinary=True, is_counted_as_volunteer=False
    )
    assert (
        await submit(client, db_state, category="ASSISTANT", assistant_type="LIBRARY", location_type="INSCHOOL")
    ).status_code == 201


async def test_plan_owner_state_and_dates_are_checked(client, db_state):
    from test_volunteer_plans import form as plan_form

    r = await client.post("/api/v2/volunteer/plans", headers=headers(db_state), data=plan_form())
    pid = r.json()["data"]["plan_id"]
    assert (await submit(client, db_state, plan_id=str(pid))).json()["code"] == "INVALID_PLAN_STATE"
    db_state.volunteer_plans[0]["status"] = "APPROVED"
    assert (await submit(client, db_state, "student22", plan_id=str(pid))).json()["code"] == "INVALID_PLAN_STATE"
    assert (await submit(client, db_state, plan_id=str(pid), activity_date="2026-12-13")).json()[
        "code"
    ] == "INVALID_PLAN_STATE"
    assert (await submit(client, db_state, plan_id=str(pid))).status_code == 201


async def test_audit_failure_rolls_back_and_refunds(client, db_state, plan_conn, raw_redis, tmp_path):
    plan_conn.fail_audit = True
    r = await submit(client, db_state)
    assert r.status_code == 500 and not db_state.volunteer_records and not db_state.system_audit_logs
    assert not [p for p in tmp_path.rglob("*") if p.is_file()]
    uid = next(u["uuid"] for u in db_state.users if u["id"] == "student21")
    assert int(await raw_redis.get("quota:upload:bytes:" + uid)) == 0


async def test_upload_has_no_db_session_and_uncertain_commit_keeps_file(
    client, db_state, plan_conn, monkeypatch, tmp_path
):
    from services import volunteer_records as service

    original = service.save_plan_attachment

    async def checked(*args, **kwargs):
        assert plan_conn.sessions == 0 and plan_conn._autocommit
        return await original(*args, **kwargs)

    monkeypatch.setattr(service, "save_plan_attachment", checked)
    commit = plan_conn.commit

    async def lost_ack():
        await commit()
        raise ConnectionError("commit response lost")

    monkeypatch.setattr(plan_conn, "commit", lost_ack)
    assert (await submit(client, db_state)).status_code == 500
    assert len(db_state.volunteer_records) == 1
    assert len([p for p in tmp_path.rglob("*") if p.is_file()]) == 1


@pytest.mark.parametrize("state", ["APPROVED", "CANCELLED"])
async def test_closed_record_is_immutable(client, db_state, state):
    rid = (await submit(client, db_state)).json()["data"]["volunteer_id"]
    db_state.volunteer_records[0]["status"] = state
    assert (
        await client.patch(f"{BASE}/{rid}", headers=headers(db_state), json={"version": 1, "hours": 1})
    ).status_code == 400
    assert (await client.delete(f"{BASE}/{rid}?version=1", headers=headers(db_state, "admin01"))).status_code == 409
    assert db_state.volunteer_records[0]["version"] == 1


async def test_rate_limit_precedes_invalid_form_and_redis_is_fail_closed(client, db_state, raw_redis):
    uid = next(u["uuid"] for u in db_state.users if u["id"] == "student21")
    await raw_redis.set("rl:volunteer:requests:" + uid, "60")
    assert (await submit(client, db_state, status="APPROVED")).status_code == 429
    raw_redis.fail_with = ConnectionError("Redis down")
    assert (await client.get(BASE, headers=headers(db_state))).status_code == 503


async def test_missing_file_and_untrusted_path_rejected(client, db_state):
    r = await client.post(BASE, headers=headers(db_state), data=form())
    assert r.status_code == 400
    rid = (await submit(client, db_state)).json()["data"]["volunteer_id"]
    r = await client.patch(
        f"{BASE}/{rid}", headers=headers(db_state), json={"version": 1, "file_path": "/uploads/other.txt"}
    )
    assert r.status_code == 400 and db_state.volunteer_records[0]["version"] == 1


@pytest.mark.parametrize(
    "changes",
    [
        {"applied_hours": "0.25"},
        {"applied_hours": "9"},
        {"category": "DISCIPLINARY"},
        {"category": "ASSISTANT", "location_type": "OUTSCHOOL"},
        {"confirmation_number": ""},
        {"activity_date": "2025-03-01"},
    ],
)
async def test_invalid_business_input_is_rejected(client, db_state, changes):
    assert (await submit(client, db_state, **changes)).status_code == 400
    assert not db_state.volunteer_records


async def test_forbidden_actor_and_malicious_file(client, db_state):
    assert (await client.get(BASE)).status_code == 401
    assert (await submit(client, db_state, "homeroom21")).status_code == 403
    h = headers(db_state)
    r = await client.post(BASE, headers=h, data=form(), files={"file": ("evil.exe", b"MZbad")})
    assert r.status_code == 400 and not db_state.volunteer_records
    next(u for u in db_state.users if u["id"] == "student21")["must_change_password"] = True
    assert (await submit(client, db_state)).json()["code"] == "MUST_CHANGE_PASSWORD"


async def test_mutation_rechecks_enrollment_under_lock_and_rolls_back(client, db_state, plan_conn):
    rid = (await submit(client, db_state)).json()["data"]["volunteer_id"]
    plan_conn.on_begin = lambda: db_state.students[0].update(enrollment_status="TRANSFERRED_OUT")
    r = await client.patch(f"{BASE}/{rid}", headers=headers(db_state), json={"version": 1, "title": "수정"})
    assert r.status_code == 403 and db_state.volunteer_records[0]["version"] == 1


async def test_list_has_constant_sql_and_filters_user_soft_delete(client, db_state, plan_conn):
    await submit(client, db_state)
    original = db_state.volunteer_records[0]
    start = len(plan_conn.queries)
    assert (await client.get(BASE, headers=headers(db_state, "homeroom21"))).status_code == 200
    single_count = len(plan_conn.queries) - start
    db_state.volunteer_records[:] = [dict(original, volunteer_id=i + 1) for i in range(100)]
    start = len(plan_conn.queries)
    r = await client.get(BASE + "?size=100", headers=headers(db_state, "homeroom21"))
    assert r.status_code == 200 and r.json()["data"]["total"] == 100
    assert len(plan_conn.queries) - start == single_count
    next(u for u in db_state.users if u["id"] == "student21")["is_deleted"] = True
    r = await client.get(BASE, headers=headers(db_state, "admin01"))
    assert r.json()["data"]["total"] == 0


async def test_record_download_uses_ownership_and_one_time_ticket(client, db_state):
    row = (await submit(client, db_state)).json()["data"]
    attachment = row["attachment_path"]
    denied = await client.post(
        "/api/v2/uploads/ticket", headers=headers(db_state, "student22"), json={"file_path": attachment}
    )
    assert denied.status_code == 403
    ticket = await client.post(
        "/api/v2/uploads/ticket", headers=headers(db_state, "homeroom21"), json={"file_path": attachment}
    )
    assert ticket.status_code == 200, ticket.text
    url = ticket.json()["data"]["download_url"]
    downloaded = await client.get(url)
    assert downloaded.status_code == 200 and downloaded.content == b"safe confirmation"
    assert downloaded.headers["X-Content-Type-Options"] == "nosniff"
    assert (await client.get(url)).status_code == 401


async def test_rejected_resubmit_foreign_mutation_and_admin_cleanup(client, db_state):
    rid = (await submit(client, db_state)).json()["data"]["volunteer_id"]
    db_state.volunteer_records[0].update(status="REJECTED", review_comment="보완 요청")
    r = await client.patch(f"{BASE}/{rid}", headers=headers(db_state), json={"version": 1, "hours": 1})
    assert r.status_code == 200 and r.json()["data"]["status"] == "SUBMITTED"
    assert r.json()["data"]["review_comment"] is None
    assert (await client.delete(f"{BASE}/{rid}?version=2", headers=headers(db_state, "student22"))).status_code == 404
    db_state.academic_years[0]["status"] = "CLOSED"
    db_state.students[0]["enrollment_status"] = "GRADUATED"
    assert (await client.delete(f"{BASE}/{rid}?version=2", headers=headers(db_state, "admin01"))).status_code == 200


@pytest.mark.parametrize("exception", [{"is_holiday": "true"}, {"has_no_classes": "true"}, {"special_reason": "방학"}])
async def test_daily_exception_is_bounded_at_eight_hours(client, db_state, exception):
    assert (await submit(client, db_state, applied_hours="8", **exception)).status_code == 201
    r = await submit(client, db_state, applied_hours="0.5", **exception)
    assert r.status_code == 400 and r.json()["code"] == "VOLUNTEER_DAILY_LIMIT_EXCEEDED"


def test_record_openapi_matches_strict_runtime_contract():
    from pathlib import Path

    import yaml

    from main import app

    runtime = app.openapi()
    published = yaml.safe_load(Path("docs/openapi_v2.yaml").read_text())
    assert {BASE, BASE + "/{record_id}"} <= runtime["paths"].keys()
    for path, methods in [(BASE, ["get", "post"]), (BASE + "/{record_id}", ["get", "patch", "delete"])]:
        assert all(method in published["paths"][path.removeprefix("/api/v2")] for method in methods)
    schemas = published["components"]["schemas"]
    assert schemas["PartCRecordCreate"]["additionalProperties"] is False
    assert "file" in schemas["PartCRecordCreate"]["required"]
    assert "version" in schemas["PartCRecordUpdate"]["required"]
    assert "file_path" not in schemas["PartCRecordUpdate"]["properties"]
    assert "student_name" not in schemas["PartCRecordView"]["properties"]
