"""VOL-01~06 HTTP 계약·인가·트랜잭션 회귀 테스트 (실제 인증 코어 사용)."""

import asyncio
import copy
from contextlib import asynccontextmanager
from datetime import date, datetime
from decimal import Decimal

import httpx
import pytest
import pytest_asyncio
from conftest import FakeConn, FakeCursor

from core.config import get_settings
from core.database import get_db, get_redis
from core.exceptions import AppException, ErrorCode
from core.security import create_access_token
from main import app
from routers.volunteer_plans import get_plan_database
from services.volunteer_validation import validate_plan_hours

BASE = "/api/v2/volunteer/plans"


def form(**changes):
    return {
        "title": "지역 환경 정화",
        "location_type": "OUTSCHOOL",
        "category": "GENERAL",
        "organization": "지역 센터",
        "start_date": "2026-12-14",
        "end_date": "2026-12-14",
        "estimated_hours": "2.0",
        "plan_content": "안전한 봉사활동 계획",
        **changes,
    }


def headers(state, login="student21", **claims):
    user = next(u for u in state.users if u["id"] == login)
    return {"Authorization": "Bearer " + create_access_token(user["uuid"], extra_claims=claims)}


class PlanCursor(FakeCursor):
    async def execute(self, sql, params=()):
        norm = " ".join(sql.upper().split())
        state = self.conn.state
        self.conn.queries.append(norm)
        self._results, self.rowcount = [], 0
        if "INSERT INTO SYSTEM_AUDIT_LOGS" in norm and self.conn.fail_audit:
            raise RuntimeError("simulated audit outage")
        if "SELECT UUID, ROLE, MUST_CHANGE_PASSWORD, IS_DELETED FROM USERS" in norm:
            self._results = [u.copy() for u in state.users if u["uuid"] == params[0]][:1]
        elif "SELECT YEAR_ID, STATUS FROM ACADEMIC_YEARS" in norm:
            self._results = [y.copy() for y in state.academic_years if y["year_id"] == params[0]][:1]
        elif "SELECT S.STUDENT_ID, S.ENROLLMENT_STATUS" in norm:
            self._results = [
                dict(s, record_status=r["record_status"], grade=r["grade"], class_no=r["class"])
                for s in state.students
                for r in state.student_academic_records
                if s["student_id"] == params[0]
                and not s["is_deleted"]
                and r["student_id"] == s["student_id"]
                and r["year_id"] == params[1]
                and any(u["uuid"] == s["uuid"] and not u["is_deleted"] for u in state.users)
            ][:1]
        elif "FROM TEACHER_YEARLY_ASSIGNMENTS TYA" in norm and "FOR SHARE" in norm:
            self._results = [
                dict(a, class_no=a.get("class"))
                for a in state.teacher_yearly_assignments
                if a["teacher_id"] == params[0]
                and a["year_id"] == params[1]
                and a["is_active"]
                and any(t["teachers_id"] == params[0] and not t["is_deleted"] for t in state.teachers)
            ][:1]
        elif "SELECT YEAR_ID, YEAR FROM ACADEMIC_YEARS" in norm:
            self._results = [
                y.copy()
                for y in state.academic_years
                if y["status"] == "ACTIVE" and (params[0] is None or y["year_id"] == params[0])
            ]
        elif "SELECT S.STUDENT_ID FROM STUDENTS S JOIN STUDENT_ACADEMIC_RECORDS" in norm:
            self._results = [
                {"student_id": s["student_id"]}
                for s in state.students
                if s["student_id"] == params[0]
                and not s["is_deleted"]
                and s["enrollment_status"] in {"ENROLLED", "RETAINED"}
                and any(
                    r["student_id"] == s["student_id"] and r["year_id"] == params[1]
                    for r in state.student_academic_records
                )
            ]
        elif "INSERT INTO VOLUNTEER_PLANS" in norm:
            names = (
                "student_id",
                "year_id",
                "title",
                "location_type",
                "category",
                "organization",
                "start_date",
                "end_date",
                "estimated_hours",
                "is_holiday",
                "has_no_classes",
                "special_reason",
                "plan_content",
                "file_path",
                "original_filename",
            )
            self.lastrowid = max((p["plan_id"] for p in state.volunteer_plans), default=0) + 1
            state.volunteer_plans.append(
                {
                    **dict(zip(names, params)),
                    "plan_id": self.lastrowid,
                    "status": "SUBMITTED",
                    "version": 1,
                    "is_deleted": False,
                    "reviewer_id": None,
                    "review_comment": None,
                    "reviewed_at": None,
                    "created_at": datetime(2026, 12, 11),
                    "updated_at": datetime(2026, 12, 11),
                }
            )
            self.rowcount = 1
        elif "FROM TEACHER_YEARLY_ASSIGNMENTS TYA" in norm and "COALESCE" in norm:
            if len(params) == 1:
                self._results = [
                    a.copy()
                    for a in state.teacher_yearly_assignments
                    if a["teacher_id"] == params[0]
                    and a["is_active"]
                    and a["position"] in {"정담임", "부담임"}
                    and any(
                        y["year_id"] == a["year_id"] and y["status"] in {"ACTIVE", "GRACE_PERIOD", "CLOSED"}
                        for y in state.academic_years
                    )
                    and any(t["teachers_id"] == a["teacher_id"] and not t["is_deleted"] for t in state.teachers)
                ]
                for a in self._results:
                    a["class_no"] = a.get("class")
                return
            teacher_id, requested_year = params
            chosen = max(
                state.academic_years,
                key=lambda y: (y["status"] == "ACTIVE", y["status"] == "GRACE_PERIOD", y["year"]),
            )
            target_year = requested_year if requested_year is not None else chosen["year"]
            yid = next((y["year_id"] for y in state.academic_years if y["year"] == target_year), None)
            self._results = [
                dict(a, class_no=a.get("class"))
                for a in state.teacher_yearly_assignments
                if a["teacher_id"] == teacher_id
                and a["year_id"] == yid
                and a["is_active"]
                and any(t["teachers_id"] == teacher_id and not t["is_deleted"] for t in state.teachers)
            ][:1]
        elif "FROM VOLUNTEER_PLANS VP" in norm:
            detail = "VP.PLAN_ID = %S" in norm
            if detail:
                plan_id, role, _, own_id, _, tid = params
                sid, status, year = None, None, None
            else:
                sid, _, status, _, year, _, role, _, own_id, _, tid = params[:11]
                plan_id = None
            rows = []
            for plan in state.volunteer_plans:
                student = next(s for s in state.students if s["student_id"] == plan["student_id"])
                user = next(u for u in state.users if u["uuid"] == student["uuid"])
                ay = next(y for y in state.academic_years if y["year_id"] == plan["year_id"])
                if plan["is_deleted"] or student["is_deleted"] or user["is_deleted"]:
                    continue
                if plan_id is not None and plan["plan_id"] != plan_id:
                    continue
                if (
                    (sid and sid != plan["student_id"])
                    or (status and status != plan["status"])
                    or (year and year != ay["year"])
                ):
                    continue
                if role == "student" and plan["student_id"] != own_id:
                    continue
                if role == "teacher" and not any(
                    a["teacher_id"] == tid
                    and a["year_id"] == plan["year_id"]
                    and a["is_active"]
                    and a["position"] in {"정담임", "부담임"}
                    and any(
                        r["student_id"] == plan["student_id"]
                        and r["year_id"] == plan["year_id"]
                        and r["grade"] == a["grade"]
                        and r["class"] == a["class"]
                        for r in state.student_academic_records
                    )
                    for a in state.teacher_yearly_assignments
                ):
                    continue
                rows.append(plan.copy())
            if detail:
                self._results = rows[:1]
            elif "COUNT(*)" in norm:
                self._results = [{"total": len(rows)}]
            else:
                self._results = sorted(rows, key=lambda p: -p["plan_id"])[params[12] : params[12] + params[11]]
        elif "FROM VOLUNTEER_PLANS WHERE PLAN_ID" in norm:
            self._results = [
                p.copy()
                for p in state.volunteer_plans
                if p["plan_id"] == params[0] and ("IS_DELETED = FALSE" not in norm or not p["is_deleted"])
            ]
        elif "FROM VOLUNTEER_RECORDS WHERE PLAN_ID" in norm:
            self._results = [
                r.copy() for r in state.volunteer_records if r["plan_id"] == params[0] and not r["is_deleted"]
            ][:1]
        elif norm.startswith("UPDATE VOLUNTEER_PLANS"):
            pid, version = params[-2:]
            row = next(
                (
                    p
                    for p in state.volunteer_plans
                    if p["plan_id"] == pid and p["version"] == version and not p["is_deleted"]
                ),
                None,
            )
            if row is None:
                return
            if "IS_DELETED = TRUE" in norm:
                row.update(status="CANCELLED", is_deleted=True)
            elif "REVIEWED_AT = NOW()" in norm:
                row.update(
                    status=params[0],
                    review_comment=params[1],
                    reviewer_id=params[2],
                    reviewed_at=datetime(2026, 12, 11),
                )
            else:
                row.update(
                    title=params[0],
                    organization=params[1],
                    estimated_hours=params[2],
                    plan_content=params[3],
                    status="SUBMITTED",
                    reviewer_id=None,
                    review_comment=None,
                    reviewed_at=None,
                )
            row["version"] += 1
            self.rowcount = 1
        else:
            await super().execute(sql, params)


class PlanConn(FakeConn):
    fail_audit = False

    def __init__(self, state):
        super().__init__(state)
        self.queries = []
        self.on_begin = None

    def cursor(self, *args, **kwargs):
        return PlanCursor(self)

    async def autocommit(self, enabled):
        if not enabled and self.on_begin is not None:
            hook, self.on_begin = self.on_begin, None
            hook()
        await super().autocommit(enabled)
        if not enabled and self._snapshot is not None:
            self._snapshot["system_audit_logs"] = copy.deepcopy(self.state.system_audit_logs)


@pytest.fixture
def plan_conn(db_state):
    return PlanConn(db_state)


@pytest_asyncio.fixture
async def client(plan_conn, redis_wrapper, raw_redis, tmp_path, monkeypatch):
    cfg = get_settings()
    monkeypatch.setattr(cfg, "UPLOAD_ROOT", str(tmp_path))
    monkeypatch.setattr(cfg, "UPLOAD_DIR", str(tmp_path))

    async def db():
        yield plan_conn

    async def redis():
        yield redis_wrapper

    plan_conn.sessions = 0

    @asynccontextmanager
    async def database():
        plan_conn.sessions += 1
        try:
            yield plan_conn
        finally:
            plan_conn.sessions -= 1

    original_eval = raw_redis.eval
    lua_lock = asyncio.Lock()

    async def eval_plan_quota(script, numkeys, *args):
        raw_redis._maybe_fail()
        async with lua_lock:
            if "PLAN_UPLOAD_RESERVE" in script:
                key, receipt, amount, limit, ttl = args
                result = await original_eval(script, 1, key, amount, limit, ttl)
                if result >= 0:
                    raw_redis._store[receipt] = (str(amount), raw_redis._store[key][1])
                return result
            if "PLAN_UPLOAD_REFUND" in script:
                key, receipt = args
                raw_redis._purge_if_expired(receipt)
                value = raw_redis._store.pop(receipt, None)
                if value is None:
                    return 0
                raw_redis._purge_if_expired(key)
                if key in raw_redis._store:
                    current, exp = raw_redis._store[key]
                    raw_redis._store[key] = (str(max(0, int(current) - int(value[0]))), exp)
                return 1
            return await original_eval(script, numkeys, *args)

    monkeypatch.setattr(raw_redis, "eval", eval_plan_quota)
    app.dependency_overrides[get_plan_database] = lambda: database
    app.dependency_overrides[get_db] = db
    app.dependency_overrides[get_redis] = redis
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, raise_app_exceptions=False), base_url="http://testserver"
        ) as c:
            yield c
    finally:
        app.dependency_overrides.clear()


@pytest.mark.security
async def test_plan_lifecycle_and_optimistic_lock(client, db_state):
    s = headers(db_state)
    teacher = headers(db_state, "homeroom21")
    r = await client.post(BASE, headers=s, data=form(), files={"file": ("plan.txt", b"safe plan", "text/plain")})
    assert r.status_code == 201, r.text
    data = r.json()["data"]
    pid = data["plan_id"]
    assert data["has_attachment"] and data["version"] == 1
    assert data["created_at"].endswith("+09:00")
    assert "file_path" not in data and "original_filename" not in data
    r = await client.patch(
        f"{BASE}/{pid}/review",
        headers=teacher,
        json={"status": "REJECTED", "version": 1, "review_comment": "계획 보완"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["data"]["version"] == 2
    stale = await client.patch(f"{BASE}/{pid}", headers=s, json={"version": 1, "title": "변경"})
    assert stale.status_code == 409
    assert stale.json()["code"] == "OPTIMISTIC_LOCK_CONFLICT"
    changed = await client.patch(
        f"{BASE}/{pid}", headers=s, json={"version": 2, "activity_name": "보완 계획", "expected_hours": 1.5}
    )
    assert changed.status_code == 200, changed.text
    assert changed.json()["data"]["status"] == "SUBMITTED"
    assert changed.json()["data"]["review_comment"] is None
    approved = await client.patch(f"{BASE}/{pid}/review", headers=teacher, json={"status": "APPROVED", "version": 3})
    assert approved.status_code == 200, approved.text
    blocked = await client.patch(f"{BASE}/{pid}", headers=s, json={"version": 4, "title": "변경"})
    assert blocked.status_code == 400
    deleted = await client.delete(f"{BASE}/{pid}?version=4", headers=s)
    assert deleted.status_code == 409
    detail = await client.get(f"{BASE}/{pid}", headers=teacher)
    assert detail.status_code == 200 and detail.json()["data"]["status"] == "APPROVED"


@pytest.mark.security
async def test_idor_class_scope_and_role_guards(client, db_state):
    s = headers(db_state)
    other = headers(db_state, "student22")
    teacher = headers(db_state, "homeroom21")
    general = headers(db_state, "normal_t")
    admin = headers(db_state, "admin01")
    pid = (await client.post(BASE, headers=s, data=form())).json()["data"]["plan_id"]
    for method, url, payload in (
        ("GET", f"{BASE}/{pid}", None),
        ("PATCH", f"{BASE}/{pid}", {"version": 1, "title": "침입"}),
        ("DELETE", f"{BASE}/{pid}?version=1", None),
    ):
        r = await client.request(method, url, headers=other, json=payload)
        assert r.status_code == 404, r.text
    other_pid = (await client.post(BASE, headers=other, data=form())).json()["data"]["plan_id"]
    r = await client.get(f"{BASE}/{other_pid}", headers=teacher)
    assert r.status_code == 404 and r.json()["code"] == "NOT_FOUND"
    r = await client.get(f"{BASE}?student_id=102", headers=teacher)
    assert r.status_code == 200 and r.json()["data"]["items"] == []
    for actor in (s, general):
        r = await client.patch(f"{BASE}/{pid}/review", headers=actor, json={"status": "APPROVED", "version": 1})
        assert r.status_code == 403
    for actor in (teacher, admin):
        r = await client.post(BASE, headers=actor, data=form())
        assert r.status_code == 403
    r = await client.patch(f"{BASE}/{pid}/review", headers=admin, json={"status": "APPROVED", "version": 1})
    assert r.status_code == 200, r.text


@pytest.mark.security
@pytest.mark.parametrize("injected", ["student_id", "year_id", "status", "reviewer_id", "file_path", "is_deleted"])
async def test_form_mass_assignment_rejected(client, db_state, injected):
    r = await client.post(BASE, headers=headers(db_state), data=form(**{injected: "1"}))
    assert r.status_code == 400 and r.json()["code"] == "VALIDATION_ERROR", r.text
    assert not db_state.volunteer_plans


@pytest.mark.security
async def test_json_mass_assignment_and_null_rejected(client, db_state):
    s = headers(db_state)
    pid = (await client.post(BASE, headers=s, data=form())).json()["data"]["plan_id"]
    for payload in (
        {"version": 1, "status": "APPROVED"},
        {"version": 1, "estimated_hours": None},
        {"version": 1},
        {"title": "버전 누락"},
    ):
        r = await client.patch(f"{BASE}/{pid}", headers=s, json=payload)
        assert r.status_code == 400, r.text
    assert (await client.delete(f"{BASE}/{pid}", headers=s)).status_code == 400


@pytest.mark.security
async def test_pagination_filters_no_cross_class_leak(client, db_state):
    for login in ("student21", "student22"):
        await client.post(BASE, headers=headers(db_state, login), data=form())
    for login, count in (("student21", 1), ("homeroom21", 1), ("admin01", 2)):
        r = await client.get(BASE, headers=headers(db_state, login))
        assert r.status_code == 200, r.text
        assert r.json()["data"]["total"] == count
        assert len(r.json()["data"]["items"]) == count
        assert r.json()["metadata"]["total_elements"] == count
    s = headers(db_state)
    assert (await client.get(BASE + "?status=REJECTED", headers=s)).json()["data"]["total"] == 0
    assert (await client.get(BASE + "?year=2025", headers=s)).json()["data"]["total"] == 0
    assert (await client.get(BASE + "?page=10001", headers=s)).status_code == 400
    assert (await client.get(BASE + "?student_id=102", headers=s)).status_code == 403


@pytest.mark.security
async def test_auth_must_change_and_redis_fail_closed(client, db_state, raw_redis):
    assert (await client.get(BASE)).status_code == 401
    user = next(u for u in db_state.users if u["id"] == "student21")
    s = headers(db_state)
    user["must_change_password"] = True
    assert (await client.post(BASE, headers=s, data=form())).json()["code"] == "MUST_CHANGE_PASSWORD"
    user["must_change_password"] = False
    raw_redis.fail_with = ConnectionError("redis unavailable")
    r = await client.get(BASE, headers=s)
    assert r.status_code == 503, r.text
    assert not db_state.volunteer_plans


@pytest.mark.security
async def test_audit_failure_rolls_back_and_removes_uploaded_file(client, db_state, plan_conn, tmp_path):
    plan_conn.fail_audit = True
    r = await client.post(
        BASE, headers=headers(db_state), data=form(), files={"file": ("safe.txt", b"safe text", "text/plain")}
    )
    assert r.status_code == 500, r.text
    assert not db_state.volunteer_plans
    assert not [p for p in tmp_path.rglob("*") if p.is_file()]
    assert plan_conn._autocommit is True


@pytest.mark.security
async def test_upload_magic_traversal_and_daily_limits(client, db_state):
    s = headers(db_state)
    for filename, content in (
        ("bad.pdf", b"not pdf"),
        ("bad.exe", b"MZ malicious"),
    ):
        r = await client.post(BASE, headers=s, data=form(), files={"file": (filename, content)})
        assert r.status_code == 400, r.text
    for changes, code in (
        ({"estimated_hours": "2.5"}, "VOLUNTEER_DAILY_LIMIT_EXCEEDED"),
        ({"estimated_hours": "8.5", "is_holiday": "true"}, "VOLUNTEER_DAILY_LIMIT_EXCEEDED"),
        ({"estimated_hours": "NaN"}, "VALIDATION_ERROR"),
        ({"estimated_hours": "0.1"}, "VALIDATION_ERROR"),
        ({"end_date": "2026-12-13"}, "VALIDATION_ERROR"),
        ({"category": "DISCIPLINARY"}, "VALIDATION_ERROR"),
    ):
        r = await client.post(BASE, headers=s, data=form(**changes))
        assert r.status_code == 400 and r.json()["code"] == code, r.text
    ok = await client.post(BASE, headers=s, data=form(estimated_hours="8", special_reason="수업 후 특별 봉사"))
    assert ok.status_code == 201, ok.text


@pytest.mark.security
async def test_delete_soft_delete_and_stale_version(client, db_state):
    s = headers(db_state)
    pid = (await client.post(BASE, headers=s, data=form())).json()["data"]["plan_id"]
    assert (await client.delete(f"{BASE}/{pid}?version=2", headers=s)).status_code == 409
    assert (await client.delete(f"{BASE}/{pid}?version=1", headers=s)).status_code == 200
    assert db_state.volunteer_plans[0]["is_deleted"] is True
    assert db_state.volunteer_plans[0]["version"] == 2
    assert (await client.get(f"{BASE}/{pid}", headers=s)).status_code == 404


@pytest.mark.security
async def test_inactive_year_and_audit_failure_update(client, db_state, plan_conn):
    s = headers(db_state)
    pid = (await client.post(BASE, headers=s, data=form())).json()["data"]["plan_id"]
    plan_conn.fail_audit = True
    r = await client.patch(f"{BASE}/{pid}", headers=s, json={"version": 1, "title": "실패할 수정"})
    assert r.status_code == 500
    assert db_state.volunteer_plans[0]["title"] == form()["title"]
    assert db_state.volunteer_plans[0]["version"] == 1
    plan_conn.fail_audit = False
    db_state.academic_years[0]["status"] = "CLOSED"
    assert (await client.post(BASE, headers=s, data=form())).json()["code"] == "INACTIVE_YEAR"
    r = await client.patch(f"{BASE}/{pid}", headers=s, json={"version": 1, "title": "마감 후"})
    assert r.status_code == 400 and r.json()["code"] == "INACTIVE_YEAR"


@pytest.mark.parametrize(
    "start,end,hours,category,code",
    [
        (date(2026, 12, 14), date(2026, 12, 14), "2", "GENERAL", None),
        (date(2026, 12, 12), date(2026, 12, 12), "8", "GENERAL", None),
        (date(2026, 12, 12), date(2026, 12, 12), "8.5", "GENERAL", ErrorCode.VOLUNTEER_DAILY_LIMIT_EXCEEDED),
        (date(2026, 12, 12), date(2026, 12, 14), "18", "GENERAL", None),
        (
            date(2026, 12, 12),
            date(2026, 12, 16),
            "20.5",
            "ASSISTANT",
            ErrorCode.VOLUNTEER_ASSISTANT_SEMESTER_LIMIT_EXCEEDED,
        ),
    ],
)
def test_decimal_period_budget(start, end, hours, category, code):
    args = {
        "start_date": start,
        "end_date": end,
        "hours": Decimal(hours),
        "is_holiday": False,
        "has_no_classes": False,
        "special_reason": None,
        "category": category,
    }
    if code is None:
        validate_plan_hours(**args)
    else:
        with pytest.raises(AppException) as exc:
            validate_plan_hours(**args)
        assert exc.value.error_code == code


@pytest.mark.security
async def test_attachment_ticket_scope_and_one_time_download(client, db_state, tmp_path):
    owner = headers(db_state)
    r = await client.post(BASE, headers=owner, data=form(), files={"file": ("../../outside.txt", b"safe text")})
    assert r.status_code == 201, r.text
    attachment = r.json()["data"]["attachment_path"]
    assert attachment.startswith("/uploads/volunteer_plans/") and ".." not in attachment
    assert "outside" not in attachment
    assert len([p for p in tmp_path.rglob("*") if p.is_file()]) == 1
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
    assert downloaded.status_code == 200 and downloaded.content == b"safe text"
    assert downloaded.headers["X-Content-Type-Options"] == "nosniff"
    assert (await client.get(url)).status_code == 401


@pytest.mark.security
async def test_shared_upload_quota_and_atomic_overflow_cleanup(client, db_state, raw_redis, tmp_path):
    import asyncio

    user = next(u for u in db_state.users if u["id"] == "student21")
    key = "quota:upload:bytes:" + user["uuid"]
    await raw_redis.set(key, str(500 * 1024 * 1024 - 10))
    responses = await asyncio.gather(
        *(
            client.post(BASE, headers=headers(db_state), data=form(), files={"file": ("safe.txt", b"12345678")})
            for _ in range(2)
        )
    )
    assert sorted(r.status_code for r in responses) == [201, 429]
    assert int(await raw_redis.get(key)) == 500 * 1024 * 1024 - 2
    assert len([p for p in tmp_path.rglob("*") if p.is_file()]) == 1


@pytest.mark.security
async def test_graduated_students_are_read_only(client, db_state):
    s = headers(db_state)
    pid = (await client.post(BASE, headers=s, data=form())).json()["data"]["plan_id"]
    db_state.students[0]["enrollment_status"] = "GRADUATED"
    assert (await client.get(f"{BASE}/{pid}", headers=s)).status_code == 200
    assert (await client.patch(f"{BASE}/{pid}", headers=s, json={"version": 1, "title": "차단"})).status_code == 403
    assert (await client.post(BASE, headers=s, data=form())).status_code == 403


@pytest.mark.security
async def test_linked_record_prevents_plan_deletion(client, db_state):
    s = headers(db_state)
    pid = (await client.post(BASE, headers=s, data=form())).json()["data"]["plan_id"]
    db_state.volunteer_records.append({"volunteer_id": 1, "plan_id": pid, "is_deleted": False})
    r = await client.delete(f"{BASE}/{pid}?version=1", headers=s)
    assert r.status_code == 409 and r.json()["code"] == "CONFLICT"
    assert db_state.volunteer_plans[0]["version"] == 1


def test_utc_database_timestamps_convert_to_kst():
    from schemas.volunteer_plans import PlanView

    # core/database.py 세션은 UTC이며 DATETIME 값에는 tzinfo가 없습니다.
    converted = PlanView.normalize_kst(datetime(2026, 12, 14, 0, 0))
    assert converted.isoformat() == "2026-12-14T09:00:00+09:00"


def test_part_c_openapi_contract_matches_implemented_operations():
    from pathlib import Path

    import yaml

    contract = yaml.safe_load(Path("docs/openapi_v2.yaml").read_text())
    runtime = app.openapi()
    schemas = contract["components"]["schemas"]
    for path, methods in (
        ("/volunteer/plans", ("post", "get")),
        ("/volunteer/plans/{plan_id}", ("get", "patch", "delete")),
        ("/volunteer/plans/{plan_id}/review", ("patch",)),
    ):
        for method in methods:
            assert method in contract["paths"][path]
            assert method in runtime["paths"]["/api/v2" + path]
    for name in ("PartCPlanCreate", "PartCPlanUpdate", "PartCPlanReview"):
        assert schemas[name]["additionalProperties"] is False
    assert "version" in schemas["PartCPlanUpdate"]["required"]
    assert "version" in schemas["PartCPlanReview"]["required"]
    assert "DISCIPLINARY" not in schemas["PartCPlanCreate"]["properties"]["category"]["enum"]
    assert "attachment_path" in schemas["PartCPlanView"]["properties"]


@pytest.mark.security
async def test_attachment_io_has_no_db_session_or_transaction(client, db_state, plan_conn, monkeypatch):
    from services import volunteer_plans as service

    actual = service.save_plan_attachment
    observed = []

    async def outside_database(*args):
        observed.append((plan_conn.sessions, plan_conn._autocommit))
        return await actual(*args)

    monkeypatch.setattr(service, "save_plan_attachment", outside_database)
    r = await client.post(BASE, headers=headers(db_state), data=form(), files={"file": ("plan.txt", b"plan")})
    assert r.status_code == 201, r.text
    assert observed == [(0, True)]


@pytest.mark.security
async def test_failed_creation_refunds_only_own_bytes(client, db_state, plan_conn, raw_redis, tmp_path):
    user = next(u for u in db_state.users if u["id"] == "student21")
    key = "quota:upload:bytes:" + user["uuid"]
    await raw_redis.set(key, "100")
    plan_conn.fail_audit = True
    r = await client.post(BASE, headers=headers(db_state), data=form(), files={"file": ("plan.txt", b"plan")})
    assert r.status_code == 500
    assert await raw_redis.get(key) == "100"
    assert not [p for p in tmp_path.rglob("*") if p.is_file()]
    assert not db_state.volunteer_plans


@pytest.mark.security
async def test_deleted_student_and_user_plans_are_filtered(client, db_state):
    s = headers(db_state)
    await client.post(BASE, headers=s, data=form())
    await client.post(BASE, headers=headers(db_state, "student22"), data=form())
    db_state.students[1]["is_deleted"] = True
    r = await client.get(BASE, headers=headers(db_state, "admin01"))
    assert r.status_code == 200 and r.json()["data"]["total"] == 1
    db_state.students[1]["is_deleted"] = False
    next(u for u in db_state.users if u["id"] == "student22")["is_deleted"] = True
    r = await client.get(BASE, headers=headers(db_state, "admin01"))
    assert r.status_code == 200 and r.json()["data"]["total"] == 1


@pytest.mark.security
async def test_hundred_rows_use_constant_sql_and_real_transition_assignment(client, db_state, plan_conn):
    await client.post(BASE, headers=headers(db_state), data=form())
    original = db_state.volunteer_plans[0]
    db_state.volunteer_plans[:] = [dict(original, plan_id=i + 1) for i in range(100)]
    # 활성 연도가 없어 Actor에 일반교사/학급 없음이 로드되어도 실제 배정은 유효합니다.
    db_state.academic_years[0]["status"] = "GRACE_PERIOD"
    db_state.academic_years[0]["is_activated"] = False
    db_state.teachers[0].update(position="일반교사", grade=None, **{"class": None})
    start = len(plan_conn.queries)
    r = await client.get(BASE + "?size=100", headers=headers(db_state, "homeroom21"))
    assert r.status_code == 200, r.text
    assert len(r.json()["data"]["items"]) == 100
    calls = plan_conn.queries[start:]
    # 파싱 전 인증 + 핸들러의 최신 인증을 포함하며 행 수와 무관합니다.
    db_state.volunteer_plans[:] = db_state.volunteer_plans[:1]
    start = len(plan_conn.queries)
    single = await client.get(BASE + "?size=100", headers=headers(db_state, "homeroom21"))
    assert single.status_code == 200
    assert len(single.json()["data"]["items"]) == 1
    assert len(calls) == len(plan_conn.queries[start:])
    assert not any("FROM STUDENT_ACADEMIC_RECORDS SAR JOIN ACADEMIC_YEARS" in q for q in calls)


@pytest.mark.security
async def test_missing_and_inaccessible_plans_have_identical_responses(client, db_state):
    pid = (await client.post(BASE, headers=headers(db_state), data=form())).json()["data"]["plan_id"]
    other = headers(db_state, "student22")
    missing = await client.get(BASE + "/2147483647", headers=other)
    hidden = await client.get(f"{BASE}/{pid}", headers=other)
    assert missing.status_code == hidden.status_code == 404
    assert missing.json() == hidden.json()
    general = headers(db_state, "normal_t")
    for path in (f"{BASE}/{pid}/review", BASE + "/2147483647/review"):
        r = await client.patch(path, headers=general, json={"version": 1, "status": "APPROVED"})
        assert r.status_code == 403 and r.json()["code"] == "FORBIDDEN_CLASS_ACCESS"
    for sid in (101, 2147483647):
        r = await client.get(BASE + f"?student_id={sid}", headers=general)
        assert r.status_code == 403 and r.json()["code"] == "FORBIDDEN_CLASS_ACCESS"


@pytest.mark.security
@pytest.mark.parametrize(
    "method,path,login",
    [
        ("POST", BASE, "student21"),
        ("GET", BASE, "student21"),
        ("GET", BASE + "/123", "student21"),
        ("PATCH", BASE + "/123", "student21"),
        ("DELETE", BASE + "/123?version=1", "student21"),
        ("PATCH", BASE + "/123/review", "homeroom21"),
    ],
)
async def test_all_endpoints_share_rate_limit_before_plan_sql(
    client, db_state, raw_redis, plan_conn, method, path, login
):
    actor = next(u for u in db_state.users if u["id"] == login)
    await raw_redis.set("rl:volunteer:requests:" + actor["uuid"], "60")
    start = len(plan_conn.queries)
    kwargs = (
        {"data": form()}
        if method == "POST"
        else (
            {"json": {"status": "APPROVED", "version": 1}}
            if path.endswith("review")
            else {"json": {"version": 1, "title": "수정"}}
            if method == "PATCH"
            else {}
        )
    )
    r = await client.request(method, path, headers=headers(db_state, login), **kwargs)
    assert r.status_code == 429 and r.json()["code"] == "RATE_LIMIT_EXCEEDED", r.text
    assert not any("VOLUNTEER_PLANS" in q or "INSERT INTO SYSTEM_AUDIT_LOGS" in q for q in plan_conn.queries[start:])


@pytest.mark.security
async def test_get_audit_is_bounded_and_contains_ip_and_context(client, db_state, raw_redis):
    s = headers(db_state)
    pid = (await client.post(BASE, headers=s, data=form())).json()["data"]["plan_id"]
    uid = next(u["uuid"] for u in db_state.users if u["id"] == "student21")
    await raw_redis.set("rl:volunteer:requests:" + uid, "59")
    before = len(db_state.system_audit_logs)
    h = {**s, "X-Request-ID": "partc-audit-001"}
    assert (await client.get(f"{BASE}/{pid}", headers=h)).status_code == 200
    assert (await client.get(f"{BASE}/{pid}", headers=h)).status_code == 429
    logs = db_state.system_audit_logs[before:]
    assert len(logs) == 1
    assert logs[0]["ip_address"] == "127.0.0.1"
    import json

    detail = json.loads(logs[0]["details"])
    assert detail["request_id"] == "partc-audit-001" and detail["method"] == "GET"
    assert detail["student_id"] == 101 and detail["version"] == 1


@pytest.mark.security
async def test_pure_admin_review_is_traced_in_same_transaction(client, db_state):
    import json

    admin_uuid = next(u["uuid"] for u in db_state.users if u["id"] == "admin01")
    db_state.teachers[:] = [t for t in db_state.teachers if t["uuid"] != admin_uuid]

    pid = (await client.post(BASE, headers=headers(db_state), data=form())).json()["data"]["plan_id"]
    r = await client.patch(
        f"{BASE}/{pid}/review", headers=headers(db_state, "admin01"), json={"status": "APPROVED", "version": 1}
    )
    assert r.status_code == 200, r.text
    log = next(a for a in db_state.system_audit_logs if a["action_type"] == "VOLUNTEER_PLAN_REVIEW")
    actor_uuid = next(u["uuid"] for u in db_state.users if u["id"] == "admin01")
    detail = json.loads(log["details"])
    assert log["actor_uuid"] == detail["reviewer_uuid"] == actor_uuid
    assert log["target_id"] == str(pid) and log["ip_address"]
    assert detail["before"] == {"status": "SUBMITTED", "version": 1}
    assert detail["after"] == {"status": "APPROVED", "version": 2}
    assert db_state.volunteer_plans[0]["reviewer_id"] is None  # 교사 FK에 관리자 UUID를 주입하지 않습니다.


@pytest.mark.security
async def test_assignment_revoked_before_mutation_lock_blocks_write(client, db_state, plan_conn):
    pid = (await client.post(BASE, headers=headers(db_state), data=form())).json()["data"]["plan_id"]
    plan_conn.on_begin = lambda: db_state.teacher_yearly_assignments[0].update(is_active=False)
    r = await client.patch(
        f"{BASE}/{pid}/review", headers=headers(db_state, "homeroom21"), json={"status": "APPROVED", "version": 1}
    )
    assert r.status_code == 404, r.text
    assert db_state.volunteer_plans[0]["status"] == "SUBMITTED"
    assert not any(a["action_type"] == "VOLUNTEER_PLAN_REVIEW" for a in db_state.system_audit_logs)


@pytest.mark.security
async def test_grace_review_and_admin_cleanup_of_graduated_plan(client, db_state):
    pid = (await client.post(BASE, headers=headers(db_state), data=form())).json()["data"]["plan_id"]
    db_state.academic_years[0]["status"] = "GRACE_PERIOD"
    r = await client.patch(
        f"{BASE}/{pid}/review", headers=headers(db_state, "homeroom21"), json={"status": "REJECTED", "version": 1}
    )
    assert r.status_code == 200, r.text
    db_state.students[0]["enrollment_status"] = "GRADUATED"
    db_state.academic_years[0]["status"] = "CLOSED"
    r = await client.delete(f"{BASE}/{pid}?version=2", headers=headers(db_state, "admin01"))
    assert r.status_code == 200, r.text
    assert db_state.volunteer_plans[0]["is_deleted"] is True


async def test_hours_response_is_json_number(client, db_state):
    r = await client.post(BASE, headers=headers(db_state), data=form(estimated_hours="1.5"))
    assert r.status_code == 201, r.text
    assert isinstance(r.json()["data"]["estimated_hours"], (int, float))
    assert r.json()["data"]["estimated_hours"] == 1.5
    generated = app.openapi()["components"]["schemas"]["PlanView"]["properties"]["estimated_hours"]
    assert generated["type"] == "number"


@pytest.mark.security
async def test_invalid_inputs_consume_budget_before_multipart_parsing(client, db_state, raw_redis, monkeypatch):
    from starlette.requests import Request

    uid = next(u["uuid"] for u in db_state.users if u["id"] == "student21")
    key = "rl:volunteer:requests:" + uid
    r = await client.get(BASE + "?page=0", headers=headers(db_state))
    assert r.status_code == 400
    assert await raw_redis.get(key) == "1"
    r = await client.post(
        BASE, headers=headers(db_state), data=form(evil="injected"), files={"file": ("safe.txt", b"safe")}
    )
    assert r.status_code == 400
    assert await raw_redis.get(key) == "2"
    await raw_redis.set(key, "60")

    async def forbidden_form(*args, **kwargs):
        pytest.fail("multipart parser must not run after the budget is exhausted")

    monkeypatch.setattr(Request, "form", forbidden_form)
    r = await client.post(
        BASE, headers=headers(db_state), data=form(evil="injected"), files={"file": ("safe.txt", b"safe")}
    )
    assert r.status_code == 429 and r.json()["code"] == "RATE_LIMIT_EXCEEDED"


@pytest.mark.security
@pytest.mark.parametrize("chunked", [False, True])
async def test_plan_body_limit_before_storage(client, db_state, monkeypatch, chunked):
    from routers import volunteer_guard

    monkeypatch.setattr(volunteer_guard, "MAX_PLAN_BODY", 32)
    payload = b'{"version":1,"title":"' + b"a" * 64 + b'"}'

    async def chunks():
        yield payload[:16]
        yield payload[16:]

    r = await client.patch(
        BASE + "/1",
        headers={**headers(db_state), "Content-Type": "application/json"},
        content=chunks() if chunked else payload,
    )
    assert r.json()["code"] == "FILE_TOO_LARGE", r.text
    assert not db_state.volunteer_plans


@pytest.mark.security
@pytest.mark.parametrize("commit_persisted", [False, True])
async def test_uncertain_commit_preserves_attachment_and_quota(
    client, db_state, plan_conn, raw_redis, tmp_path, monkeypatch, commit_persisted
):
    original = plan_conn.commit

    async def lost_ack():
        if commit_persisted:
            await original()
        raise ConnectionError("commit acknowledgement lost")

    monkeypatch.setattr(plan_conn, "commit", lost_ack)
    r = await client.post(
        BASE, headers=headers(db_state), data=form(), files={"file": ("safe.txt", b"safe plan", "text/plain")}
    )
    assert r.status_code == 500 and r.json()["code"] == "INTERNAL_SERVER_ERROR"
    assert len(db_state.volunteer_plans) == int(commit_persisted)
    assert len(db_state.system_audit_logs) == int(commit_persisted)
    assert len([p for p in tmp_path.rglob("*") if p.is_file()]) == 1
    uid = next(u["uuid"] for u in db_state.users if u["id"] == "student21")
    assert int(await raw_redis.get("quota:upload:bytes:" + uid)) == len(b"safe plan")


@pytest.mark.security
@pytest.mark.parametrize(
    "enrollment,assignment_active,expected",
    [
        ("ENROLLED", True, 200),
        ("TRANSFERRED_OUT", True, 403),
        ("ENROLLED", False, 404),
    ],
)
async def test_promoted_previous_year_grace_review(client, db_state, enrollment, assignment_active, expected):
    pid = (await client.post(BASE, headers=headers(db_state), data=form())).json()["data"]["plan_id"]
    db_state.academic_years[0].update(status="GRACE_PERIOD", is_activated=False)
    db_state.student_academic_records[0]["record_status"] = "PROMOTED"
    db_state.students[0]["enrollment_status"] = enrollment
    db_state.teacher_yearly_assignments[0]["is_active"] = assignment_active
    db_state.academic_years.append({"year_id": 3, "year": 2027, "status": "ACTIVE", "is_activated": True})
    db_state.student_academic_records.append(
        {
            "record_id": 3,
            "student_id": 101,
            "year_id": 3,
            "grade": 3,
            "class": 1,
            "number": 5,
            "record_status": "ACTIVE",
        }
    )
    db_state.teacher_yearly_assignments.append(
        {
            "assignment_id": 2,
            "teacher_id": 11,
            "year_id": 3,
            "position": "정담임",
            "grade": 3,
            "class": 1,
            "is_active": True,
        }
    )
    r = await client.patch(
        f"{BASE}/{pid}/review", headers=headers(db_state, "homeroom21"), json={"status": "APPROVED", "version": 1}
    )
    assert r.status_code == expected, r.text
    assert db_state.volunteer_plans[0]["version"] == (2 if expected == 200 else 1)


@pytest.mark.security
async def test_oversized_chunked_multipart_closes_parser_tempfile(client, db_state, monkeypatch):
    import starlette.formparsers as parser

    from routers import volunteer_guard

    opened = []
    original = parser.SpooledTemporaryFile

    def tracked(*args, **kwargs):
        file = original(*args, **kwargs)
        opened.append(file)
        return file

    monkeypatch.setattr(parser, "SpooledTemporaryFile", tracked)
    monkeypatch.setattr(volunteer_guard, "MAX_PLAN_BODY", 256)

    async def chunks():
        yield (
            b'--boundary\r\nContent-Disposition: form-data; name="file"; filename="safe.txt"\r\n'
            b"Content-Type: text/plain\r\n\r\nsmall"
        )
        yield b"a" * 512 + b"\r\n--boundary--\r\n"

    r = await client.post(
        BASE, headers={**headers(db_state), "Content-Type": "multipart/form-data; boundary=boundary"}, content=chunks()
    )
    assert r.json()["code"] == "FILE_TOO_LARGE", r.text
    assert opened and all(file.closed for file in opened)
