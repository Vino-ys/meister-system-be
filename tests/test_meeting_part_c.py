"""Meeting Sprint Part C: 전교사/관리자 상벌점 부여, 수정/삭제 권한, 봉사 scope=all, NEIS 동명이인(1) 제거."""

from datetime import date, datetime
from decimal import Decimal

import openpyxl
import pytest
from test_points_batch import PointsConn, PointsCursor
from test_volunteer_neis_parser import NeisImportConn, _neis_header
from test_volunteer_plans import headers
from test_volunteer_records import client as record_client

from core.authorization import Actor
from core.exceptions import AppException
from services import points as points_service
from services import volunteer_imports
from services.volunteer_excel_parser import parse_excel

client = record_client
pytestmark = pytest.mark.security


class MeetingPointsCursor(PointsCursor):
    async def execute(self, sql, params=()):
        norm = " ".join(sql.upper().split())
        state = self.conn.state
        self._results, self.rowcount = [], 0
        if "SELECT S.STUDENT_ID FROM STUDENTS S JOIN USERS" in norm and len(params) == 1:
            (sid,) = params
            self._results = [
                {"student_id": sid}
                for s in state.students
                if s["student_id"] == sid
                and not s.get("is_deleted", False)
                and (s.get("retention_until") is None or s["retention_until"] >= points_service.kst_today())
                and any(u["uuid"] == s["uuid"] and not u.get("is_deleted", False) and u["role"] == 0 for u in state.users)
            ]
        elif "UPDATE MERITS SET POINTS=%S" in norm:
            pts, reason, occurred_at, pid, version = params
            for m in state.merits:
                if m["merits_point_id"] == pid and m["version"] == version and not m.get("is_deleted", False):
                    m.update(points=Decimal(str(pts)), reason=reason, occurred_at=occurred_at, version=version + 1)
                    self.rowcount = 1
        elif "UPDATE MERITS SET IS_DELETED=TRUE" in norm:
            pid = params[0]
            for m in state.merits:
                if m["merits_point_id"] == pid and not m.get("is_deleted", False):
                    m["is_deleted"] = True
                    self.rowcount = 1
        elif "SELECT COALESCE(T.IS_DELETED, FALSE) AS TEACHER_DELETED" in norm:
            tid = params[0]
            self._results = [
                {
                    "teacher_deleted": bool(t.get("is_deleted", False)),
                    "user_deleted": any(u["uuid"] == t["uuid"] and u.get("is_deleted", False) for u in state.users),
                }
                for t in state.teachers
                if t["teachers_id"] == tid
            ][:1]
        elif "SELECT YEAR_ID,YEAR,STATUS FROM ACADEMIC_YEARS WHERE YEAR_ID=%S" in norm:
            yid = params[0]
            self._results = [dict(y) for y in state.academic_years if y["year_id"] == yid][:1]
        elif "SELECT YEAR_ID,YEAR,STATUS FROM ACADEMIC_YEARS" in norm:
            req_year = params[0]
            if req_year is None:
                self._results = [dict(y) for y in state.academic_years if y["status"] == "ACTIVE"][:1]
            else:
                self._results = [dict(y) for y in state.academic_years if y["year"] == req_year][:1]
        elif "SELECT T.TEACHERS_ID,U.UUID FROM TEACHERS T JOIN USERS U" in norm:
            tid = params[0]
            self._results = [
                {"teachers_id": t["teachers_id"], "uuid": t["uuid"]}
                for t in state.teachers
                if t["teachers_id"] == tid
            ][:1]
        elif "FROM MERITS M JOIN STUDENTS S" in norm and "GROUP BY S.STUDENT_ID" in norm:
            # threshold_panel query
            yid = params[4]
            grade_filter = params[5]
            class_filter = params[7]
            level = params[9]
            grouped = {}
            for m in state.merits:
                if m["year_id"] != yid or m.get("is_deleted", False) or not m.get("is_reflected", True):
                    continue
                sid = m["student_id"]
                ar = next(
                    (r for r in state.student_academic_records if r["student_id"] == sid and r["year_id"] == yid),
                    None,
                )
                s = next((st for st in state.students if st["student_id"] == sid and not st.get("is_deleted")), None)
                if not ar or not s:
                    continue
                if grade_filter is not None and ar["grade"] != grade_filter:
                    continue
                if class_filter is not None and ar["class"] != class_filter:
                    continue
                entry = grouped.setdefault(
                    sid,
                    {
                        "student_id": sid,
                        "name": s["name"],
                        "grade": ar["grade"],
                        "class_no": ar["class"],
                        "student_number": ar["grade"] * 1000 + ar["class"] * 100 + ar["number"],
                        "demerit_points": Decimal(0),
                        "merit_points": Decimal(0),
                        "last_demerit_date": None,
                        "homeroom_notified": False,
                    },
                )
                if m["type"] == "-":
                    entry["demerit_points"] += abs(Decimal(str(m["points"])))
                    entry["last_demerit_date"] = max(
                        entry["last_demerit_date"] or m["occurred_at"], m["occurred_at"]
                    )
                else:
                    entry["merit_points"] += abs(Decimal(str(m["points"])))
            self._results = [
                v for v in grouped.values() if v["demerit_points"] - v["merit_points"] >= level
            ]
        else:
            return await super().execute(sql, params)
        self.conn.queries.append(norm)


class MeetingPointsConn(PointsConn):
    def cursor(self, *args, **kwargs):
        return MeetingPointsCursor(self)


@pytest.fixture
def plan_conn(db_state):
    db_state.merits.clear()
    db_state.merits_log.clear()
    db_state.notifications.clear()
    return MeetingPointsConn(db_state)


@pytest.fixture(autouse=True)
def fixed_today(monkeypatch):
    monkeypatch.setattr(points_service, "kst_today", lambda: date(2026, 12, 20))


async def test_any_teacher_and_admin_can_grant_points_cross_class(client, db_state):
    # Non-homeroom teacher (normal_t) grants to student 101 and 102
    r1 = await client.post(
        "/api/v2/points",
        headers=headers(db_state, "normal_t"),
        json={"student_id": 101, "rule_code": "MR-01", "reason": "수업 태도 우수", "occurred_at": "2026-12-14"},
    )
    assert r1.status_code == 201, r1.text

    # Homeroom teacher of 2-1 (homeroom21) grants cross-class to student 102 (2-2)
    r2 = await client.post(
        "/api/v2/points",
        headers=headers(db_state, "homeroom21"),
        json={"student_id": 102, "rule_code": "MR-01", "reason": "교내 봉사 우수", "occurred_at": "2026-12-14"},
    )
    assert r2.status_code == 201, r2.text

    # Admin grants single and batch points
    r3 = await client.post(
        "/api/v2/points",
        headers=headers(db_state, "admin01"),
        json={"student_id": 101, "rule_code": "DM-05", "reason": "규정 위반", "occurred_at": "2026-12-14"},
    )
    assert r3.status_code == 201, r3.text
    admin_pid = r3.json()["data"]["point_id"]
    admin_row = next(m for m in db_state.merits if m["merits_point_id"] == admin_pid)
    assert admin_row["teachers_id"] is None

    r4 = await client.post(
        "/api/v2/points/batch",
        headers=headers(db_state, "admin01"),
        json={"student_ids": [101, 102], "rule_code": "MR-01", "reason": "행사 참여", "occurred_at": "2026-12-14"},
    )
    assert r4.status_code == 201, r4.text
    assert r4.json()["data"]["success_count"] == 2

    # Student still forbidden
    assert (
        await client.post(
            "/api/v2/points",
            headers=headers(db_state, "student21"),
            json={"student_id": 101, "rule_code": "MR-01", "reason": "자가 부여", "occurred_at": "2026-12-14"},
        )
    ).status_code == 403


async def test_point_mutation_owner_only_for_teacher_and_admin_for_admin_granted(client, db_state):
    # Teacher grants point
    rt = await client.post(
        "/api/v2/points",
        headers=headers(db_state, "normal_t"),
        json={"student_id": 101, "rule_code": "MR-01", "reason": "최초 부여", "occurred_at": "2026-12-14"},
    )
    assert rt.status_code == 201, rt.text
    t_pid = rt.json()["data"]["point_id"]

    # Another teacher cannot edit/delete -> 404 anti-enumeration
    assert (
        await client.patch(
            f"/api/v2/points/{t_pid}",
            headers=headers(db_state, "homeroom21"),
            json={"version": 1, "reason": "타교사 수정 시도"},
        )
    ).status_code == 404
    assert (
        await client.delete(f"/api/v2/points/{t_pid}", headers=headers(db_state, "homeroom21"))
    ).status_code == 404

    # Admin blocked on active teacher's point (preserves authorize_point_mutation policy)
    assert (
        await client.patch(
            f"/api/v2/points/{t_pid}",
            headers=headers(db_state, "admin01"),
            json={"version": 1, "reason": "관리자 수정 시도"},
        )
    ).status_code == 403

    # Owner teacher succeeds
    assert (
        await client.patch(
            f"/api/v2/points/{t_pid}",
            headers=headers(db_state, "normal_t"),
            json={"version": 1, "reason": "본인 수정"},
        )
    ).status_code == 200
    assert (await client.delete(f"/api/v2/points/{t_pid}", headers=headers(db_state, "normal_t"))).status_code == 200

    # Admin grants point -> admin can edit and delete it
    ra = await client.post(
        "/api/v2/points",
        headers=headers(db_state, "admin01"),
        json={"student_id": 101, "rule_code": "MR-01", "reason": "관리자 부여", "occurred_at": "2026-12-14"},
    )
    a_pid = ra.json()["data"]["point_id"]
    assert (
        await client.patch(
            f"/api/v2/points/{a_pid}",
            headers=headers(db_state, "admin01"),
            json={"version": 1, "reason": "관리자 수정"},
        )
    ).status_code == 200
    assert (await client.delete(f"/api/v2/points/{a_pid}", headers=headers(db_state, "admin01"))).status_code == 200


async def test_point_owner_cannot_mutate_expired_student(client, db_state):
    response = await client.post(
        "/api/v2/points",
        headers=headers(db_state, "normal_t"),
        json={"student_id": 101, "rule_code": "MR-01", "reason": "최초 부여", "occurred_at": "2026-12-14"},
    )
    assert response.status_code == 201, response.text
    student = next(s for s in db_state.students if s["student_id"] == 101)
    student["retention_until"] = date(2026, 12, 19)
    path = f"/api/v2/points/{response.json()['data']['point_id']}"
    owner = headers(db_state, "normal_t")
    assert (await client.patch(path, headers=owner, json={"version": 1, "reason": "정정"})).status_code == 404
    assert (await client.delete(path, headers=owner)).status_code == 404


async def test_threshold_panel_allows_admin_all_and_filtered(client, db_state):
    db_state.merits.extend(
        [
            {
                "merits_point_id": 1,
                "student_id": 101,
                "teachers_id": 11,
                "year_id": 1,
                "grade": 2,
                "rule_id": 2,
                "type": "-",
                "points": Decimal("12.00"),
                "reason": "누적 벌점",
                "related_area": None,
                "occurred_at": date(2026, 12, 10),
                "is_reflected": True,
                "is_deleted": False,
                "version": 1,
            },
            {
                "merits_point_id": 2,
                "student_id": 102,
                "teachers_id": 11,
                "year_id": 1,
                "grade": 2,
                "rule_id": 2,
                "type": "-",
                "points": Decimal("11.00"),
                "reason": "누적 벌점",
                "related_area": None,
                "occurred_at": date(2026, 12, 11),
                "is_reflected": True,
                "is_deleted": False,
                "version": 1,
            },
        ]
    )
    r_all = await client.get("/api/v2/points/notifications/threshold?level=10", headers=headers(db_state, "admin01"))
    assert r_all.status_code == 200, r_all.text
    assert {item["student_id"] for item in r_all.json()["data"]} == {101, 102}

    r_cls2 = await client.get(
        "/api/v2/points/notifications/threshold?level=10&grade=2&class_no=2", headers=headers(db_state, "admin01")
    )
    assert r_cls2.status_code == 200, r_cls2.text
    assert [item["student_id"] for item in r_cls2.json()["data"]] == [102]

    assert (
        await client.get("/api/v2/points/notifications/threshold?level=10", headers=headers(db_state, "student21"))
    ).status_code == 403


async def test_volunteer_scope_all_for_teachers_and_blocked_for_students(client, db_state):
    db_state.volunteer_plans.extend(
        [
            {
                "plan_id": 1,
                "student_id": 101,
                "year_id": 1,
                "title": "2-1 계획",
                "location_type": "INSCHOOL",
                "category": "GENERAL",
                "organization": "학교",
                "start_date": date(2026, 12, 14),
                "end_date": date(2026, 12, 14),
                "estimated_hours": Decimal(2),
                "is_holiday": False,
                "has_no_classes": False,
                "special_reason": None,
                "plan_content": "내용",
                "file_path": None,
                "status": "SUBMITTED",
                "review_comment": None,
                "reviewed_at": None,
                "version": 1,
                "is_deleted": False,
                "created_at": datetime(2026, 12, 14),
                "updated_at": datetime(2026, 12, 14),
            },
            {
                "plan_id": 2,
                "student_id": 102,
                "year_id": 1,
                "title": "2-2 계획",
                "location_type": "INSCHOOL",
                "category": "GENERAL",
                "organization": "학교",
                "start_date": date(2026, 12, 14),
                "end_date": date(2026, 12, 14),
                "estimated_hours": Decimal(2),
                "is_holiday": False,
                "has_no_classes": False,
                "special_reason": None,
                "plan_content": "내용",
                "file_path": None,
                "status": "SUBMITTED",
                "review_comment": None,
                "reviewed_at": None,
                "version": 1,
                "is_deleted": False,
                "created_at": datetime(2026, 12, 14),
                "updated_at": datetime(2026, 12, 14),
            },
        ]
    )
    db_state.volunteer_records.extend(
        [
            {
                "volunteer_id": 1,
                "student_id": 101,
                "year_id": 1,
                "semester": 2,
                "plan_id": None,
                "title": "2-1 실적",
                "location_type": "INSCHOOL",
                "category": "GENERAL",
                "assistant_type": None,
                "organization": "학교",
                "activity_date": date(2026, 12, 14),
                "applied_hours": Decimal(2),
                "approved_hours": None,
                "is_holiday": False,
                "has_no_classes": False,
                "special_reason": None,
                "activity_content": "내용",
                "file_path": None,
                "source": "STUDENT",
                "status": "SUBMITTED",
                "is_counted_as_volunteer": True,
                "is_disciplinary": False,
                "review_comment": None,
                "reviewed_at": None,
                "version": 1,
                "is_deleted": False,
                "created_at": datetime(2026, 12, 14),
                "updated_at": datetime(2026, 12, 14),
            },
            {
                "volunteer_id": 2,
                "student_id": 102,
                "year_id": 1,
                "semester": 2,
                "plan_id": None,
                "title": "2-2 실적",
                "location_type": "INSCHOOL",
                "category": "GENERAL",
                "assistant_type": None,
                "organization": "학교",
                "activity_date": date(2026, 12, 14),
                "applied_hours": Decimal(2),
                "approved_hours": None,
                "is_holiday": False,
                "has_no_classes": False,
                "special_reason": None,
                "activity_content": "내용",
                "file_path": None,
                "source": "STUDENT",
                "status": "SUBMITTED",
                "is_counted_as_volunteer": True,
                "is_disciplinary": False,
                "review_comment": None,
                "reviewed_at": None,
                "version": 1,
                "is_deleted": False,
                "created_at": datetime(2026, 12, 14),
                "updated_at": datetime(2026, 12, 14),
            },
        ]
    )

    # Default scope=mine stays class-scoped for homeroom21
    assert (await client.get("/api/v2/volunteer/plans", headers=headers(db_state, "homeroom21"))).json()["data"]["total"] == 1
    assert (await client.get("/api/v2/volunteer/records", headers=headers(db_state, "homeroom21"))).json()["data"]["total"] == 1

    # scope=all allows both homeroom21 and non-homeroom normal_t to see all students
    for login in ("homeroom21", "normal_t"):
        rp = await client.get("/api/v2/volunteer/plans?scope=all", headers=headers(db_state, login))
        assert rp.status_code == 200 and rp.json()["data"]["total"] == 2, rp.text
        rr = await client.get("/api/v2/volunteer/records?scope=all", headers=headers(db_state, login))
        assert rr.status_code == 200 and rr.json()["data"]["total"] == 2, rr.text

    # Student cannot pass scope=all
    assert (await client.get("/api/v2/volunteer/plans?scope=all", headers=headers(db_state, "student21"))).status_code == 403
    assert (await client.get("/api/v2/volunteer/records?scope=all", headers=headers(db_state, "student21"))).status_code == 403


async def test_neis_volunteer_strips_homonym_suffix_on_parse_and_match(tmp_path, db_state):
    p = tmp_path / "homonym.xlsx"
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append([None] * 11)
    ws.append([None, None, None, None, "학교생활기록부 봉사활동상황"])
    ws.append(["공업계 공통과정(전문계) 1학년 3반"])
    ws.append(_neis_header())
    ws.append([15, "차한별(1)", 1, "2026.05.09.", "(학교)테스트고", "도서 정리", 2, 2, 2])
    wb.save(p)
    wb.close()

    total, valid, errors = parse_excel(p)
    assert total == 1 and not errors
    assert valid[0][1].name == "차한별"

    user_uuid = "88888888-8888-8888-8888-888888888888"
    db_state.users.append(
        {"uuid": user_uuid, "id": "s1315h", "email": "h@bssm.hs.kr", "role": 0, "is_deleted": False}
    )
    db_state.students.append(
        {
            "student_id": 615,
            "uuid": user_uuid,
            "student_uid": "202601615",
            "name": "차한별",
            "enrollment_status": "ENROLLED",
            "is_deleted": False,
            "retention_until": None,
        }
    )
    db_state.student_academic_records.append(
        {"student_id": 615, "year_id": 1, "grade": 1, "class": 3, "number": 15, "record_status": "ACTIVE"}
    )
    conn = NeisImportConn(db_state)
    sid = await volunteer_imports.match_neis_student(conn, 1, 3, 15, "차한별(1)", 1)
    assert sid == 615
    with pytest.raises(AppException):
        await volunteer_imports.match_neis_student(conn, 1, 3, 15, "없는이름(2)", 1)
    # Keep Actor import used if needed
    assert Actor is not None
