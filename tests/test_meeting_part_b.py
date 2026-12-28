from decimal import Decimal
from io import BytesIO
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from openpyxl import Workbook
from pydantic import ValidationError

from core.exceptions import AppException, ErrorCode
from routers import teacher_class_students as students_route
from schemas.criteria_area_updates import AreaCreate, AreaUpdate
from services import criteria_area_updates as area_service
from services import neis_attendance, neis_grades


def _make_conn(fetchone_side_effect=None, fetchall_side_effect=None, fetchall_return_value=None, lastrowid=42):
    conn, cur = MagicMock(), MagicMock()
    conn.autocommit = AsyncMock()
    conn.commit = AsyncMock()
    conn.rollback = AsyncMock()
    cur.execute = AsyncMock()
    cur.lastrowid = lastrowid
    if fetchone_side_effect is not None:
        cur.fetchone = AsyncMock(side_effect=fetchone_side_effect)
    else:
        cur.fetchone = AsyncMock(return_value=None)
    if fetchall_side_effect is not None:
        cur.fetchall = AsyncMock(side_effect=fetchall_side_effect)
    else:
        cur.fetchall = AsyncMock(return_value=fetchall_return_value or [])
    conn.cursor.return_value.__aenter__ = AsyncMock(return_value=cur)
    conn.cursor.return_value.__aexit__ = AsyncMock(return_value=False)
    return conn, cur


def test_area_create_schema_validation():
    area = AreaCreate(name="  AI 역량  ", max_score=Decimal("50.00"), weight=Decimal("10.00"))
    assert area.name == "AI 역량"
    assert area.weight == area.ratio == Decimal("10.00")
    assert area.grade == 0

    with pytest.raises(ValidationError):
        AreaCreate(name="AI", max_score=Decimal(0))
    with pytest.raises(ValidationError):
        AreaCreate(name="AI", max_score=Decimal(50), weight=Decimal(10), ratio=Decimal(20))


async def test_create_area_succeeds_and_audits(monkeypatch):
    conn, _ = _make_conn(
        fetchone_side_effect=[{"year_id": 1, "status": "ACTIVE"}, {"max_order": 5}, None],
        lastrowid=99,
    )
    audit = AsyncMock()
    monkeypatch.setattr(area_service, "record_audit_log", audit)
    body = AreaCreate(name="창의융합역량", max_score=Decimal("100.00"), ratio=Decimal("15.00"))
    result = await area_service.create_area(conn, SimpleNamespace(uuid="admin"), 2026, body, "127.0.0.1")
    assert result.area_id == 99
    assert result.display_order == 6
    assert result.weight == result.ratio == Decimal("15.00")
    assert audit.await_args.kwargs["action_type"] == "CREATE_CERTIFICATION_AREA"
    conn.commit.assert_awaited_once()


async def test_create_area_rejects_closed_year_and_duplicate():
    conn_closed, _ = _make_conn(fetchone_side_effect=[{"year_id": 1, "status": "CLOSED"}])
    with pytest.raises(AppException) as exc:
        await area_service.create_area(
            conn_closed, SimpleNamespace(uuid="admin"), 2026, AreaCreate(name="A", max_score=Decimal(10)), None
        )
    assert exc.value.error_code == ErrorCode.INACTIVE_YEAR

    conn_dup, _ = _make_conn(
        fetchone_side_effect=[{"year_id": 1, "status": "ACTIVE"}, {"max_order": 5}, {"area_id": 7}]
    )
    with pytest.raises(AppException) as exc2:
        await area_service.create_area(
            conn_dup, SimpleNamespace(uuid="admin"), 2026, AreaCreate(name="A", max_score=Decimal(10)), None
        )
    assert exc2.value.error_code == ErrorCode.CONFLICT


async def test_delete_area_blocks_submissions_and_merits_and_cascades_when_clean(monkeypatch):
    # blocked by submissions
    conn_sub, _ = _make_conn(
        fetchone_side_effect=[
            {"year_id": 1, "grade": 0, "name": "커스텀"},
            {"year": 2026, "status": "ACTIVE"},
            {"area_id": 10, "name": "커스텀", "grade": 0, "ratio_pct": Decimal(0),
             "max_score": Decimal(50), "display_order": 6, "description": None},
            {"total": 2},
        ]
    )
    with pytest.raises(AppException) as exc_sub:
        await area_service.delete_area(conn_sub, SimpleNamespace(uuid="admin"), 10, None)
    assert exc_sub.value.error_code == ErrorCode.CONFLICT

    # blocked by merits
    conn_merit, _ = _make_conn(
        fetchone_side_effect=[
            {"year_id": 1, "grade": 0, "name": "커스텀"},
            {"year": 2026, "status": "ACTIVE"},
            {"area_id": 10, "name": "커스텀", "grade": 0, "ratio_pct": Decimal(0),
             "max_score": Decimal(50), "display_order": 6, "description": None},
            {"total": 0},
            {"total": 1},
        ]
    )
    with pytest.raises(AppException) as exc_merit:
        await area_service.delete_area(conn_merit, SimpleNamespace(uuid="admin"), 10, None)
    assert exc_merit.value.error_code == ErrorCode.CONFLICT

    # clean delete cascades scoring_rules -> evaluation_items -> thresholds -> area
    conn_ok, cur_ok = _make_conn(
        fetchone_side_effect=[
            {"year_id": 1, "grade": 0, "name": "커스텀"},
            {"year": 2026, "status": "ACTIVE"},
            {"area_id": 10, "name": "커스텀", "grade": 0, "ratio_pct": Decimal(0),
             "max_score": Decimal(50), "display_order": 6, "description": None},
            {"total": 0},
            {"total": 0},
        ],
        fetchall_return_value=[{"item_id": 101}, {"item_id": 102}],
    )
    audit = AsyncMock()
    monkeypatch.setattr(area_service, "record_audit_log", audit)
    deleted = await area_service.delete_area(conn_ok, SimpleNamespace(uuid="admin"), 10, "127.0.0.1")
    assert deleted.deleted is True
    assert deleted.area_id == 10
    executed_sql = [call.args[0] for call in cur_ok.execute.await_args_list]
    assert any("DELETE FROM scoring_rules" in sql for sql in executed_sql)
    assert any("DELETE FROM evaluation_items" in sql for sql in executed_sql)
    assert any("DELETE FROM area_grade_thresholds" in sql for sql in executed_sql)
    assert any("DELETE FROM certification_areas" in sql for sql in executed_sql)
    assert audit.await_args.kwargs["action_type"] == "DELETE_CERTIFICATION_AREA"
    conn_ok.commit.assert_awaited_once()


async def test_update_custom_area_when_count_not_five(monkeypatch):
    areas = [
        {"area_id": i, "name": f"영역{i}", "ratio_pct": Decimal(10), "max_score": Decimal(50),
         "display_order": i, "description": None}
        for i in range(1, 7)
    ]
    conn, _ = _make_conn(
        fetchone_side_effect=[{"year_id": 1, "grade": 0}, {"year": 2026, "status": "ACTIVE"}, {"total": 0}],
        fetchall_return_value=areas,
    )
    monkeypatch.setattr(area_service, "record_audit_log", AsyncMock())
    result = await area_service.update_area(
        conn, SimpleNamespace(uuid="admin"), 6, AreaUpdate(max_score=Decimal(80)), "127.0.0.1"
    )
    assert result.max_score == Decimal(80)
    conn.commit.assert_awaited_once()


async def test_teacher_students_scope_all_and_admin(monkeypatch):
    monkeypatch.setattr(students_route, "check_rate_limit", AsyncMock())
    monkeypatch.setattr(students_route, "academic_year", AsyncMock(return_value={"year_id": 1, "year": 2026}))
    monkeypatch.setattr(students_route, "record_audit_log", AsyncMock())
    monkeypatch.setattr(students_route, "get_client_ip", lambda req: "127.0.0.1")
    list_mock = AsyncMock(return_value=([], {"page": 1, "size": 20, "total_elements": 0, "total_pages": 0}))
    monkeypatch.setattr(students_route, "list_class_students", list_mock)
    resolve_mock = AsyncMock()
    monkeypatch.setattr(students_route, "resolve_teacher_scope", resolve_mock)

    # Non-homeroom teacher with scope=all skips resolve_teacher_scope
    await students_route.class_students(
        request=None, year=2026, grade=2, class_no=None, scope="all", cert_status=None,
        search="김", page=1, size=20,
        actor=SimpleNamespace(uuid="t1", role="teacher"), conn=object(), redis=object(),
    )
    resolve_mock.assert_not_awaited()
    assert list_mock.await_args.args[2]["is_unrestricted"] is True
    assert list_mock.await_args.args[2]["grade"] == 2

    # Admin skips resolve_teacher_scope even when scope="mine"
    await students_route.class_students(
        request=None, year=2026, grade=None, class_no=None, scope="mine", cert_status=None,
        search=None, page=1, size=20,
        actor=SimpleNamespace(uuid="a1", role="admin"), conn=object(), redis=object(),
    )
    resolve_mock.assert_not_awaited()
    assert list_mock.await_args.args[2]["role"] == "admin"


async def test_neis_homonym_suffix_stripped_in_attendance_and_grades(monkeypatch):
    # Attendance xlsx with "김철수(1)" matching DB "김철수"
    wb_att = Workbook()
    ws = wb_att.active
    ws.append(["학교생활기록부 출결상황"])
    ws.append([])
    ws.append(["공업계 공통과정(전문계) 1학년 3반"])
    ws.append(["번 호", "성 명", "학 년", "수업일수", "결 석", None, None, "지 각", None, None,
               "조 퇴", None, None, "결 과", None, None, "특기사항"])
    ws.append([None, None, None, None, "질병", "미인정", "기타", "질병", "미인정", "기타",
               "질병", "미인정", "기타", "질병", "미인정", "기타", None])
    ws.append([1, "김철수(1)", 1, 93, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, None])
    buf_att = BytesIO()
    wb_att.save(buf_att)

    conn, _ = _make_conn(
        fetchall_return_value=[
            {"student_id": 101, "student_uid": "20261301", "grade": 1, "class_no": 3, "number": 1, "name": "김철수 (2)"}
        ]
    )
    redis = MagicMock()
    redis.setex = AsyncMock()
    monkeypatch.setattr(neis_attendance, "academic_year", AsyncMock(return_value={"year_id": 1, "year": 2026}))
    monkeypatch.setattr(neis_grades, "academic_year", AsyncMock(return_value={"year_id": 1, "year": 2026}))
    actor = SimpleNamespace(uuid="admin", role="admin")

    att_preview = await neis_attendance.preview_attendance(conn, actor, redis, buf_att.getvalue(), semester=1)
    assert att_preview.matched_count == 1
    assert att_preview.unmatched_count == 0

    # Grade xlsx with "김철수 (3)" matching DB "김철수 (2)"
    wb_g = Workbook()
    wsg = wb_g.active
    wsg.append(["학기말 성적 종합일람표"])
    wsg.append([])
    wsg.append(["2026학년도 1학기 주간 공업계 1학년 공통과정(전문계) 3반 담임교사 : (조유진) 인"])
    wsg.append(["번호", "성명", "교과목", "공통수학1(3)"])
    wsg.append([None, None, "과목평균", 70.0])
    wsg.append([None, None, "성취도별 분포비율", "A(100)"])
    wsg.append([1, "김철수 (3)", "합계(원점수)", "90.00(90)"])
    wsg.append([None, None, "성취도", "A"])
    wsg.append([None, None, "석차등급", 1])
    wsg.append([None, None, "석차", 1])
    wsg.append([None, None, "수강자수", 20])
    buf_g = BytesIO()
    wb_g.save(buf_g)

    grade_preview = await neis_grades.preview_grades(conn, actor, redis, buf_g.getvalue(), filename="g.xlsx")
    assert grade_preview.matched_count == 1
    assert grade_preview.unmatched_count == 0
