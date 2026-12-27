"""외부 인프라 없이 악성 Excel·Strict 계약·계산 경계를 재현합니다."""

from datetime import date
from decimal import Decimal

import openpyxl
import pytest
from pydantic import ValidationError

from core.exceptions import AppException, ErrorCode
from core.middleware import DEFAULT_MAX_BODY_BYTES, UPLOAD_MAX_BODY_BYTES, _resolve_body_limit
from schemas.points import PointCreate, PointUpdate, RuleCreate, RuleUpdate
from schemas.volunteer_imports import ImportConfirm
from schemas.volunteer_statistics import CriteriaUpdate
from services.calculator import calculate_merit_totals
from services.volunteer_excel_parser import HEADERS, parse_excel

pytestmark = pytest.mark.security


def make_book(path, *, formula=None, hyperlink=False, extra_sheet=False, headers=HEADERS):
    w = openpyxl.Workbook()
    s = w.active
    s.append(headers)
    s.append(["uid", "CERT", "title", "org", date(2035, 3, 5), 1, False, False, None])
    if formula:
        s["C2"] = formula
    if hyperlink:
        s["C2"].hyperlink = "https://example.invalid"
    if extra_sheet:
        w.create_sheet("hidden").sheet_state = "hidden"
    w.save(path)
    w.close()


@pytest.mark.parametrize(
    "change", [{"formula": "=1+1"}, {"hyperlink": True}, {"extra_sheet": True}, {"headers": ("name", "hours")}]
)
def test_parser_rejects_formula_links_sheets_and_guessed_matching(tmp_path, change):
    p = tmp_path / "book.xlsx"
    make_book(p, **change)
    with pytest.raises(AppException):
        parse_excel(p)


def test_parser_sanitizes_text_and_masks_invalid_rows(tmp_path):
    p = tmp_path / "book.xlsx"
    make_book(p, formula="@cmd")
    total, valid, errors = parse_excel(p)
    assert total == 1 and not errors and valid[0][1].title == "'@cmd"
    w = openpyxl.load_workbook(p)
    w.active["F2"] = 9
    w.save(p)
    w.close()
    total, valid, errors = parse_excel(p)
    assert not valid and errors == [{"row": 2, "reason": "INVALID_ROW"}]


@pytest.mark.parametrize(
    "uid, confirmation, expected",
    [
        (12345, 12345.0, ("12345", "12345")),
        ("00123", "00001", ("00123", "00001")),
        (1.5, 12345, None),
        (True, 12345, None),
        (12345, 1234567890123456, None),
    ],
)
def test_parser_normalizes_only_exact_numeric_identifiers(tmp_path, uid, confirmation, expected):
    path = tmp_path / "ids.xlsx"
    make_book(path)
    wb = openpyxl.load_workbook(path)
    wb.active["A2"] = uid
    wb.active["B2"] = confirmation
    wb.save(path)
    wb.close()
    total, valid, errors = parse_excel(path)
    assert total == 1
    if expected is None:
        assert not valid and errors == [{"row": 2, "reason": "INVALID_ROW"}]
    else:
        assert not errors
        assert (valid[0][1].student_uid, valid[0][1].confirmation_number) == expected


def test_excel_multipart_uses_only_the_upload_body_limit():
    path = "/api/v2/volunteer/records/upload-excel"
    assert _resolve_body_limit("POST", path) == UPLOAD_MAX_BODY_BYTES
    assert _resolve_body_limit("POST", path + "/confirm") == DEFAULT_MAX_BODY_BYTES
    assert _resolve_body_limit("GET", path) == DEFAULT_MAX_BODY_BYTES


@pytest.mark.parametrize(
    "model,payload",
    [
        (
            PointCreate,
            {"student_id": 1, "rule_code": "DM-1", "reason": "test", "occurred_at": "2035-03-05", "points": -99},
        ),
        (
            PointCreate,
            {"student_id": 1, "rule_code": "DM-1", "reason": "test", "occurred_at": "2035-03-05", "teachers_id": 5},
        ),
        (PointUpdate, {"is_deleted": True}),
        (PointUpdate, {"version": 1, "points": None}),
        (PointUpdate, {"version": 1, "points": "1000.00"}),
        (PointUpdate, {"version": 1, "points": "-1000.00"}),
        (PointUpdate, {}),
        (PointUpdate, {"version": 1}),
        (PointUpdate, {"version": True, "reason": "사유"}),
        (RuleUpdate, {"type": None}),
        (RuleCreate, {"code": "DM-1", "name": "test", "type": "DEMERIT", "points": "NaN"}),
        (CriteriaUpdate, {"year": 2035, "total_target_hours": 0}),
        (CriteriaUpdate, {"year": 2035, "total_target_hours": -1}),
        (CriteriaUpdate, {"year": 2035, "total_target_hours": 1000}),
        (CriteriaUpdate, {"year": 2035, "weekday_max_hours": 3}),
        (CriteriaUpdate, {"year": 2035, "holiday_max_hours": 9}),
        (CriteriaUpdate, {"year": 2035, "semester_assistant_max_hours": 21}),
        (ImportConfirm, {"preview_token": "../other-owner"}),
    ],
)
def test_strict_contract_blocks_mass_assignment_null_nan_and_weakened_limits(model, payload):
    with pytest.raises(ValidationError):
        model.model_validate(payload)


def test_criteria_allows_configurable_goal_hours():
    assert CriteriaUpdate(year=2035).total_target_hours == 85
    assert CriteriaUpdate(year=2035, total_target_hours=60).total_target_hours == 60
    assert CriteriaUpdate(year=2035, total_target_hours="100.5").total_target_hours == 100.5


def test_point_patch_schema_allows_omission_and_rejects_explicit_null():
    assert PointUpdate(version=1, reason="사유").model_dump(exclude_unset=True) == {"version": 1, "reason": "사유"}
    properties = PointUpdate.model_json_schema()["properties"]
    for field in ("points", "reason", "occurred_at"):
        assert {"type": "null"} not in properties[field].get("anyOf", [])
        with pytest.raises(ValidationError):
            PointUpdate.model_validate({"version": 1, field: None})


def test_net_demerit_decimal_ssot_no_premature_rounding():
    rows = [
        {"type": "-", "points": Decimal("9.99")},
        {"type": "+", "points": Decimal("0.01")},
        {"type": "-", "points": 100, "is_deleted": True},
        {"type": "-", "points": 100, "is_reflected": False},
    ]
    assert calculate_merit_totals(rows)["net"] == Decimal("9.98")


def test_all_remaining_routes_are_registered_and_protected():
    from main import app

    paths = app.openapi()["paths"]
    expected = {
        "/api/v2/volunteer/stats/me": {"get"},
        "/api/v2/volunteer/stats/students/{student_id}": {"get"},
        "/api/v2/volunteer/stats/summary": {"get"},
        "/api/v2/volunteer/criteria": {"get", "put"},
        "/api/v2/volunteer/records/upload-excel": {"post"},
        "/api/v2/volunteer/records/upload-excel/confirm": {"post"},
        "/api/v2/merit/rules": {"get", "post"},
        "/api/v2/merit/rules/{rule_id}": {"put", "delete"},
        "/api/v2/points": {"post", "get"},
        "/api/v2/points/{point_id}": {"patch", "delete"},
        "/api/v2/points/notifications/threshold": {"get"},
    }
    assert sum(map(len, expected.values())) == 16
    for path, methods in expected.items():
        for method in methods:
            assert paths[path][method]["security"]
    assert ErrorCode.INVALID_POINT_SIGN.value == "INVALID_POINT_SIGN"


@pytest.mark.parametrize(
    "method,path",
    [
        ("get", "/api/v2/volunteer/stats/me"),
        ("get", "/api/v2/volunteer/stats/students/101"),
        ("get", "/api/v2/volunteer/stats/summary"),
        ("get", "/api/v2/volunteer/criteria"),
        ("put", "/api/v2/volunteer/criteria"),
        ("post", "/api/v2/volunteer/records/upload-excel"),
        ("post", "/api/v2/volunteer/records/upload-excel/confirm"),
        ("get", "/api/v2/merit/rules"),
        ("post", "/api/v2/merit/rules"),
        ("put", "/api/v2/merit/rules/1"),
        ("delete", "/api/v2/merit/rules/1"),
        ("post", "/api/v2/points"),
        ("get", "/api/v2/points"),
        ("patch", "/api/v2/points/1"),
        ("delete", "/api/v2/points/1"),
        ("get", "/api/v2/points/notifications/threshold"),
    ],
)
async def test_every_new_route_rejects_unauthenticated_before_db_or_body(method, path):
    import httpx

    from core.database import get_redis
    from core.exceptions import AppException
    from main import app
    from services.volunteer_db import get_plan_database

    calls = []

    def forbidden():
        calls.append(True)
        raise AppException(ErrorCode.SERVICE_UNAVAILABLE)

    old = dict(app.dependency_overrides)
    app.dependency_overrides.update({get_redis: forbidden, get_plan_database: forbidden})
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
            r = await c.request(method, path, content=b"broken multipart or JSON")
        assert r.status_code == 401 and not calls
    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(old)


def test_completion_passes_the_selected_year_goal_to_calculator():
    from services.volunteer_statistics import completion

    hours = Decimal("84.5")
    assert completion(hours, Decimal("84.5"))
    assert not completion(hours, Decimal(85))


def test_excel_only_two_workbook_loads_including_core(tmp_path, monkeypatch):
    path = tmp_path / "import.xlsx"
    make_book(path)
    loads = []
    original = openpyxl.load_workbook

    def counted(*args, **kwargs):
        loads.append(kwargs.get("data_only"))
        return original(*args, **kwargs)

    monkeypatch.setattr(openpyxl, "load_workbook", counted)
    assert parse_excel(path)[0] == 1
    assert len(loads) == 2 and loads[-1] is False


@pytest.mark.asyncio
async def test_excel_timeout_removes_temporary_upload(monkeypatch, tmp_path):
    import asyncio
    from contextlib import asynccontextmanager
    from types import SimpleNamespace

    from services import volunteer_imports

    path = tmp_path / "import.xlsx"
    make_book(path)

    @asynccontextmanager
    async def database():
        yield None

    async def save(*args, **kwargs):
        return {"file_path": str(path)}

    async def delayed(*args):
        await asyncio.sleep(1)

    monkeypatch.setattr(volunteer_imports, "save_plan_attachment", save)
    monkeypatch.setattr(volunteer_imports, "validate_file_path_under_root", lambda p: path)
    monkeypatch.setattr(volunteer_imports, "DEFAULT_XLSX_PARSE_TIMEOUT_SECONDS", 0.01)
    monkeypatch.setattr(asyncio, "to_thread", delayed)
    monkeypatch.setattr(volunteer_imports, "delete_upload_files_safely", _remove_test_uploads)
    with pytest.raises(AppException) as failure:
        await volunteer_imports.preview(
            database, SimpleNamespace(role="admin"), SimpleNamespace(filename=path.name), "1365", None
        )
    assert failure.value.error_code == ErrorCode.FILE_TOO_LARGE
    assert not path.exists()


async def _remove_test_uploads(paths):
    from pathlib import Path

    for path in paths:
        Path(path).unlink()


@pytest.mark.parametrize("invalid_xml", [b"<!DOCTYPE worksheet><worksheet/>", b"<worksheet>"])
def test_excel_rejects_dtd_and_malformed_worksheet(tmp_path, invalid_xml):
    from zipfile import ZipFile

    path = tmp_path / "worksheet.xlsx"
    make_book(path)
    with ZipFile(path) as archive:
        entries = [(entry, archive.read(entry)) for entry in archive.infolist()]
    with ZipFile(path, "w") as archive:
        for entry, data in entries:
            archive.writestr(entry, invalid_xml if entry.filename == "xl/worksheets/sheet1.xml" else data)
    with pytest.raises(AppException) as rejected:
        parse_excel(path)
    assert rejected.value.error_code == ErrorCode.INVALID_FILE_TYPE
