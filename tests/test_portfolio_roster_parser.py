"""Tests for real NEIS 15-column '포트폴리오 업로드 양식' roster and account-import parsing."""

from __future__ import annotations

from io import BytesIO

import pytest
from openpyxl import Workbook

from core.exceptions import AppException, ErrorCode
from services.account_imports import parse_accounts
from services.promotion_roster import parse_roster

PORTFOLIO_HEADERS = [
    "학생개인번호",
    "학과",
    "학년",
    "반",
    "번호",
    "이름",
    "성별",
    "생년월일",
    "학생휴대폰",
    "보호자이름(1)",
    "보호자연락처(1)",
    "보호자관계(1)",
    "보호자이름(2)",
    "보호자연락처(2)",
    "보호자관계(2)",
]


def _make_xlsx(*rows) -> bytes:
    wb = Workbook()
    ws = wb.active
    for row in rows:
        ws.append(row)
    buf = BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _portfolio_row(
    uid="202600001",
    dept="공통과정",
    grade=1,
    class_no=1,
    number=1,
    name="구민준",
    gender="남",
    birth="20100301",
    phone="01012345678",
    g1_name="구부모",
    g1_phone="01099998888",
    g1_rel="부",
    g2_name="김부모",
    g2_phone="01077776666",
    g2_rel="모",
):
    return [
        uid,
        dept,
        grade,
        class_no,
        number,
        name,
        gender,
        birth,
        phone,
        g1_name,
        g1_phone,
        g1_rel,
        g2_name,
        g2_phone,
        g2_rel,
    ]


def test_parse_roster_accepts_15_column_portfolio_and_drops_pii():
    data = _make_xlsx(
        PORTFOLIO_HEADERS,
        _portfolio_row(uid="202600001", dept="공통과정", grade=1, class_no=1, number=1),
        _portfolio_row(uid=202600002, dept="소프트웨어개발과", grade=2, class_no=1, number=7, name="이서연"),
    )
    roster = parse_roster(data)
    assert set(roster) == {"202600001", "202600002"}
    first = roster["202600001"]
    assert first.student_uid == "202600001"
    assert first.department == "공통과정"
    assert (first.grade, first.class_no, first.number) == (1, 1, 1)
    # Privacy minimization: no PII attributes stored on RosterRow
    dumped = first.model_dump()
    assert set(dumped) == {"student_uid", "department", "grade", "class_no", "number"}


def test_parse_roster_preserves_5_column_backward_compatibility():
    legacy = _make_xlsx(
        ["학생고유번호", "학년", "반", "번호", "학과"],
        ["S001", 2, 1, 5, "소프트웨어개발과"],
        [1002, 3, 2, 12, "임베디드소프트웨어과"],
    )
    roster = parse_roster(legacy)
    assert set(roster) == {"s001", "1002"}
    assert roster["s001"].department == "소프트웨어개발과"
    assert roster["1002"].grade == 3


@pytest.mark.security
@pytest.mark.parametrize("bad_col_index", [5, 6, 7, 8, 9, 10, 14])
def test_parse_roster_rejects_formula_injection_in_ignored_pii_columns(bad_col_index):
    row = _portfolio_row()
    row[bad_col_index] = "=CMD|' /C calc'!A0"
    data = _make_xlsx(PORTFOLIO_HEADERS, row)
    with pytest.raises(AppException) as err:
        parse_roster(data)
    assert err.value.error_code == ErrorCode.VALIDATION_ERROR


@pytest.mark.security
def test_parse_roster_rejects_duplicate_uid_seat_and_unknown_or_duplicate_headers():
    # Duplicate student_uid
    with pytest.raises(AppException):
        parse_roster(
            _make_xlsx(
                PORTFOLIO_HEADERS,
                _portfolio_row(uid="202600001", number=1),
                _portfolio_row(uid="202600001", number=2),
            )
        )
    # Duplicate seat
    with pytest.raises(AppException):
        parse_roster(
            _make_xlsx(
                PORTFOLIO_HEADERS,
                _portfolio_row(uid="202600001", grade=1, class_no=1, number=1),
                _portfolio_row(uid="202600002", grade=1, class_no=1, number=1),
            )
        )
    # Unknown arbitrary column rejected
    with pytest.raises(AppException):
        parse_roster(_make_xlsx([*PORTFOLIO_HEADERS, "임의열"], [*_portfolio_row(), "x"]))
    # Both 학생고유번호 and 학생개인번호 rejected (duplicate mapped student_uid)
    with pytest.raises(AppException):
        parse_roster(
            _make_xlsx(
                ["학생고유번호", "학생개인번호", "학년", "반", "번호"],
                ["A1", "A2", 1, 1, 1],
            )
        )
    # Missing required column
    with pytest.raises(AppException):
        parse_roster(_make_xlsx(["학생개인번호", "학과", "학년", "반"], ["202600001", "공통과정", 1, 1]))


def test_parse_accounts_supports_15_column_portfolio_without_id_or_email():
    data = _make_xlsx(PORTFOLIO_HEADERS, _portfolio_row(uid="202600001", name="구민준(1)"))
    parsed = parse_accounts(data, student=True)
    assert len(parsed) == 1
    row = parsed[0]
    assert row.student_uid == "202600001"
    assert row.name == "구민준"
    assert row.id == "pre_202600001"
    assert row.email == "pending-202600001@pending.local"
    assert (row.grade, row.class_no, row.number) == (1, 1, 1)


def test_parse_accounts_accepts_portfolio_with_id_and_email_and_ignores_extra_pii():
    headers = [*PORTFOLIO_HEADERS, "아이디", "이메일", "입학년도"]
    row = [*_portfolio_row(uid="202600001", name="구민준"), "s2026001", "s2026001@bssm.hs.kr", 2026]
    parsed = parse_accounts(_make_xlsx(headers, row), student=True)
    assert len(parsed) == 1
    assert parsed[0].student_uid == "202600001"
    assert parsed[0].id == "s2026001"
    assert parsed[0].name == "구민준"
    assert parsed[0].email == "s2026001@bssm.hs.kr"
    assert parsed[0].admission_year == 2026
    assert (parsed[0].grade, parsed[0].class_no, parsed[0].number) == (1, 1, 1)


@pytest.mark.security
def test_parse_accounts_rejects_formula_in_ignored_portfolio_pii_and_unknown_col():
    headers = [*PORTFOLIO_HEADERS, "아이디", "이메일"]
    bad_row = [*_portfolio_row(g1_name="@SUM(1,2)"), "s2026001", "s2026001@bssm.hs.kr"]
    with pytest.raises(AppException) as err:
        parse_accounts(_make_xlsx(headers, bad_row), student=True)
    assert err.value.error_code == ErrorCode.INVALID_FILE_TYPE

    with pytest.raises(AppException):
        parse_accounts(
            _make_xlsx([*headers, "임의열"], [*_portfolio_row(), "s2026001", "s2026001@bssm.hs.kr", "x"]),
            student=True,
        )
