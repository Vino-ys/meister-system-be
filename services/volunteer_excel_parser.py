"""DB 세션 없이 코어 크기/Zip 검증 후 표준 템플릿 또는 NEIS 봉사활동상황 Excel을 파싱합니다."""

import hashlib
import json
import re
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from zipfile import ZipFile

import openpyxl
from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import ParseError, iterparse
from pydantic import ValidationError

from core.exceptions import AppException, ErrorCode
from core.security_utils import sanitize_excel_cell, validate_xlsx_workbook_limits
from schemas.volunteer_imports import ImportRow, NeisVolunteerRow

HEADERS = (
    "student_uid",
    "confirmation_number",
    "title",
    "organization",
    "activity_date",
    "approved_hours",
    "verified_is_holiday",
    "verified_has_no_classes",
    "verified_special_reason",
)

_NEIS_REQUIRED_HEADERS = {
    "number": "번호",
    "name": "성명",
    "grade": "학년",
    "date": "일자또는기간",
    "org": "장소또는주관기관명",
    "content": "활동내용",
    "hours": "시간",
}
_CLASS_BANNER_RE = re.compile(r"([1-3])\s*학년\s*(\d{1,2})\s*반")
_SINGLE_DATE_RE = re.compile(r"^(\d{4})[.\-/]\s*(\d{1,2})[.\-/]\s*(\d{1,2})\.?$")
_RANGE_DATE_RE = re.compile(
    r"^(\d{4})[.\-/]\s*(\d{1,2})[.\-/]\s*(\d{1,2})\.?\s*[-~–—]\s*(\d{4})[.\-/]\s*(\d{1,2})[.\-/]\s*(\d{1,2})\.?$"
)
_ORG_PREFIX_RE = re.compile(r"^\((학교|개인)\)\s*(.*)$")
_FOOTER_PAGE_RE = re.compile(r"^\d+\s*/\s*\d+(\s+.*)?$")
_CEDILLA_COMMA_RE = re.compile(r"\s*\u00b8\s*")
_HOMONYM_SUFFIX_RE = re.compile(r"\s*\(\d+\)$")
_WHITESPACE_RE = re.compile(r"\s+")


def _strip_homonym_suffix(name: str) -> str:
    return _HOMONYM_SUFFIX_RE.sub("", name.strip()).strip()


def _norm_label(value) -> str:
    if value is None:
        return ""
    return _WHITESPACE_RE.sub("", str(value))


def _is_blank(value) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def _detect_neis_header_map(row) -> dict[str, int] | None:
    if not row:
        return None
    mapping: dict[str, int] = {}
    for idx, cell in enumerate(row):
        label = _norm_label(cell)
        if not label:
            continue
        for key, target in _NEIS_REQUIRED_HEADERS.items():
            if label == target and key not in mapping:
                mapping[key] = idx
    return mapping if len(mapping) == len(_NEIS_REQUIRED_HEADERS) else None


def _is_neis_volunteer_sheet(rows: list[tuple]) -> bool:
    head = rows[:10]
    for row in head:
        for cell in row:
            if "학교생활기록부봉사활동상황" in _norm_label(cell):
                return True
    has_banner = any(
        cell is not None and _CLASS_BANNER_RE.search(str(cell))
        for row in head
        for cell in row
    )
    has_header = any(_detect_neis_header_map(row) is not None for row in head)
    return has_banner and has_header


def _parse_exact_int(value) -> int:
    if isinstance(value, bool):
        raise TypeError("bool not allowed")
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not value.is_integer() or not (0 <= value < 10**15):
            raise ValueError("non-integer float")
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if not text.isdigit():
            raise ValueError("invalid integer string")
        return int(text)
    raise ValueError("unsupported int value")


def _parse_neis_date(value) -> tuple[date, date, bool, str]:
    if isinstance(value, datetime):
        day = value.date()
        return day, day, False, day.isoformat()
    if isinstance(value, date):
        return value, value, False, value.isoformat()
    if not isinstance(value, str):
        raise TypeError("unsupported date value")
    raw = _WHITESPACE_RE.sub(" ", value.strip())
    single = _SINGLE_DATE_RE.match(raw)
    if single:
        y, m, d = (int(single.group(i)) for i in (1, 2, 3))
        day = date(y, m, d)
        return day, day, False, day.isoformat()
    rng = _RANGE_DATE_RE.match(raw)
    if rng:
        start = date(int(rng.group(1)), int(rng.group(2)), int(rng.group(3)))
        end = date(int(rng.group(4)), int(rng.group(5)), int(rng.group(6)))
        if end < start:
            raise ValueError("end date before start date")
        return start, end, end > start, f"{start.isoformat()}~{end.isoformat()}"
    raise ValueError("invalid NEIS date format")


def _parse_neis_org(value) -> tuple[str, str]:
    if value is None or not str(value).strip():
        raise ValueError("empty organization")
    text = sanitize_excel_cell(str(value).strip())
    match = _ORG_PREFIX_RE.match(text)
    if match:
        prefix, body = match.group(1), match.group(2).strip()
        location = "INSCHOOL" if prefix == "학교" else "OUTSCHOOL"
        org = body if body else text
        return location, sanitize_excel_cell(org)[:150]
    return "OUTSCHOOL", text[:150]


def _normalize_neis_text(value) -> str:
    if value is None or not str(value).strip():
        raise ValueError("empty content")
    text = _CEDILLA_COMMA_RE.sub(", ", str(value))
    text = _WHITESPACE_RE.sub(" ", text).strip()
    return sanitize_excel_cell(text)


def _parse_neis_hours(value) -> Decimal:
    if isinstance(value, bool) or value is None:
        raise ValueError("invalid hours")
    try:
        hours = Decimal(str(value).strip())
    except (InvalidOperation, ValueError) as exc:
        raise ValueError("invalid decimal hours") from exc
    if not hours.is_finite() or hours <= 0 or hours % Decimal("0.5") != 0:
        raise ValueError("hours must be positive multiple of 0.5")
    return hours


def _neis_confirmation_key(
    grade: int, class_no: int, number: int, date_key: str, hours: Decimal, org: str, content: str
) -> str:
    identity = [grade, class_no, number, date_key, str(hours.normalize()), org, content]
    digest = hashlib.sha256(json.dumps(identity, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
    return f"NEIS-{digest[:40]}"


def _cell(row: tuple, idx: int):
    return row[idx] if idx < len(row) else None


def _is_footer_row(row: tuple) -> bool:
    joined = _WHITESPACE_RE.sub(" ", " ".join(str(v).strip() for v in row if not _is_blank(v)))
    if not joined:
        return True
    return bool(_FOOTER_PAGE_RE.match(joined))


def _parse_neis_volunteer_sheet(rows: list[tuple]):
    sheet_grade: int | None = None
    sheet_class: int | None = None
    for row in rows[:10]:
        for cell in row:
            if cell is None:
                continue
            match = _CLASS_BANNER_RE.search(str(cell))
            if match:
                sheet_grade = int(match.group(1))
                sheet_class = int(match.group(2))
                break
        if sheet_grade is not None:
            break
    if sheet_grade is None or sheet_class is None or not (1 <= sheet_class <= 99):
        raise AppException(ErrorCode.VALIDATION_ERROR, "NEIS 봉사활동상황 학년/반 정보를 확인할 수 없습니다.")

    col_map: dict[str, int] | None = None
    current: tuple[int, str, int] | None = None
    valid, errors = [], []
    total = 0

    for rownum, row in enumerate(rows, 1):
        detected = _detect_neis_header_map(row)
        if detected is not None:
            col_map = detected
            continue
        if col_map is None:
            continue
        if not any(not _is_blank(v) for v in row):
            continue

        num_val = _cell(row, col_map["number"])
        name_val = _cell(row, col_map["name"])
        grade_val = _cell(row, col_map["grade"])
        date_val = _cell(row, col_map["date"])
        org_val = _cell(row, col_map["org"])
        content_val = _cell(row, col_map["content"])
        hours_val = _cell(row, col_map["hours"])

        has_student_cols = not (_is_blank(num_val) and _is_blank(name_val) and _is_blank(grade_val))
        has_activity_cols = not (
            _is_blank(date_val) and _is_blank(org_val) and _is_blank(content_val) and _is_blank(hours_val)
        )

        # Page break footer rows (e.g. blank A-F, "1 / 6", school name) or trailing notes.
        if not has_student_cols and not has_activity_cols:
            continue
        if not has_student_cols and _is_footer_row(row):
            continue
        if has_student_cols and isinstance(num_val, str) and num_val.strip().startswith("※"):
            continue

        if has_student_cols:
            try:
                number = _parse_exact_int(num_val)
                if _is_blank(name_val):
                    raise ValueError("missing name")
                name = _strip_homonym_suffix(sanitize_excel_cell(str(name_val).strip()))
                grade = _parse_exact_int(grade_val) if not _is_blank(grade_val) else sheet_grade
                current = (number, name, grade)
            except (ValueError, TypeError):
                current = None
                total += 1
                errors.append({"row": rownum, "reason": "INVALID_ROW"})
                continue
            if not has_activity_cols:
                # Enrolled student with zero recorded volunteer rows.
                continue
        else:
            if current is None:
                total += 1
                errors.append({"row": rownum, "reason": "INVALID_ROW"})
                continue
            number, name, grade = current

        total += 1
        if total > 1500:
            raise AppException(ErrorCode.FILE_TOO_LARGE)

        try:
            start_date, end_date, is_range, date_key = _parse_neis_date(date_val)
            location_type, organization = _parse_neis_org(org_val)
            activity_content = _normalize_neis_text(content_val)[:10000]
            title = activity_content[:200]
            approved_hours = _parse_neis_hours(hours_val)
            if is_range:
                span_days = (end_date - start_date).days + 1
                if approved_hours > span_days * Decimal(8):
                    raise ValueError("range hours exceed max daily cap")
            elif approved_hours > Decimal(8):
                raise ValueError("single-day hours exceed 8")
            confirmation_number = _neis_confirmation_key(
                grade, sheet_class, number, date_key, approved_hours, organization, activity_content
            )
            item = NeisVolunteerRow.model_validate(
                {
                    "grade": grade,
                    "class_no": sheet_class,
                    "number": number,
                    "name": name,
                    "confirmation_number": confirmation_number,
                    "title": title,
                    "organization": organization,
                    "location_type": location_type,
                    "start_date": start_date,
                    "activity_date": end_date,
                    "approved_hours": approved_hours,
                    "activity_content": activity_content,
                    "is_range": is_range,
                }
            )
            valid.append((rownum, item))
        except (ValidationError, ValueError, TypeError):
            errors.append({"row": rownum, "reason": "INVALID_ROW"})

    if total == 0:
        raise AppException(ErrorCode.VALIDATION_ERROR, "등록 가능한 봉사활동 내역이 없습니다.")
    return total, valid, errors


def _parse_standard_volunteer_sheet(rows: list[tuple]):
    if not rows:
        raise AppException(ErrorCode.VALIDATION_ERROR, "표준 봉사 업로드 템플릿 헤더가 필요합니다.")
    header = rows[0]
    if header is None or tuple(header[:6]) != HEADERS[:6] or tuple(header) != HEADERS[: len(header)]:
        raise AppException(ErrorCode.VALIDATION_ERROR, "표준 봉사 업로드 템플릿 헤더가 필요합니다.")
    valid, errors = [], []
    total = 0
    for rownum, values in enumerate(rows[1:], 2):
        if not any(v is not None for v in values):
            continue
        total += 1
        if total > 500:
            raise AppException(ErrorCode.FILE_TOO_LARGE)
        data = {
            k: sanitize_excel_cell(v) if isinstance(v, str) else v for k, v in zip(header, values) if v is not None
        }
        for key in ("student_uid", "confirmation_number"):
            value = data.get(key)
            # Excel only preserves 15 significant digits in numeric cells.
            if type(value) in (int, float) and 0 <= value < 10**15 and value == int(value):
                data[key] = str(int(value))
        if hasattr(data.get("activity_date"), "date"):
            data["activity_date"] = data["activity_date"].date()
        try:
            item = ImportRow.model_validate(data)
            valid.append((rownum, item))
        except (ValidationError, ValueError, TypeError):
            errors.append({"row": rownum, "reason": "INVALID_ROW"})
    if total == 0:
        raise AppException(ErrorCode.VALIDATION_ERROR)
    return total, valid, errors


def parse_excel(path: Path):
    validate_xlsx_workbook_limits(path, max_sheets=1, max_rows=2000, max_cols=15, max_total_cells=30000)
    try:
        with ZipFile(path) as archive:
            for entry in archive.infolist():
                if "externalLinks/" in entry.filename:
                    raise AppException(ErrorCode.INVALID_FILE_TYPE)
                if entry.filename.startswith("xl/worksheets/") and entry.filename.endswith(".xml"):
                    with archive.open(entry) as stream:
                        for _, element in iterparse(
                            stream, events=("end",), forbid_dtd=True, forbid_entities=True, forbid_external=True
                        ):
                            if element.tag.rsplit("}", 1)[-1] in {"hyperlink", "f"}:
                                raise AppException(ErrorCode.INVALID_FILE_TYPE, "수식/외부 링크는 허용하지 않습니다.")
                            element.clear()
    except (DefusedXmlException, ParseError) as exc:
        raise AppException(ErrorCode.INVALID_FILE_TYPE) from exc
    # data_only 모드가 수식 캐시를 신뢰하지 않도록 수식/외부 링크를 별도로 거부합니다.
    wb = openpyxl.load_workbook(path, read_only=True, data_only=False, keep_links=True)
    try:
        if getattr(wb, "_external_links", []):
            raise AppException(ErrorCode.INVALID_FILE_TYPE)
        wb.active.reset_dimensions()
        rows = list(_checked_values(wb.active))
    finally:
        wb.close()
    if _is_neis_volunteer_sheet(rows):
        return _parse_neis_volunteer_sheet(rows)
    if len(rows) > 501 or any(len(row) > 9 for row in rows):
        raise AppException(ErrorCode.VALIDATION_ERROR)
    return _parse_standard_volunteer_sheet(rows)


def _checked_values(sheet):
    for cells in sheet.iter_rows():
        if any(c.data_type == "f" or getattr(c, "hyperlink", None) for c in cells):
            raise AppException(ErrorCode.INVALID_FILE_TYPE, "수식/외부 링크는 허용하지 않습니다.")
        yield tuple(c.value for c in cells)
