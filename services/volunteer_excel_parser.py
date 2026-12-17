"""DB 세션 없이 코어 크기/Zip 검증 후 제한된 표준 Excel을 파싱합니다."""

from pathlib import Path
from xml.etree.ElementTree import ParseError
from zipfile import ZipFile

import openpyxl
from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import iterparse
from pydantic import ValidationError

from core.exceptions import AppException, ErrorCode
from core.security_utils import sanitize_excel_cell, validate_xlsx_workbook_limits
from schemas.volunteer_imports import ImportRow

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


def parse_excel(path: Path):
    validate_xlsx_workbook_limits(path, max_sheets=1, max_rows=501, max_cols=9, max_total_cells=4509)
    try:
        with ZipFile(path) as archive:
            for entry in archive.infolist():
                if "externalLinks/" in entry.filename:
                    raise AppException(ErrorCode.INVALID_FILE_TYPE)
                if entry.filename.startswith("xl/worksheets/") and entry.filename.endswith(".xml"):
                    with archive.open(entry) as stream:
                        for _, element in iterparse(stream, events=("end",)):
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
        for cells in wb.active.iter_rows():
            if any(c.data_type == "f" or getattr(c, "hyperlink", None) for c in cells):
                raise AppException(ErrorCode.INVALID_FILE_TYPE, "수식/외부 링크는 허용하지 않습니다.")
    finally:
        wb.close()
    wb = openpyxl.load_workbook(path, read_only=True, data_only=True, keep_links=False)
    try:
        sheet = wb.active
        rows = sheet.iter_rows(values_only=True)
        header = next(rows, None)
        if header is None or tuple(header[:6]) != HEADERS[:6] or tuple(header) != HEADERS[: len(header)]:
            raise AppException(ErrorCode.VALIDATION_ERROR, "표준 봉사 업로드 템플릿 헤더가 필요합니다.")
        valid, errors = [], []
        total = 0
        for rownum, values in enumerate(rows, 2):
            if not any(v is not None for v in values):
                continue
            total += 1
            if total > 500:
                raise AppException(ErrorCode.FILE_TOO_LARGE)
            data = {
                k: sanitize_excel_cell(v) if isinstance(v, str) else v for k, v in zip(header, values) if v is not None
            }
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
    finally:
        wb.close()
