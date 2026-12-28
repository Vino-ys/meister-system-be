from io import BytesIO
from time import monotonic

from openpyxl import load_workbook
from pydantic import ValidationError

from core.exceptions import AppException, ErrorCode
from core.security_utils import (
    DEFAULT_XLSX_PARSE_TIMEOUT_SECONDS,
    contains_excel_formula,
    validate_xlsx_workbook_limits,
)
from schemas.promotions import RosterRow

HEADERS = {
    "학생고유번호": "student_uid",
    "학생개인번호": "student_uid",
    "학년": "grade",
    "반": "class_no",
    "번호": "number",
    "학과": "department",
}
ALLOWED_ROSTER_KEYS = frozenset({"student_uid", "grade", "class_no", "number", "department"})
IGNORED_PORTFOLIO_HEADERS = frozenset(
    {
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
    }
)


def parse_roster(data: bytes) -> dict[str, RosterRow]:
    if not data.startswith(b"PK\x03\x04"):
        raise AppException(ErrorCode.INVALID_FILE_TYPE)
    try:
        validate_xlsx_workbook_limits(data, max_sheets=1, max_cols=15, max_rows=5001)
        deadline = monotonic() + DEFAULT_XLSX_PARSE_TIMEOUT_SECONDS

        def check_timeout():
            if monotonic() > deadline:
                raise AppException(ErrorCode.VALIDATION_ERROR, "Excel 파일 파싱 제한 시간을 초과했습니다.")

        book = load_workbook(BytesIO(data), read_only=True, data_only=False, keep_links=False)
        try:
            check_timeout()
            sheet = book.worksheets[0]
            sheet.reset_dimensions()
            rows = sheet.iter_rows()
            raw_headers = [c.value.strip() if isinstance(c.value, str) else c.value for c in next(rows)]
            headers = [HEADERS.get(h, h) for h in raw_headers]
            required = {"student_uid", "grade", "class_no", "number"}
            active_headers = [h for h in headers if h not in IGNORED_PORTFOLIO_HEADERS]
            if (
                len(raw_headers) != len(set(raw_headers))
                or len(active_headers) != len(set(active_headers))
                or not required <= set(active_headers) <= ALLOWED_ROSTER_KEYS
            ):
                raise AppException(ErrorCode.VALIDATION_ERROR, "학생고유번호, 학년, 반, 번호 열을 확인하세요.")
            roster = {}
            seats = set()
            for index, cells in enumerate(rows, 2):
                check_timeout()
                if all(c.value is None for c in cells):
                    continue
                if len(cells) > len(headers) or any(
                    c.data_type in {"f", "e"} or contains_excel_formula(c.value) for c in cells
                ):
                    raise AppException(ErrorCode.VALIDATION_ERROR, f"{index}행에 허용되지 않는 셀이 있습니다.")
                # Privacy minimization: ignore portfolio PII columns (never store, validate, or log them).
                values = {
                    k: c.value.strip() if isinstance(c.value, str) else c.value
                    for k, c in zip(headers, cells, strict=False)
                    if k in ALLOWED_ROSTER_KEYS
                }
                for field in ("student_uid", "grade", "class_no", "number"):
                    value = values.get(field)
                    if isinstance(value, float) and value.is_integer():
                        values[field] = int(value)
                if type(values.get("student_uid")) is int:
                    values["student_uid"] = str(values["student_uid"])
                try:
                    entry = RosterRow.model_validate(values)
                except ValidationError as exc:
                    raise AppException(
                        ErrorCode.VALIDATION_ERROR, f"{index}행의 학생 번호와 학급을 확인하세요."
                    ) from exc
                key = entry.student_uid.casefold()
                seat = (entry.grade, entry.class_no, entry.number)
                if key in roster or seat in seats:
                    raise AppException(ErrorCode.VALIDATION_ERROR, f"{index}행의 학생 또는 자리가 중복됩니다.")
                roster[key] = entry
                seats.add(seat)
            check_timeout()
            if not roster:
                raise AppException(ErrorCode.VALIDATION_ERROR, "명단이 비어 있습니다.")
            return roster
        finally:
            book.close()
    except AppException:
        raise
    except Exception as exc:
        raise AppException(ErrorCode.INVALID_FILE_TYPE) from exc


def classify(previous, next_grade):
    if previous is None:
        return "TRANSFER_IN"
    if next_grade is None:
        return "GRADUATE" if previous == 3 else "TRANSFER_OUT"
    if next_grade == previous:
        return "RETAIN"
    if next_grade == previous + 1:
        return "PROMOTE"
    return "UNMATCHED"


async def freeze_promotion_source(cur, src_year_id, tgt_year_id, actor_uuid):
    # Keep the previous academic roster and the new year's rules in the same transaction.
    await cur.execute(
        """INSERT INTO promotion_batches (source_year_id,target_year_id,created_by)
           VALUES (%s,%s,%s)""",
        (src_year_id, tgt_year_id, actor_uuid),
    )
    await cur.execute(
        """INSERT INTO promotion_batch_items
           (batch_id,student_id,student_uid,student_name,prev_grade,prev_class,prev_number,
            next_department,change_type,needs_review)
           SELECT %s,s.student_id,s.student_uid,REGEXP_REPLACE(s.name, '[[:space:]]*\\([0-9]+\\)$', ''),r.grade,r.`class`,r.number,
                  r.department,'UNMATCHED',TRUE
           FROM student_academic_records r JOIN students s ON s.student_id=r.student_id LEFT JOIN users su ON su.uuid=s.uuid
           WHERE r.year_id=%s AND COALESCE(s.is_deleted,FALSE)=FALSE AND COALESCE(su.is_deleted,FALSE)=FALSE
             AND r.record_status IN ('ACTIVE','RETAINED','TRANSFERRED_IN','LEAVE')""",
        (cur.lastrowid, src_year_id),
    )
    await cur.execute(
        """INSERT INTO merit_rules
           (year_id,rule_code,type,category,title,description,default_points,related_area,is_active,display_order)
           SELECT %s,rule_code,type,category,title,description,default_points,related_area,is_active,display_order
           FROM merit_rules WHERE year_id=%s""",
        (tgt_year_id, src_year_id),
    )
    await cur.execute(
        """INSERT INTO volunteer_criteria
           (year_id,graduation_goal_hours,weekday_daily_cap_hours,weekday_max_special_cap_hours,
            holiday_daily_cap_hours,assistant_semester_cap_hours)
           SELECT %s,graduation_goal_hours,weekday_daily_cap_hours,weekday_max_special_cap_hours,
                  holiday_daily_cap_hours,assistant_semester_cap_hours
           FROM volunteer_criteria WHERE year_id=%s""",
        (tgt_year_id, src_year_id),
    )
    await cur.execute(
        """INSERT INTO merit_alert_thresholds
           (year_id,threshold_points,alert_level,target_roles_json,message_template,is_active)
           SELECT %s,threshold_points,alert_level,target_roles_json,message_template,is_active
           FROM merit_alert_thresholds WHERE year_id=%s""",
        (tgt_year_id, src_year_id),
    )
