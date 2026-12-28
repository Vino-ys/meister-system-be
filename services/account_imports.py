"""Validate the entire workbook before creating accounts or changing placements."""

import json
from io import BytesIO
from secrets import token_hex
from time import monotonic
from uuid import uuid4

from openpyxl import load_workbook
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from core.authorization import authenticate_bearer_token, require_admin
from core.exceptions import AppException, ErrorCode
from core.name_utils import (
    derive_login_id_from_email,
    derive_student_placeholder_email,
    derive_student_placeholder_id,
    is_placeholder_email,
    strip_homonym_suffix,
)
from core.security import generate_initial_password, hash_password_sync
from core.security_utils import (
    DEFAULT_XLSX_PARSE_TIMEOUT_SECONDS,
    contains_excel_formula,
    validate_xlsx_workbook_limits,
)
from schemas.accounts import AccountRow, StudentRow
from services.operations import operation, school_year
from services.promotion_roster import HEADERS, IGNORED_PORTFOLIO_HEADERS

COLUMNS = {**HEADERS, "아이디": "id", "이름": "name", "이메일": "email", "입학년도": "admission_year"}
IGNORED_PORTFOLIO_PII_HEADERS = IGNORED_PORTFOLIO_HEADERS - {"이름"}
MAX_BYTES = 2 * 1024 * 1024
# Invalid bcrypt encoding. Only verified password recovery can set a usable password.
INVITE_ONLY_MARKER = "!UNSET_INVITE_ONLY!"


def parse_accounts(data, student):
    if len(data) > MAX_BYTES:
        raise AppException(ErrorCode.FILE_TOO_LARGE, "명단 파일은 2 MiB 이하여야 합니다.", status_code=413)
    if not data.startswith(b"PK\x03\x04"):
        raise AppException(ErrorCode.INVALID_FILE_TYPE)
    model = StudentRow if student else AccountRow
    required = {key for key, field in model.model_fields.items() if field.is_required()}
    try:
        validate_xlsx_workbook_limits(data, max_sheets=1, max_cols=18, max_rows=501)
        deadline = monotonic() + DEFAULT_XLSX_PARSE_TIMEOUT_SECONDS
        book = load_workbook(BytesIO(data), read_only=True, data_only=False, keep_links=False)
        try:
            sheet = book.worksheets[0]
            sheet.reset_dimensions()
            rows = sheet.iter_rows()
            raw_headers = [c.value.strip() if isinstance(c.value, str) else c.value for c in next(rows)]
            keys = [COLUMNS.get(h, h) for h in raw_headers]
            portfolio_mode = (
                student
                and {"student_uid", "grade", "class_no", "number", "name"} <= set(keys)
                and not ({"id", "email"} & set(keys))
            )
            effective_required = (required - {"id", "email"}) if portfolio_mode else required
            active_keys = [k for k in keys if k not in IGNORED_PORTFOLIO_PII_HEADERS]
            if (
                len(raw_headers) != len(set(raw_headers))
                or len(active_keys) != len(set(active_keys))
                or not effective_required <= set(active_keys) <= model.model_fields.keys()
            ):
                raise AppException(ErrorCode.INVALID_FILE_TYPE, "명단의 열 이름을 확인하세요.")
            result = []
            seen = set()
            for index, cells in enumerate(rows, 2):
                if index > 501 or monotonic() > deadline:
                    raise AppException(ErrorCode.VALIDATION_ERROR, "명단의 행 수 또는 처리 한도를 초과했습니다.")
                if all(c.value is None for c in cells):
                    continue
                if len(cells) > len(keys) or any(
                    c.data_type in ("f", "e") or contains_excel_formula(c.value) for c in cells
                ):
                    raise AppException(ErrorCode.INVALID_FILE_TYPE)
                values = {}
                for k, c in zip(keys, cells, strict=False):
                    if k in IGNORED_PORTFOLIO_PII_HEADERS:
                        continue
                    value = c.value.strip() if isinstance(c.value, str) else c.value
                    if isinstance(value, float) and value.is_integer():
                        value = int(value)
                    if k in ("id", "student_uid") and type(value) is int:
                        value = str(value)
                    if k == "name" and isinstance(value, str):
                        value = strip_homonym_suffix(value)
                    values[k] = value
                if portfolio_mode:
                    raw_uid = values.get("student_uid")
                    if isinstance(raw_uid, str) and raw_uid.strip():
                        values["id"] = derive_student_placeholder_id(raw_uid)
                        values["email"] = derive_student_placeholder_email(raw_uid)
                elif not values.get("id") and isinstance(values.get("email"), str) and values["email"].strip():
                    values["id"] = derive_login_id_from_email(values["email"])
                try:
                    row = model.model_validate(values)
                except ValidationError as exc:
                    raise AppException(ErrorCode.INVALID_FILE_TYPE, f"{index}행의 등록 정보를 확인하세요.") from exc
                unique = {("id", row.id.casefold()), ("email", row.email)}
                if student:
                    unique.update({("uid", row.student_uid.casefold()), (row.grade, row.class_no, row.number)})
                if "id" not in keys and ("id", row.id.casefold()) in seen:
                    # Auto-derived login ID collision inside the same email-only batch: add a short random suffix.
                    base_id = row.id[:45]
                    candidate = base_id
                    while ("id", candidate.casefold()) in seen:
                        candidate = f"{base_id}_{token_hex(2)}"
                    row = row.model_copy(update={"id": candidate})
                    unique = {("id", row.id.casefold()), ("email", row.email)}
                    if student:
                        unique.update({("uid", row.student_uid.casefold()), (row.grade, row.class_no, row.number)})
                if seen & unique:
                    raise AppException(ErrorCode.CONFLICT, f"{index}행에 중복된 계정 또는 학급 번호가 있습니다.")
                seen.update(unique)
                result.append(row)
            if not result:
                raise AppException(ErrorCode.INVALID_FILE_TYPE)
            return result
        finally:
            book.close()
    except AppException:
        raise
    except Exception as exc:
        raise AppException(ErrorCode.INVALID_FILE_TYPE) from exc


async def insert_student_account(cur, row, pw):
    if not pw:
        raise AppException(ErrorCode.CONFLICT, "동기화 중 계정 정보가 변경됐습니다. 다시 시도하세요.")
    uid = str(uuid4())
    await cur.execute(
        """INSERT INTO users(uuid,id,email,password,role,must_change_password)
        VALUES(%s,%s,%s,%s,%s,TRUE)""",
        (uid, row.id, row.email, pw, 0),
    )
    return uid


def student_mismatch_reason(current, record, row, year=None):
    """Compare a parsed roster row against existing student/user/record state."""
    if current is None:
        if row.admission_year and year is not None and row.admission_year > year:
            return "입학년도가 대상 학년도보다 큽니다."
        return None
    if current["is_deleted"] or current["disabled"]:
        return "비활성화(삭제)된 계정입니다."
    if current["enrollment_status"] not in ("ENROLLED", "RETAINED"):
        return "재학/유급 상태가 아닌 학생입니다."
    if current["role"] != 0:
        return "학생 계정이 아닙니다."
    if current["student_uid"].casefold() != row.student_uid.casefold():
        return "학생고유번호가 일치하지 않습니다."
    if current["id"] != row.id:
        return "로그인 아이디가 기존 계정과 다릅니다."
    if (current["account_email"] or "").lower() != row.email:
        return "계정 이메일이 기존 계정과 다릅니다."
    if row.admission_year is not None and current["admission_year"] != row.admission_year:
        return "입학년도가 기존 정보와 다릅니다."
    if (current["email"] or "").lower() != row.email:
        return "학생 이메일이 기존 정보와 다릅니다."
    if record and record["grade"] != row.grade:
        return "학년 변경은 명렬 동기화로 처리할 수 없습니다."
    if record and record["record_status"] not in ("ACTIVE", "TRANSFERRED_IN", "RETAINED"):
        return "비활성 학적 상태입니다."
    return None


def filter_roster_rows(rows, grade, class_no=None):
    return [r for r in rows if r.grade == grade and (class_no is None or r.class_no == class_no)]


async def place_student(cur, row, year, year_id, pw, sync):
    await cur.execute(
        """SELECT s.student_id,s.student_uid,s.email,s.enrollment_status,s.is_deleted,
        s.admission_year,u.id,u.role,u.email account_email,u.is_deleted disabled
        FROM students s LEFT JOIN users u ON u.uuid=s.uuid WHERE s.student_uid=%s FOR UPDATE""",
        (row.student_uid,),
    )
    current = await cur.fetchone()
    if current:
        sid = current["student_id"]
        if not sync:
            raise AppException(ErrorCode.CONFLICT, "기존 학생과 명단의 계정 정보가 일치하지 않습니다.")
        await cur.execute(
            """SELECT grade,record_status FROM student_academic_records
            WHERE student_id=%s AND year_id=%s FOR UPDATE""",
            (sid, year_id),
        )
        record = await cur.fetchone()
        mismatch = student_mismatch_reason(current, record, row, year)
        if mismatch:
            code_msg = (
                "학년 변경과 비활성 학적은 명렬 동기화로 처리할 수 없습니다."
                if record and mismatch in ("학년 변경은 명렬 동기화로 처리할 수 없습니다.", "비활성 학적 상태입니다.")
                else "기존 학생과 명단의 계정 정보가 일치하지 않습니다."
            )
            raise AppException(ErrorCode.CONFLICT, code_msg)
        await cur.execute("UPDATE students SET name=%s WHERE student_id=%s", (row.name, sid))
    else:
        if row.admission_year and row.admission_year > year:
            raise AppException(ErrorCode.VALIDATION_ERROR)
        uid = await insert_student_account(cur, row, pw)
        await cur.execute(
            """INSERT INTO students(uuid,student_uid,admission_year,name,email)
            VALUES(%s,%s,%s,%s,%s)""",
            (uid, row.student_uid, row.admission_year or year - row.grade + 1, row.name, row.email),
        )
        sid = cur.lastrowid
    await cur.execute(
        """INSERT INTO student_academic_records(student_id,year_id,department,grade,class,number)
        VALUES(%s,%s,%s,%s,%s,%s) AS incoming ON DUPLICATE KEY UPDATE
        department=COALESCE(incoming.department,student_academic_records.department),
        grade=incoming.grade,class=incoming.class,number=incoming.number""",
        (sid, year_id, row.department, row.grade, row.class_no, row.number),
    )
    return int(not current)


async def import_accounts(actor, ip, data, year=None, sync=None, progress=None, *, redis, request):
    student = year is not None
    rows = await run_in_threadpool(parse_accounts, data, student)
    known = set()
    if sync:
        rows = [r for r in rows if r.grade == sync.grade and (sync.class_no is None or r.class_no == sync.class_no)]
        if not rows:
            raise AppException(ErrorCode.NOT_FOUND, "해당 학급의 명렬이 없습니다.")
        async with operation(actor, ip, "NEIS_MATCH", "STUDENT", year) as (_, cur):
            await school_year(cur, year)
            await cur.execute(
                """SELECT s.student_uid FROM students s
                JOIN JSON_TABLE(%s,'$[*]' COLUMNS(uid VARCHAR(30) PATH '$')) AS roster
                ON s.student_uid=roster.uid COLLATE utf8mb4_unicode_ci""",
                (json.dumps([row.student_uid for row in rows]),),
            )
            known = {r["student_uid"].casefold() for r in await cur.fetchall()}
    if progress:
        await progress(0, len(rows))
    action = "NEIS_SYNC" if sync else "ACCOUNT_IMPORT"
    created = 0
    issued_credentials: list[dict[str, str | None]] = []

    def _prepare_passwords(target_rows):
        prepared = []
        for row in target_rows:
            if is_placeholder_email(row.email):
                prepared.append((None, INVITE_ONLY_MARKER))
            else:
                plain = generate_initial_password(12)
                prepared.append((plain, hash_password_sync(plain)))
        return prepared

    # Hash auto-issued initial passwords outside the DB transaction (non-blocking threadpool).
    prepared_passwords: dict[str, tuple[str | None, str]] = {}
    if not sync:
        hashes = await run_in_threadpool(_prepare_passwords, rows)
        for row, pair in zip(rows, hashes, strict=True):
            prepared_passwords[row.email.lower()] = pair

    async def _ensure_unique_id(cur, candidate: str, reserved: set[str]) -> str:
        base = candidate[:45]
        current_id = candidate[:50]
        for _ in range(6):
            if current_id.casefold() not in reserved:
                await cur.execute("SELECT uuid FROM users WHERE id=%s LIMIT 1", (current_id,))
                if not await cur.fetchone():
                    reserved.add(current_id.casefold())
                    return current_id
            current_id = f"{base}_{token_hex(2)}"
        raise AppException(ErrorCode.CONFLICT, "사용 가능한 로그인 아이디를 생성할 수 없습니다.")

    async with operation(actor, ip, action, "STUDENT" if student else "TEACHER", year, {"count": len(rows)}) as (
        conn,
        cur,
    ):
        current = await authenticate_bearer_token(token=actor.token, conn=conn, redis=redis, request=request)
        await require_admin(actor=current)
        if current.uuid != actor.uuid:
            raise AppException(ErrorCode.FORBIDDEN)
        reserved_ids: set[str] = set()
        if student:
            year_id = (await school_year(cur, year, write=True))["year_id"]
            await cur.execute(
                """SELECT student_id,grade,class,number FROM student_academic_records
                WHERE year_id=%s FOR UPDATE""",
                (year_id,),
            )
            await cur.fetchall()
            for row in rows:
                if sync:
                    plain_pw = None
                    pw_hash = None if row.student_uid.casefold() in known else INVITE_ONLY_MARKER
                    target_row = row
                else:
                    plain_pw, pw_hash = prepared_passwords[row.email.lower()]
                    unique_id = await _ensure_unique_id(cur, row.id, reserved_ids)
                    target_row = row if unique_id == row.id else row.model_copy(update={"id": unique_id})
                was_created = await place_student(cur, target_row, year, year_id, pw_hash, sync)
                created += was_created
                if was_created and plain_pw is not None:
                    issued_credentials.append(
                        {
                            "email": target_row.email,
                            "name": target_row.name,
                            "initial_password": plain_pw,
                            "id": target_row.id,
                            "student_uid": target_row.student_uid,
                        }
                    )
            await cur.execute(
                """SELECT grade,class,number FROM student_academic_records WHERE year_id=%s
                AND record_status IN ('ACTIVE','TRANSFERRED_IN','RETAINED') GROUP BY grade,class,number HAVING COUNT(*)>1""",
                (year_id,),
            )
            conflicts = {(r["grade"], r["class"], r["number"]) for r in await cur.fetchall()}
            if any((r.grade, r.class_no, r.number) in conflicts for r in rows):
                raise AppException(ErrorCode.CONFLICT, "이미 배정된 학급 번호입니다.")
        else:
            teachers = []
            for row in rows:
                plain_pw, pw_hash = prepared_passwords[row.email.lower()]
                unique_id = await _ensure_unique_id(cur, row.id, reserved_ids)
                target_row = row if unique_id == row.id else row.model_copy(update={"id": unique_id})
                teachers.append((str(uuid4()), target_row, plain_pw, pw_hash))
            await cur.executemany(
                """INSERT INTO users(uuid,id,email,password,role,must_change_password)
                VALUES(%s,%s,%s,%s,1,TRUE)""",
                [(uid, row.id, row.email, pw_hash) for uid, row, _, pw_hash in teachers],
            )
            await cur.executemany(
                "INSERT INTO teachers(uuid,name,email) VALUES(%s,%s,%s)",
                [(uid, row.name, row.email) for uid, row, _, _ in teachers],
            )
            created = len(teachers)
            for _, row, plain_pw, _ in teachers:
                if plain_pw is not None:
                    issued_credentials.append(
                        {
                            "email": row.email,
                            "name": row.name,
                            "initial_password": plain_pw,
                            "id": row.id,
                            "student_uid": None,
                        }
                    )
    if sync:
        return {"synced_count": len(rows), "updated_students": len(rows) - created, "new_students": created}
    result = {
        "total_rows": len(rows),
        "created_count": created,
        "failed_count": 0,
        "issued_credentials": issued_credentials,
    }
    if student:
        result["academic_records_created"] = created
    return result
