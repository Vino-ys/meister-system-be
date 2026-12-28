"""NEIS 출결상황 미리보기·확정(student_attendance Upsert + 선택적 실적 부여)·조회 서비스."""

from __future__ import annotations

import json
import re
import secrets
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from asyncmy.cursors import DictCursor
from starlette.concurrency import run_in_threadpool

from core.audit import record_audit_log
from core.authorization import Actor, authorize_student_access, resolve_teacher_scope
from core.database import restore_autocommit_or_close, rollback_or_close
from core.exceptions import AppException, ErrorCode
from core.security import consume_one_time_key
from schemas.neis_excel import (
    AttendanceConfirm,
    AttendanceConfirmResult,
    AttendanceGrantError,
    AttendancePreview,
    AttendancePreviewItem,
    AttendanceRecordView,
    AttendanceUnmatchedItem,
)
from schemas.teacher_direct_grant import DirectGrant
from services.neis_excel_parser import parse_neis_attendance
from services.partc_scope import academic_year
from services.teacher_direct_grant import grant_direct

PREVIEW_TTL_SECONDS = 900
_ROW_ERRORS = {
    ErrorCode.USER_NOT_FOUND,
    ErrorCode.INVALID_SCORE,
    ErrorCode.VALIDATION_ERROR,
    ErrorCode.EVALUATION_PERIOD_CLOSED,
}
_ZERO = Decimal(0)
_HOMONYM_SUFFIX_RE = re.compile(r"\s*\(\d+\)$")


def _strip_homonym_suffix(name: str) -> str:
    return _HOMONYM_SUFFIX_RE.sub("", str(name).strip())


async def _load_class_students(
    conn: Any, year_id: int, grade: int, class_no: int
) -> tuple[dict[tuple[int, int, int, str], dict[str, Any]], dict[tuple[int, int, int], str]]:
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT s.student_id, s.student_uid, r.grade, r.class AS class_no, r.number, s.name
            FROM students s
            JOIN student_academic_records r ON r.student_id = s.student_id
            JOIN users u ON u.uuid = s.uuid
            WHERE r.year_id = %s AND r.grade = %s AND r.class = %s
              AND COALESCE(s.is_deleted, FALSE) = FALSE AND u.is_deleted = FALSE""",
            (year_id, grade, class_no),
        )
        rows = await cur.fetchall()
    exact: dict[tuple[int, int, int, str], dict[str, Any]] = {}
    by_seat: dict[tuple[int, int, int], str] = {}
    for row in rows:
        name = _strip_homonym_suffix(row["name"])
        seat = (int(row["grade"]), int(row["class_no"]), int(row["number"]))
        exact[(*seat, name)] = row
        by_seat[seat] = name
    return exact, by_seat


async def preview_attendance(
    conn: Any,
    actor: Actor,
    redis: Any,
    data: bytes,
    *,
    semester: int,
    year: int | None = None,
) -> AttendancePreview:
    active = await academic_year(conn)
    if year is not None and year != active["year"]:
        raise AppException(ErrorCode.INACTIVE_YEAR)
    parsed = await run_in_threadpool(parse_neis_attendance, data)
    grade = parsed["grade"]
    class_no = parsed["class_no"]
    exact_map, seat_map = await _load_class_students(conn, active["year_id"], grade, class_no)

    items: list[AttendancePreviewItem] = []
    unmatched: list[AttendanceUnmatchedItem] = []
    stored_items: list[dict[str, Any]] = []

    for row in parsed["students"]:
        seat = (row["grade"], row["class_no"], row["number"])
        match = exact_map.get((*seat, _strip_homonym_suffix(row["name"])))
        if match is None:
            reason = "NAME_MISMATCH" if seat in seat_map else "STUDENT_NOT_FOUND"
            unmatched.append(
                AttendanceUnmatchedItem(
                    row_number=row["row_number"],
                    grade=row["grade"],
                    class_no=row["class_no"],
                    number=row["number"],
                    name=row["name"],
                    reason=reason,
                )
            )
            continue
        item = AttendancePreviewItem(
            student_id=int(match["student_id"]),
            student_uid=str(match["student_uid"]),
            **row,
        )
        items.append(item)
        stored_items.append(item.model_dump())

    token = secrets.token_hex(32)
    payload = {
        "owner": actor.uuid,
        "year_id": active["year_id"],
        "year": active["year"],
        "semester": semester,
        "grade": grade,
        "class_no": class_no,
        "items": stored_items,
    }
    await redis.setex(
        f"neis_att_preview:{token}",
        PREVIEW_TTL_SECONDS,
        json.dumps(payload, ensure_ascii=False),
    )

    return AttendancePreview(
        preview_token=token,
        year=active["year"],
        semester=semester,
        grade=grade,
        class_no=class_no,
        total_students=len(parsed["students"]),
        matched_count=len(items),
        unmatched_count=len(unmatched),
        items=items,
        unmatched=unmatched,
    )


async def confirm_attendance(
    conn: Any,
    actor: Actor,
    redis: Any,
    body: AttendanceConfirm,
    ip_address: str | None,
) -> AttendanceConfirmResult:
    raw = await consume_one_time_key(redis, f"neis_att_preview:{body.preview_token}")
    if raw is None:
        raise AppException(ErrorCode.NOT_FOUND, "미리보기 토큰이 만료되었거나 이미 사용되었습니다.")
    payload = json.loads(raw)
    if payload.get("owner") != actor.uuid:
        raise AppException(ErrorCode.FORBIDDEN)

    active = await academic_year(conn)
    if active["year_id"] != payload["year_id"]:
        raise AppException(ErrorCode.INACTIVE_YEAR)

    items = payload["items"]
    year_id = payload["year_id"]
    semester = payload["semester"]

    await conn.autocommit(False)
    try:
        async with conn.cursor(cursor=DictCursor) as cur:
            for item in items:
                await cur.execute(
                    """INSERT INTO student_attendance (
                        student_id, year_id, semester, school_days,
                        absence_illness, absence_unexcused, absence_other,
                        tardy_illness, tardy_unexcused, tardy_other,
                        early_leave_illness, early_leave_unexcused, early_leave_other,
                        result_illness, result_unexcused, result_other,
                        remarks, uploaded_by_uuid
                    ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                    ON DUPLICATE KEY UPDATE
                        school_days=VALUES(school_days),
                        absence_illness=VALUES(absence_illness),
                        absence_unexcused=VALUES(absence_unexcused),
                        absence_other=VALUES(absence_other),
                        tardy_illness=VALUES(tardy_illness),
                        tardy_unexcused=VALUES(tardy_unexcused),
                        tardy_other=VALUES(tardy_other),
                        early_leave_illness=VALUES(early_leave_illness),
                        early_leave_unexcused=VALUES(early_leave_unexcused),
                        early_leave_other=VALUES(early_leave_other),
                        result_illness=VALUES(result_illness),
                        result_unexcused=VALUES(result_unexcused),
                        result_other=VALUES(result_other),
                        remarks=VALUES(remarks),
                        uploaded_by_uuid=VALUES(uploaded_by_uuid)""",
                    (
                        item["student_id"],
                        year_id,
                        semester,
                        item["school_days"],
                        item["absence_illness"],
                        item["absence_unexcused"],
                        item["absence_other"],
                        item["tardy_illness"],
                        item["tardy_unexcused"],
                        item["tardy_other"],
                        item["early_leave_illness"],
                        item["early_leave_unexcused"],
                        item["early_leave_other"],
                        item["result_illness"],
                        item["result_unexcused"],
                        item["result_other"],
                        item.get("remarks"),
                        actor.uuid,
                    ),
                )
        await record_audit_log(
            conn,
            actor=actor,
            action_type="NEIS_ATTENDANCE_IMPORT",
            target_type="student_attendance",
            target_id=f"{payload['year']}-{semester}-{payload['grade']}-{payload['class_no']}",
            ip_address=ip_address,
            details={
                "year": payload["year"],
                "semester": semester,
                "grade": payload["grade"],
                "class_no": payload["class_no"],
                "saved_count": len(items),
                "score_mode": body.score_mode,
                "item_id": body.item_id,
            },
            raise_on_error=True,
        )
        await conn.commit()
    except BaseException:
        await rollback_or_close(conn)
        raise
    finally:
        await restore_autocommit_or_close(conn)

    granted_count = 0
    grant_errors: list[AttendanceGrantError] = []
    if body.score_mode == "PERFECT_OR_DEDUCT" and body.item_id is not None and body.perfect_score is not None:
        for item in items:
            computed = body.perfect_score - (
                Decimal(item["absence_unexcused"]) * body.unexcused_absence_penalty
            ) - (Decimal(item["tardy_unexcused"]) * body.unexcused_late_penalty)
            score = max(_ZERO, computed).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            content = (
                f"{payload['year']}학년도 {semester}학기 출결 "
                f"(미인정결석 {item['absence_unexcused']}, 미인정지각 {item['tardy_unexcused']})"
            )
            try:
                await grant_direct(
                    conn,
                    actor,
                    DirectGrant(student_id=item["student_id"], item_id=body.item_id, score=score, content=content),
                    ip_address,
                    excel_import=True,
                    expected_year_id=year_id,
                )
                granted_count += 1
            except AppException as exc:
                if exc.error_code not in _ROW_ERRORS:
                    raise
                grant_errors.append(
                    AttendanceGrantError(student_id=item["student_id"], reason=exc.error_code.value)
                )

    return AttendanceConfirmResult(
        year=payload["year"],
        semester=semester,
        saved_count=len(items),
        granted_count=granted_count,
        grant_failed_count=len(grant_errors),
        grant_errors=grant_errors,
    )


async def list_attendance(
    conn: Any,
    actor: Actor,
    *,
    year: int | None = None,
    semester: int | None = None,
    grade: int | None = None,
    class_no: int | None = None,
    student_id: int | None = None,
    request: Any = None,
) -> list[AttendanceRecordView]:
    async with conn.cursor(cursor=DictCursor) as cur:
        if year is None:
            await cur.execute("SELECT year_id, year FROM academic_years WHERE status='ACTIVE'")
        else:
            await cur.execute("SELECT year_id, year FROM academic_years WHERE year=%s", (year,))
        year_row = await cur.fetchone()
    if year_row is None:
        raise AppException(ErrorCode.NOT_FOUND)
    year_id = int(year_row["year_id"])

    if actor.role == "student":
        if actor.student_id is None:
            raise AppException(ErrorCode.FORBIDDEN)
        if student_id is not None and int(student_id) != int(actor.student_id):
            raise AppException(ErrorCode.FORBIDDEN)
        student_id = int(actor.student_id)
    elif actor.role == "teacher":
        if student_id is not None:
            student_id = await authorize_student_access(
                actor, student_id, conn, year_id=year_id, action="read", request=request
            )
        else:
            scope = await resolve_teacher_scope(
                actor, conn, requested_grade=grade, requested_class=class_no, request=request
            )
            grade = scope["grade"]
            class_no = scope["class_no"]
    elif actor.role != "admin":
        raise AppException(ErrorCode.FORBIDDEN)

    conditions = ["a.year_id = %s"]
    params: list[Any] = [year_id]
    if semester is not None:
        conditions.append("a.semester = %s")
        params.append(semester)
    if student_id is not None:
        conditions.append("a.student_id = %s")
        params.append(student_id)
    if grade is not None:
        conditions.append("r.grade = %s")
        params.append(grade)
    if class_no is not None:
        conditions.append("r.class = %s")
        params.append(class_no)

    where_sql = " AND ".join(conditions)
    query = (
        "SELECT a.attendance_id, a.student_id, s.student_uid, s.name AS student_name, "
        "y.year, a.semester, r.grade, r.class AS class_no, r.number, a.school_days, "
        "a.absence_illness, a.absence_unexcused, a.absence_other, "
        "a.tardy_illness, a.tardy_unexcused, a.tardy_other, "
        "a.early_leave_illness, a.early_leave_unexcused, a.early_leave_other, "
        "a.result_illness, a.result_unexcused, a.result_other, "
        "a.remarks, a.updated_at "
        "FROM student_attendance a "
        "JOIN academic_years y ON y.year_id = a.year_id "
        "JOIN students s ON s.student_id = a.student_id "
        "JOIN users u ON u.uuid = s.uuid "
        "JOIN student_academic_records r ON r.student_id = a.student_id AND r.year_id = a.year_id "
        f"WHERE {where_sql} "
        "ORDER BY r.grade, r.class, r.number, a.semester"
    )
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(query, tuple(params))
        rows = await cur.fetchall()

    return [
        AttendanceRecordView(
            attendance_id=int(row["attendance_id"]),
            student_id=int(row["student_id"]),
            student_uid=str(row["student_uid"]),
            student_name=str(row["student_name"]),
            year=int(row["year"]),
            semester=int(row["semester"]),
            grade=int(row["grade"]),
            class_no=int(row["class_no"]),
            number=int(row["number"]),
            school_days=int(row["school_days"]),
            absence_illness=int(row["absence_illness"]),
            absence_unexcused=int(row["absence_unexcused"]),
            absence_other=int(row["absence_other"]),
            tardy_illness=int(row["tardy_illness"]),
            tardy_unexcused=int(row["tardy_unexcused"]),
            tardy_other=int(row["tardy_other"]),
            early_leave_illness=int(row["early_leave_illness"]),
            early_leave_unexcused=int(row["early_leave_unexcused"]),
            early_leave_other=int(row["early_leave_other"]),
            result_illness=int(row["result_illness"]),
            result_unexcused=int(row["result_unexcused"]),
            result_other=int(row["result_other"]),
            remarks=row.get("remarks"),
            updated_at=row["updated_at"].isoformat() if row.get("updated_at") is not None else None,
        )
        for row in rows
    ]
