"""Excel 미리보기는 소유자/목적/연도에 바인딩하고 확정은 DB에서 중복을 차단합니다."""

import asyncio
import hashlib
import json
import re
import secrets
from collections import defaultdict
from decimal import Decimal

from asyncmy.cursors import DictCursor
from asyncmy.errors import IntegrityError

from core.authorization import authenticate_bearer_token
from core.exceptions import AppException, ErrorCode
from core.security import consume_one_time_key
from core.storage import delete_upload_files_safely, validate_file_path_under_root
from schemas.volunteer_imports import ImportPreview, ImportResult, ImportRow, NeisVolunteerRow
from services.partc_scope import academic_year
from services.volunteer_access import lock_actor
from services.volunteer_audit import audit_plan
from services.volunteer_awards import insert_award, lock_eligible_target
from services.volunteer_db import plan_transaction
from services.volunteer_excel_parser import parse_excel
from services.volunteer_plans import _active_year
from services.volunteer_record_validation import semester_for, validate_reviewed_record_budget
from services.volunteer_uploads import save_plan_attachment


def fingerprint(item, sid, source):
    identity = [sid, source, item.confirmation_number.strip()]
    return hashlib.sha256(json.dumps(identity, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def award_row(item, sid, year):
    if isinstance(item, NeisVolunteerRow):
        semester = semester_for(item.activity_date, year["year"])
        semester_for(item.start_date, year["year"])
        special_reason = (
            f"NEIS 공식 기간({item.start_date.isoformat()}~{item.activity_date.isoformat()})"
            if item.is_range
            else None
        )
        return {
            "student_id": sid,
            "year_id": year["year_id"],
            "semester": semester,
            "title": item.title,
            "location_type": item.location_type,
            "category": "GENERAL",
            "organization": item.organization,
            "activity_date": item.activity_date,
            "approved_hours": item.approved_hours,
            "activity_content": item.activity_content,
            "verified_is_holiday": False,
            "verified_has_no_classes": False,
            "verified_special_reason": special_reason,
        }
    return {
        **item.model_dump(),
        "student_id": sid,
        "year_id": year["year_id"],
        "semester": semester_for(item.activity_date, year["year"]),
        "location_type": "OUTSCHOOL",
        "category": "GENERAL",
        "activity_content": "공식 봉사 교환 파일 등록",
    }


def _validate_range_hours(item: NeisVolunteerRow) -> None:
    span_days = (item.activity_date - item.start_date).days + 1
    if span_days < 1 or item.approved_hours > span_days * Decimal(8):
        raise AppException(ErrorCode.VOLUNTEER_DAILY_LIMIT_EXCEEDED)


async def require_import_permission(conn, actor):
    if actor.role == "admin":
        return
    if actor.role != "teacher" or actor.teachers_id is None:
        raise AppException(ErrorCode.FORBIDDEN)
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT t.teachers_id FROM teachers t
            JOIN teacher_delegated_permissions dp ON dp.teacher_id=t.teachers_id
            WHERE t.uuid=%s AND t.teachers_id=%s AND COALESCE(t.is_deleted,FALSE)=FALSE
              AND dp.permission_code='EXCEL_UPLOAD' FOR SHARE""",
            (actor.uuid, actor.teachers_id),
        )
        if await cur.fetchone() is None:
            raise AppException(ErrorCode.FORBIDDEN)


async def match_student(conn, uid, year_id):
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT s.student_id FROM students s JOIN users u ON u.uuid=s.uuid
            JOIN student_academic_records sar ON sar.student_id=s.student_id
            WHERE s.student_uid=%s AND sar.year_id=%s AND COALESCE(s.is_deleted,FALSE)=FALSE
                  AND (s.retention_until IS NULL OR s.retention_until>=DATE(UTC_TIMESTAMP() + INTERVAL 9 HOUR))
            AND u.is_deleted=FALSE AND u.role=0 AND s.enrollment_status IN ('ENROLLED','RETAINED')
            AND sar.record_status IN ('ACTIVE','RETAINED','TRANSFERRED_IN')""",
            (uid, year_id),
        )
        row = await cur.fetchone()
    if row is None:
        raise AppException(ErrorCode.NOT_FOUND)
    return row["student_id"]


_HOMONYM_SUFFIX_RE = re.compile(r"\s*\(\d+\)$")


async def match_neis_student(conn, grade, class_no, number, name, year_id):
    normalized_name = _HOMONYM_SUFFIX_RE.sub("", (name or "").strip()).strip()
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT s.student_id FROM students s JOIN users u ON u.uuid=s.uuid
            JOIN student_academic_records sar ON sar.student_id=s.student_id
            WHERE sar.year_id=%s AND sar.grade=%s AND sar.`class`=%s AND sar.number=%s AND s.name=%s
              AND COALESCE(s.is_deleted,FALSE)=FALSE
              AND (s.retention_until IS NULL OR s.retention_until>=DATE(UTC_TIMESTAMP() + INTERVAL 9 HOUR))
              AND u.is_deleted=FALSE AND u.role=0 AND s.enrollment_status IN ('ENROLLED','RETAINED')
              AND sar.record_status IN ('ACTIVE','RETAINED','TRANSFERRED_IN')""",
            (year_id, grade, class_no, number, normalized_name),
        )
        rows = await cur.fetchall()
    if not rows:
        raise AppException(ErrorCode.NOT_FOUND)
    if len(rows) > 1:
        raise AppException(ErrorCode.CONFLICT)
    return rows[0]["student_id"]


async def preview(database, actor, file, source, redis, *, request=None):
    if actor.role not in {"teacher", "admin"}:
        raise AppException(ErrorCode.FORBIDDEN)
    async with database() as conn:
        await require_import_permission(conn, actor)
    if not file.filename or not file.filename.lower().endswith(".xlsx"):
        raise AppException(ErrorCode.INVALID_FILE_TYPE)
    saved = await save_plan_attachment(file, actor, redis, category="volunteer_records")
    try:
        path = validate_file_path_under_root(saved["file_path"])
        total, items, errors = await asyncio.to_thread(parse_excel, path)
    finally:
        # 여러 학생의 원본 파일을 개인 증빙으로 재사용하지 않습니다.
        await delete_upload_files_safely([saved["file_path"]])
    accepted = []
    source_db = "EXCEL_1365" if source == "1365" else "EXCEL_NEIS"
    seen = set()
    daily_hours = defaultdict(Decimal)
    async with database() as conn:
        if actor.token:
            actor = await authenticate_bearer_token(token=actor.token, conn=conn, redis=redis, request=request)
        if actor.role not in {"teacher", "admin"}:
            raise AppException(ErrorCode.FORBIDDEN)
        async with plan_transaction(conn):
            year = await academic_year(conn)
            if year["status"] != "ACTIVE":
                raise AppException(ErrorCode.INACTIVE_YEAR)
            await lock_actor(conn, actor)
            await require_import_permission(conn, actor)
            for rownum, item in items:
                try:
                    is_neis = isinstance(item, NeisVolunteerRow)
                    if is_neis:
                        sid = await match_neis_student(
                            conn, item.grade, item.class_no, item.number, item.name, year["year_id"]
                        )
                    else:
                        sid = await match_student(conn, item.student_uid, year["year_id"])
                    row = award_row(item, sid, year)
                    digest = fingerprint(item, sid, source_db)
                    async with conn.cursor(cursor=DictCursor) as cur:
                        await cur.execute(
                            "SELECT fingerprint FROM volunteer_import_entries WHERE fingerprint=%s", (digest,)
                        )
                        duplicate = await cur.fetchone()
                    if duplicate or digest in seen:
                        raise AppException(ErrorCode.CONFLICT)
                    if is_neis and item.is_range:
                        _validate_range_hours(item)
                    else:
                        daily_key = (sid, item.activity_date)
                        await validate_reviewed_record_budget(
                            conn,
                            actor,
                            row,
                            approved_hours=item.approved_hours,
                            verified_is_holiday=row.get("verified_is_holiday", False),
                            verified_has_no_classes=row.get("verified_has_no_classes", False),
                            verified_special_reason=row.get("verified_special_reason"),
                            pending_daily_hours=daily_hours[daily_key],
                        )
                        daily_hours[daily_key] += item.approved_hours
                    seen.add(digest)
                    accepted.append(
                        {
                            "row": rownum,
                            "student_id": sid,
                            "kind": "NEIS_SCHOOL_RECORD" if is_neis else "STANDARD",
                            "item": item.model_dump(mode="json"),
                        }
                    )
                except AppException as exc:
                    errors.append({"row": rownum, "reason": exc.error_code.value})
            await audit_plan(
                conn,
                actor,
                "VOLUNTEER_IMPORT_PREVIEW",
                None,
                request=request,
                details={"total": total, "valid": len(accepted), "errors": len(errors)},
            )
    token = secrets.token_hex(32)
    body = {
        "owner": actor.uuid,
        "purpose": "VOLUNTEER_IMPORT",
        "year_id": year["year_id"],
        "source": source_db,
        "items": accepted,
        "errors": len(errors),
    }
    await redis.setex(f"partc:volunteer:preview:{actor.uuid}:{token}", 600, json.dumps(body, ensure_ascii=False))
    return ImportPreview(
        preview_token=token,
        total_rows=total,
        valid_rows_count=len(accepted),
        error_rows_count=len(errors),
        errors=errors,
    )


async def confirm(conn, actor, payload, redis, *, request=None):
    if actor.role not in {"teacher", "admin"}:
        raise AppException(ErrorCode.FORBIDDEN)
    await require_import_permission(conn, actor)
    raw = await consume_one_time_key(redis, f"partc:volunteer:preview:{actor.uuid}:{payload.preview_token}")
    if raw is None:
        raise AppException(ErrorCode.NOT_FOUND)
    body = json.loads(raw)
    if body["owner"] != actor.uuid or body["purpose"] != "VOLUNTEER_IMPORT":
        raise AppException(ErrorCode.FORBIDDEN)
    if body["errors"] and not payload.skip_errors:
        raise AppException(ErrorCode.VALIDATION_ERROR, "오류 행이 있습니다. 다시 미리보기를 실행하십시오.")
    if not body["items"]:
        raise AppException(ErrorCode.VALIDATION_ERROR)
    async with plan_transaction(conn):
        year = await _active_year(conn)
        if year["year_id"] != body["year_id"]:
            raise AppException(ErrorCode.INACTIVE_YEAR)
        await lock_actor(conn, actor)
        await require_import_permission(conn, actor)
        items = sorted(body["items"], key=lambda r: (r["student_id"], r["row"]))
        for sid in sorted({r["student_id"] for r in items}):
            await lock_eligible_target(conn, actor, sid, year["year_id"], disciplinary=False, request=request)
        for entry in items:
            is_neis = entry.get("kind") == "NEIS_SCHOOL_RECORD"
            if is_neis:
                item = NeisVolunteerRow.model_validate(entry["item"])
                sid = await match_neis_student(
                    conn, item.grade, item.class_no, item.number, item.name, year["year_id"]
                )
            else:
                item = ImportRow.model_validate(entry["item"])
                sid = await match_student(conn, item.student_uid, year["year_id"])
            if sid != entry["student_id"]:
                raise AppException(ErrorCode.CONFLICT)
            row = award_row(item, sid, year)
            if is_neis and item.is_range:
                _validate_range_hours(item)
            else:
                await validate_reviewed_record_budget(
                    conn,
                    actor,
                    row,
                    approved_hours=item.approved_hours,
                    verified_is_holiday=row.get("verified_is_holiday", False),
                    verified_has_no_classes=row.get("verified_has_no_classes", False),
                    verified_special_reason=row.get("verified_special_reason"),
                )
            try:
                # UNIQUE 예약부터 원장/감사/알림까지 같은 DB 트랜잭션에 묶습니다.
                async with conn.cursor(cursor=DictCursor) as cur:
                    await cur.execute(
                        "INSERT INTO volunteer_import_entries (fingerprint,year_id) VALUES (%s,%s)",
                        (fingerprint(item, sid, body["source"]), year["year_id"]),
                    )
                result = await insert_award(
                    conn, actor, row, disciplinary=False, source=body["source"], request=request
                )
                async with conn.cursor(cursor=DictCursor) as cur:
                    await cur.execute(
                        "UPDATE volunteer_records SET confirmation_number=%s WHERE volunteer_id=%s",
                        (item.confirmation_number, result.volunteer_id),
                    )
                    await cur.execute(
                        "UPDATE volunteer_import_entries SET volunteer_id=%s WHERE fingerprint=%s",
                        (result.volunteer_id, fingerprint(item, sid, body["source"])),
                    )
            except IntegrityError as exc:
                if exc.args and exc.args[0] == 1062:
                    raise AppException(ErrorCode.CONFLICT) from exc
                raise
        await audit_plan(
            conn,
            actor,
            "VOLUNTEER_IMPORT_CONFIRM",
            None,
            request=request,
            details={"applied": len(items), "source": body["source"]},
        )
        return ImportResult(applied_count=len(items))
