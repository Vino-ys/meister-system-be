"""관리자 설정형 NEIS 학기말 성적 종합일람표 미리보기·확정 서비스."""

from __future__ import annotations

import json
import secrets
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from asyncmy.cursors import DictCursor
from starlette.concurrency import run_in_threadpool

from core.audit import record_audit_log
from core.authorization import Actor
from core.database import restore_autocommit_or_close, rollback_or_close
from core.exceptions import AppException, ErrorCode
from core.security import consume_one_time_key
from schemas.neis_excel import (
    GradeImportConfirm,
    GradeImportError,
    GradeImportResult,
    GradePreview,
    GradePreviewItem,
    GradeSubjectInfo,
    GradeSubjectScore,
    GradeUnmatchedItem,
)
from schemas.teacher_direct_grant import DirectGrant
from services.neis_attendance import _load_class_students, _strip_homonym_suffix
from services.neis_excel_parser import parse_neis_grades
from services.partc_scope import academic_year
from services.teacher_direct_grant import grant_direct

PREVIEW_TTL_SECONDS = 900
_ZERO = Decimal(0)
_HUNDRED = Decimal(100)
_CENT = Decimal("0.01")
_ROW_ERRORS = {
    ErrorCode.USER_NOT_FOUND,
    ErrorCode.INVALID_SCORE,
    ErrorCode.VALIDATION_ERROR,
    ErrorCode.EVALUATION_PERIOD_CLOSED,
}


def compute_student_grade_score(
    student_item: dict[str, Any],
    subjects_by_name: dict[str, dict[str, Any]],
    body: GradeImportConfirm,
    item_max_score: Decimal,
) -> Decimal | None:
    """설정된 산출 규칙(metric/selected_subjects/배점표)으로 학생 1명의 점수를 Decimal 정밀도로 계산합니다."""
    scores_by_name = {sc["name"]: sc for sc in student_item["scores"]}
    metric = body.metric
    result: Decimal | None = None

    if metric == "SUBJECT_RAW":
        subj = body.selected_subjects[0]
        raw = scores_by_name.get(subj, {}).get("raw_score")
        if raw is not None:
            raw_d = Decimal(str(raw))
            result = (raw_d / _HUNDRED) * item_max_score if body.scale_to_max else raw_d
    elif metric == "RAW_AVG":
        raws = [
            Decimal(str(scores_by_name[s]["raw_score"]))
            for s in body.selected_subjects
            if s in scores_by_name and scores_by_name[s].get("raw_score") is not None
        ]
        if raws:
            avg = sum(raws, _ZERO) / Decimal(len(raws))
            result = (avg / _HUNDRED) * item_max_score if body.scale_to_max else avg
    elif metric == "RAW_WEIGHTED_AVG":
        weighted_sum = _ZERO
        total_credits = _ZERO
        for s in body.selected_subjects:
            sc = scores_by_name.get(s)
            if sc is None or sc.get("raw_score") is None:
                continue
            credits = Decimal(int(subjects_by_name[s]["credits"]))
            weighted_sum += Decimal(str(sc["raw_score"])) * credits
            total_credits += credits
        if total_credits > _ZERO:
            wavg = weighted_sum / total_credits
            result = (wavg / _HUNDRED) * item_max_score if body.scale_to_max else wavg
    elif metric == "ACHIEVEMENT":
        mapping = body.achievement_scores or {}
        pts = [
            mapping[scores_by_name[s]["achievement"]]
            for s in body.selected_subjects
            if s in scores_by_name
            and scores_by_name[s].get("achievement") in mapping
        ]
        if pts:
            total = sum(pts, _ZERO)
            result = total if body.achievement_aggregation == "SUM" else total / Decimal(len(pts))
    elif metric == "RANK_GRADE":
        mapping = body.rank_grade_scores or {}
        pts = []
        for s in body.selected_subjects:
            rg = scores_by_name.get(s, {}).get("rank_grade")
            if rg is None:
                continue
            key = str(rg)
            if key in mapping:
                pts.append(mapping[key])
        if pts:
            total = sum(pts, _ZERO)
            result = total if body.rank_grade_aggregation == "SUM" else total / Decimal(len(pts))

    if result is None:
        return None
    clamped = min(max(result, _ZERO), item_max_score)
    return clamped.quantize(_CENT, rounding=ROUND_HALF_UP)


async def preview_grades(
    conn: Any,
    actor: Actor,
    redis: Any,
    data: bytes,
    *,
    year: int | None = None,
    filename: str | None = None,
) -> GradePreview:
    active = await academic_year(conn)
    if year is not None and year != active["year"]:
        raise AppException(ErrorCode.INACTIVE_YEAR)

    parsed = await run_in_threadpool(parse_neis_grades, data)
    grade = parsed["grade"]
    class_no = parsed["class_no"]
    exact_map, seat_map = await _load_class_students(conn, active["year_id"], grade, class_no)

    items: list[GradePreviewItem] = []
    unmatched: list[GradeUnmatchedItem] = []
    stored_items: list[dict[str, Any]] = []
    scored_students = 0
    empty_students = 0

    for row in parsed["students"]:
        if row["has_scores"]:
            scored_students += 1
        else:
            empty_students += 1
        seat = (row["grade"], row["class_no"], row["number"])
        match = exact_map.get((*seat, _strip_homonym_suffix(row["name"])))
        if match is None:
            reason = "NAME_MISMATCH" if seat in seat_map else "STUDENT_NOT_FOUND"
            unmatched.append(
                GradeUnmatchedItem(
                    grade=row["grade"],
                    class_no=row["class_no"],
                    number=row["number"],
                    name=row["name"],
                    reason=reason,
                )
            )
            continue
        item = GradePreviewItem(
            student_id=int(match["student_id"]),
            student_uid=str(match["student_uid"]),
            grade=row["grade"],
            class_no=row["class_no"],
            number=row["number"],
            name=row["name"],
            has_scores=row["has_scores"],
            scores=[GradeSubjectScore(**sc) for sc in row["scores"]],
        )
        items.append(item)
        stored_items.append(item.model_dump())

    subjects = [GradeSubjectInfo(**s) for s in parsed["subjects"]]
    token = secrets.token_hex(32)
    payload = {
        "owner": actor.uuid,
        "year_id": active["year_id"],
        "year": active["year"],
        "detected_year": parsed["detected_year"],
        "detected_semester": parsed["detected_semester"],
        "grade": grade,
        "class_no": class_no,
        "filename": (filename or "")[:255] or None,
        "subjects": [s.model_dump() for s in subjects],
        "items": stored_items,
    }
    await redis.setex(
        f"neis_grade_preview:{token}",
        PREVIEW_TTL_SECONDS,
        json.dumps(payload, ensure_ascii=False),
    )

    return GradePreview(
        preview_token=token,
        year=active["year"],
        detected_year=parsed["detected_year"],
        detected_semester=parsed["detected_semester"],
        grade=grade,
        class_no=class_no,
        subjects=subjects,
        total_students=len(parsed["students"]),
        scored_students=scored_students,
        empty_students=empty_students,
        matched_count=len(items),
        unmatched_count=len(unmatched),
        items=items,
        unmatched=unmatched,
    )


async def confirm_grades(
    conn: Any,
    actor: Actor,
    redis: Any,
    body: GradeImportConfirm,
    ip_address: str | None,
) -> GradeImportResult:
    raw = await consume_one_time_key(redis, f"neis_grade_preview:{body.preview_token}")
    if raw is None:
        raise AppException(ErrorCode.NOT_FOUND, "미리보기 토큰이 만료되었거나 이미 사용되었습니다.")
    payload = json.loads(raw)
    if payload.get("owner") != actor.uuid:
        raise AppException(ErrorCode.FORBIDDEN)

    active = await academic_year(conn)
    if active["year_id"] != payload["year_id"]:
        raise AppException(ErrorCode.INACTIVE_YEAR)

    subjects_by_name = {s["name"]: s for s in payload["subjects"]}
    unknown_subjects = [s for s in body.selected_subjects if s not in subjects_by_name]
    if unknown_subjects:
        raise AppException(
            ErrorCode.VALIDATION_ERROR,
            f"성적표에 없는 과목이 포함되어 있습니다: {', '.join(unknown_subjects)}",
        )

    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT i.is_active, i.is_temporary, COALESCE(i.max_score, a.max_score) AS max_score
            FROM evaluation_items i JOIN certification_areas a ON a.area_id = i.area_id
            WHERE i.item_id = %s AND a.year_id = %s""",
            (body.item_id, payload["year_id"]),
        )
        item_row = await cur.fetchone()
    if item_row is None or not item_row["is_active"]:
        raise AppException(ErrorCode.NOT_FOUND, "대상 평가 항목을 찾을 수 없습니다.")
    if item_row["is_temporary"]:
        raise AppException(ErrorCode.CONFLICT, "일회용 임시 항목은 성적 일괄 부여에 사용할 수 없습니다.")
    item_max_score = Decimal(str(item_row["max_score"]))

    items = payload["items"]
    batch_id = 0
    await conn.autocommit(False)
    try:
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                """INSERT INTO submission_import_batches
                (year_id, item_id, source_type, uploaded_by, original_filename, total_rows)
                VALUES (%s, %s, 'NEIS_GRADE', %s, %s, %s)""",
                (payload["year_id"], body.item_id, actor.uuid, payload.get("filename"), len(items)),
            )
            batch_id = int(cur.lastrowid)
        await conn.commit()
    except BaseException:
        await rollback_or_close(conn)
        raise
    finally:
        await restore_autocommit_or_close(conn)

    success_count = 0
    skipped_count = 0
    errors: list[GradeImportError] = []
    subj_label = ", ".join(body.selected_subjects[:5])
    if len(body.selected_subjects) > 5:
        subj_label += f" 외 {len(body.selected_subjects) - 5}과목"

    for student_item in items:
        score = compute_student_grade_score(student_item, subjects_by_name, body, item_max_score)
        if score is None:
            skipped_count += 1
            continue
        content = f"NEIS 성적({body.metric}): {subj_label}"[:200]
        try:
            view = await grant_direct(
                conn,
                actor,
                DirectGrant(
                    student_id=student_item["student_id"],
                    item_id=body.item_id,
                    score=score,
                    content=content,
                ),
                ip_address,
                excel_import=True,
                expected_year_id=payload["year_id"],
            )
            async with conn.cursor(cursor=DictCursor) as cur:
                await cur.execute(
                    """UPDATE submissions
                    SET import_batch_id = %s, data_source = 'NEIS_IMPORT'
                    WHERE submission_id = %s""",
                    (batch_id, view.submission_id),
                )
            success_count += 1
        except AppException as exc:
            if exc.error_code not in _ROW_ERRORS:
                raise
            errors.append(
                GradeImportError(
                    student_id=student_item["student_id"],
                    student_name=student_item.get("name"),
                    reason=exc.error_code.value,
                )
            )

    await conn.autocommit(False)
    try:
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                """UPDATE submission_import_batches
                SET success_rows = %s, failed_rows = %s
                WHERE batch_id = %s""",
                (success_count, len(errors), batch_id),
            )
        await record_audit_log(
            conn,
            actor=actor,
            action_type="NEIS_GRADE_IMPORT",
            target_type="submission_import_batches",
            target_id=batch_id,
            ip_address=ip_address,
            details={
                "year": payload["year"],
                "item_id": body.item_id,
                "metric": body.metric,
                "selected_subjects": body.selected_subjects,
                "scale_to_max": body.scale_to_max,
                "success_count": success_count,
                "skipped_count": skipped_count,
                "failed_count": len(errors),
            },
            raise_on_error=True,
        )
        await conn.commit()
    except BaseException:
        await rollback_or_close(conn)
        raise
    finally:
        await restore_autocommit_or_close(conn)

    return GradeImportResult(
        batch_id=batch_id,
        year=payload["year"],
        item_id=body.item_id,
        metric=body.metric,
        total_rows=len(items),
        success_count=success_count,
        skipped_count=skipped_count,
        failed_count=len(errors),
        errors=errors,
    )
