"""
routers/system.py - Part A 관리자 운영, 코드북, 감사 로그, 스토리지 GC 및 알림 카운트 라우터.
(AUTH-12, AUDIT-01, SYS-02, STOR-GC, SYS-PURGE, notifications/unread-count)
"""

from __future__ import annotations

import html
import json
import logging
import secrets
import string
import time
from datetime import UTC, date, datetime, timedelta
from datetime import time as dt_time
from typing import Any

from fastapi import APIRouter, Body, Depends, Query, Request

try:
    from asyncmy.cursors import DictCursor
except (ImportError, ModuleNotFoundError):  # pragma: no cover
    DictCursor = None  # type: ignore

from core.audit import AuditAction, record_audit_log, verify_audit_log_integrity
from core.authorization import Actor, get_current_user, require_roles
from core.circuit_breaker import StrictRedisWrapper
from core.config import get_settings
from core.database import acquire_db, get_db, get_redis, restore_autocommit_or_close, rollback_or_close
from core.email import send_email, validate_email_format
from core.exceptions import AppException, ErrorCode, RedisUnavailableError
from core.pagination import build_page_metadata
from core.security import (
    check_rate_limit,
    get_client_ip,
    hash_password,
    revoke_all_user_tokens,
    validate_password_complexity,
)
from core.security_utils import mask_ip_address, mask_login_id, mask_name
from core.storage import (
    clean_expired_export_files,
    delete_upload_files_safely,
    find_and_clean_orphan_files,
)
from schemas.auth import AdminResetPasswordRequest, GraduatePurgeRequest, StorageGcRequest, SystemPurgeRequest
from schemas.common import KST, SrFormat

system_router = APIRouter(tags=["Part A - Platform & Auth"])
logger = logging.getLogger("meister.system")

_AUDIT_SORT_MAP: dict[tuple[str, str], str] = {
    ("created_at", "desc"): "created_at DESC, log_id DESC",
    ("created_at", "asc"): "created_at ASC, log_id ASC",
    ("log_id", "desc"): "log_id DESC",
    ("log_id", "asc"): "log_id ASC",
    ("action_type", "desc"): "action_type DESC, log_id DESC",
    ("action_type", "asc"): "action_type ASC, log_id ASC",
}


def _cursor_kwargs() -> dict[str, Any]:
    return {"cursor": DictCursor} if DictCursor is not None else {}


def _generate_temp_password(
    length: int = 12,
    *,
    username: str | None = None,
    email: str | None = None,
) -> str:
    """복잡도 정책(영문 대소문자+숫자+특수문자, 연속/반복/ID포함 금지)을 보장하는 암호학적 임시 비밀번호를 생성합니다."""
    uppers = string.ascii_uppercase
    lowers = string.ascii_lowercase
    digits = string.digits
    specials = "!@#$%^&*"
    all_chars = uppers + lowers + digits + specials
    for _ in range(32):
        chars = [
            secrets.choice(uppers),
            secrets.choice(lowers),
            secrets.choice(digits),
            secrets.choice(specials),
        ] + [secrets.choice(all_chars) for _ in range(max(4, length - 4))]
        secrets.SystemRandom().shuffle(chars)
        candidate = "".join(chars)
        if validate_password_complexity(candidate, username=username, email=email):
            return candidate
    return "".join(chars)


@system_router.post("/admin/users/{user_uuid}/reset-password")
async def admin_reset_password(
    user_uuid: str,
    request: Request,
    req: AdminResetPasswordRequest | None = Body(default=None),
    actor: Actor = Depends(require_roles("admin")),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """[AUTH-12] 관리자 비밀번호 강제 초기화 (must_change_password=TRUE, 전역 세션 무효화, 선택적 이메일 알림)."""
    client_ip = get_client_ip(request)
    await check_rate_limit(redis, f"rl:admin_reset_pw:{actor.uuid}", limit=20, window_seconds=60)
    notify_email = req.notify_email if req is not None else True
    include_temp_password_in_email = req.include_temp_password_in_email if req is not None else False

    async with acquire_db(request=request) as conn, conn.cursor(**_cursor_kwargs()) as cur:
        await cur.execute(
            "SELECT uuid, id, email, role FROM users WHERE uuid = %s AND is_deleted = FALSE LIMIT 1",
            (user_uuid,),
        )
        target = await cur.fetchone()
    if not target:
        raise AppException(ErrorCode.USER_NOT_FOUND, "대상 사용자를 찾을 수 없습니다.")
    if int(target["role"]) == 2 and str(target["uuid"]) != actor.uuid:
        raise AppException(ErrorCode.FORBIDDEN, "다른 관리자 계정의 비밀번호는 강제 초기화할 수 없습니다.")

    temp_pw = _generate_temp_password(12, username=target["id"], email=target.get("email"))
    pw_hash = await hash_password(temp_pw)

    await redis.ping()
    async with acquire_db(request=request) as conn:
        await conn.autocommit(False)
        try:
            async with conn.cursor(**_cursor_kwargs()) as cur:
                await cur.execute(
                    """
                    UPDATE users
                    SET password = %s,
                        must_change_password = TRUE,
                        password_reset_by = %s
                    WHERE uuid = %s AND is_deleted = FALSE
                    """,
                    (pw_hash, actor.uuid, user_uuid),
                )

            await record_audit_log(
                conn,
                actor=actor,
                action_type=AuditAction.ADMIN_RESET_PASSWORD,
                target_type="users",
                target_id=user_uuid,
                target_name=target["id"],
                ip_address=client_ip,
                details={"notify_email": notify_email},
            )
            await revoke_all_user_tokens(redis, user_uuid)
            await conn.commit()
        except BaseException:
            await rollback_or_close(conn)
            raise
        finally:
            await restore_autocommit_or_close(conn)

    try:
        await redis.delete(f"login_lockout:{user_uuid}", f"login_fail:{user_uuid}")
    except (RedisUnavailableError, OSError, TimeoutError, RuntimeError) as exc:
        logger.warning(
            "관리자 비밀번호 초기화 후 로그인 잠금 해제 실패 (user_uuid=%s, exc=%s)",
            user_uuid,
            type(exc).__name__,
        )

    email_notified = False
    target_email = target.get("email")
    if notify_email and target_email and validate_email_format(str(target_email)):
        try:
            safe_login_id = html.escape(str(target["id"]))
            subject = "[BSSM 마이스터 인증제] 관리자 비밀번호 초기화 안내"
            if include_temp_password_in_email:
                safe_temp_pw = html.escape(temp_pw)
                html_body = (
                    f"<p>안녕하세요, <strong>{safe_login_id}</strong>님.</p>"
                    "<p>관리자에 의해 비밀번호가 임시 비밀번호로 초기화되었습니다.</p>"
                    f"<p>임시 비밀번호: <code>{safe_temp_pw}</code></p>"
                    "<p>로그인 후 즉시 새 비밀번호로 변경해 주세요.</p>"
                )
                text_body = (
                    f"안녕하세요, {target['id']}님.\n"
                    f"관리자에 의해 비밀번호가 초기화되었습니다. 임시 비밀번호: {temp_pw}\n"
                    "로그인 후 즉시 새 비밀번호로 변경해 주세요."
                )
            else:
                html_body = (
                    f"<p>안녕하세요, <strong>{safe_login_id}</strong>님.</p>"
                    "<p>관리자에 의해 비밀번호가 초기화되었습니다.</p>"
                    "<p>보안을 위해 임시 비밀번호는 메일에 포함되지 않았습니다. "
                    "담당 관리자에게 별도 안내를 받거나 로그인 화면의 비밀번호 찾기(이메일 OTP)를 이용해 새 비밀번호를 설정해 주세요.</p>"
                )
                text_body = (
                    f"안녕하세요, {target['id']}님.\n"
                    "관리자에 의해 비밀번호가 초기화되었습니다.\n"
                    "담당 관리자에게 별도 안내를 받거나 비밀번호 찾기(이메일 OTP)를 이용해 새 비밀번호를 설정해 주세요."
                )
            await send_email(str(target_email), subject, html_body, text_content=text_body)
            email_notified = True
        except (AppException, OSError, TimeoutError, RuntimeError) as exc:
            logger.warning(
                "관리자 비밀번호 초기화 이메일 발송 실패 (user_uuid=%s, exc=%s)",
                user_uuid,
                type(exc).__name__,
            )

    return SrFormat.ok(
        data={
            "user_uuid": user_uuid,
            "login_id": target["id"],
            "temp_password": temp_pw,
            "must_change_password": True,
            "email_notified": email_notified,
        },
        message="비밀번호가 성공적으로 초기화되었습니다.",
    ).model_dump()


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _kst_day_bounds_utc(day: date) -> tuple[str, str]:
    start_kst = datetime.combine(day, dt_time.min, tzinfo=KST)
    end_kst = start_kst + timedelta(days=1)
    return (
        start_kst.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S"),
        end_kst.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S"),
    )


_PII_TARGET_NAME_TYPES = frozenset(
    {
        "users",
        "user",
        "students",
        "student",
        "teachers",
        "teacher",
        "submission",
        "submissions",
        "volunteer_plan",
        "volunteer_plans",
        "volunteer_record",
        "volunteer_records",
    }
)


def _normalize_audit_row(row: dict[str, Any], *, masked: bool = True) -> dict[str, Any]:
    normalized = dict(row)
    raw_details = normalized.get("details")
    if isinstance(raw_details, str):
        try:
            normalized["details"] = json.loads(raw_details)
        except ValueError:
            pass
    # 무결성 HMAC은 마스킹 전 원본 행 기준으로 먼저 검증
    normalized["integrity_verified"] = verify_audit_log_integrity(normalized)
    created_at = normalized.get("created_at")
    if isinstance(created_at, datetime):
        aware = created_at.replace(tzinfo=UTC) if created_at.tzinfo is None else created_at
        normalized["created_at"] = aware.astimezone(KST).isoformat()
    if masked:
        if normalized.get("actor_id"):
            normalized["actor_id"] = mask_login_id(str(normalized["actor_id"]))
        if normalized.get("actor_name"):
            normalized["actor_name"] = mask_name(str(normalized["actor_name"]))
        if normalized.get("ip_address"):
            normalized["ip_address"] = mask_ip_address(str(normalized["ip_address"]))
        target_type_norm = str(normalized.get("target_type") or "").strip().lower()
        if normalized.get("target_name") and target_type_norm in _PII_TARGET_NAME_TYPES:
            normalized["target_name"] = mask_name(str(normalized["target_name"]))
    return normalized


@system_router.get("/admin/audit-logs")
async def list_audit_logs(
    request: Request,
    action_type: str | None = Query(default=None, description="행위 구분 필터"),
    actor_role: str | None = Query(default=None, description="행위자 역할 (student|teacher|admin)"),
    keyword: str | None = Query(default=None, description="행위자 ID/이름 검색어"),
    start_date: date | None = Query(default=None, description="시작일 (KST YYYY-MM-DD)"),
    end_date: date | None = Query(default=None, description="종료일 (KST YYYY-MM-DD)"),
    sort_by: str = Query(default="created_at", description="정렬 필드"),
    sort_direction: str = Query(default="desc", description="정렬 방향 (asc|desc)"),
    masked: bool = Query(default=True, description="개인정보(ID/성명/IP) 마스킹 표시 여부"),
    page: int = Query(default=1, ge=1, le=10000, description="페이지 번호 (1~10000)"),
    size: int = Query(default=20, ge=1, le=100, description="페이지 크기"),
    _actor: Actor = Depends(require_roles("admin")),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """[AUDIT-01] 통합 감사 로그 목록 페이징 조회 (관리자 전용, SARGable KST->UTC 범위 조건)."""
    await check_rate_limit(redis, f"rl:admin_audit:{_actor.uuid}", limit=60, window_seconds=60)
    if start_date is not None and end_date is not None and start_date > end_date:
        raise AppException(ErrorCode.VALIDATION_ERROR, "시작일은 종료일보다 늦을 수 없습니다.")

    sort_key = sort_by.strip()
    sort_dir = sort_direction.strip().lower()
    order_sql = _AUDIT_SORT_MAP.get((sort_key, sort_dir))
    if order_sql is None:
        raise AppException(ErrorCode.VALIDATION_ERROR, "지원하지 않는 감사 로그 정렬 기준입니다.")

    clauses: list[str] = []
    params: list[Any] = []

    if action_type and action_type.strip():
        clauses.append("action_type = %s")
        params.append(action_type.strip())
    if actor_role and actor_role.strip():
        clauses.append("actor_role = %s")
        params.append(actor_role.strip().lower())
    if keyword and keyword.strip():
        kw_pattern = f"%{_escape_like(keyword.strip())}%"
        clauses.append("(actor_id LIKE %s ESCAPE '\\\\' OR actor_name LIKE %s ESCAPE '\\\\')")
        params.extend([kw_pattern, kw_pattern])
    if start_date is not None:
        start_utc, _ = _kst_day_bounds_utc(start_date)
        clauses.append("created_at >= %s")
        params.append(start_utc)
    if end_date is not None:
        _, end_utc = _kst_day_bounds_utc(end_date)
        clauses.append("created_at < %s")
        params.append(end_utc)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    offset = (page - 1) * size

    async with conn.cursor(**_cursor_kwargs()) as cur:
        await cur.execute(
            f"SELECT COUNT(*) AS total FROM system_audit_logs {where_sql}",
            tuple(params),
        )
        cnt_row = await cur.fetchone()
        total = int(cnt_row["total"]) if cnt_row else 0

        await cur.execute(
            f"""
            SELECT log_id, actor_uuid, actor_id, actor_name, actor_role,
                   action_type, target_type, target_id, target_name,
                   ip_address, details, created_at
            FROM system_audit_logs
            {where_sql}
            ORDER BY {order_sql}
            LIMIT %s OFFSET %s
            """,
            (*params, size, offset),
        )
        rows = [_normalize_audit_row(r, masked=masked) for r in (await cur.fetchall() or [])]

    await record_audit_log(
        conn,
        actor=_actor,
        action_type=AuditAction.AUDIT_LOG_VIEW,
        target_type="system_audit_logs",
        ip_address=get_client_ip(request),
        details={
            "action_type": action_type,
            "actor_role": actor_role,
            "has_keyword": bool(keyword and keyword.strip()),
            "start_date": start_date.isoformat() if start_date else None,
            "end_date": end_date.isoformat() if end_date else None,
            "masked": masked,
            "page": page,
            "size": size,
            "result_count": len(rows),
        },
    )

    return SrFormat.ok(
        data=rows,
        message="감사 로그를 조회했습니다.",
        metadata=build_page_metadata(page=page, size=size, total_elements=total),
    ).model_dump()


@system_router.get("/codebook")
async def get_codebook(
    _actor: Actor = Depends(get_current_user),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """[SYS-02] 프론트엔드 드롭다운용 전역 코드북 조회 (활성 학년도 상벌점 기준)."""
    await check_rate_limit(redis, f"rl:codebook:{_actor.uuid}", limit=120, window_seconds=60)
    async with conn.cursor(**_cursor_kwargs()) as cur:
        await cur.execute("SELECT year FROM academic_years ORDER BY year DESC")
        year_rows = await cur.fetchall() or []

        await cur.execute(
            """
            SELECT mr.rule_code, mr.title, mr.type, mr.default_points
            FROM merit_rules mr
            JOIN academic_years ay ON mr.year_id = ay.year_id
            WHERE mr.is_active = TRUE AND ay.status = 'ACTIVE'
            ORDER BY mr.display_order ASC, mr.rule_id ASC
            """
        )
        rule_rows = await cur.fetchall() or []

    years: list[int] = [int(r["year"]) for r in year_rows if r.get("year") is not None]
    merit_rules = [
        {
            "code": r["rule_code"],
            "name": r["title"],
            "type": r["type"],
            "points": float(r["default_points"]),
        }
        for r in rule_rows
    ]

    return SrFormat.ok(
        data={
            "years": years,
            "positions": ["정담임", "부담임", "일반교사"],
            "delegated_permissions": [
                "EXCEL_UPLOAD",
                "BATCH_CONFIRM",
                "COMMITTEE_DELIBERATE",
                "DEMERIT_ALERT_RECEIVER",
            ],
            "merit_rules": merit_rules,
        },
        message="전역 코드북 데이터를 조회했습니다.",
    ).model_dump()


@system_router.post("/admin/storage/gc")
async def run_storage_gc(
    req: StorageGcRequest,
    request: Request,
    actor: Actor = Depends(require_roles("admin")),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """[STOR-GC] DB 미참조 1시간 경과 스토리지 고아 파일 정리 (관리자 전용)."""
    await check_rate_limit(redis, f"rl:storage_gc:{actor.uuid}", limit=10, window_seconds=60)
    effective_age = (
        req.grace_period_hours * 3600
        if req.grace_period_hours is not None
        else req.max_age_seconds
    )
    summary = await find_and_clean_orphan_files(
        conn,
        max_age_seconds=effective_age,
        dry_run=req.dry_run,
    )
    export_summary = await clean_expired_export_files(
        max_age_seconds=min(effective_age, 600),
        dry_run=req.dry_run,
    )
    summary["scanned"] += export_summary["scanned"]
    summary["orphans_found"] += export_summary["orphans_found"]
    summary["orphans_cleaned"] += export_summary["orphans_cleaned"]
    summary["bytes_freed"] += export_summary["bytes_freed"]
    summary["cleaned_files"].extend(export_summary["cleaned_files"])
    summary["expired_exports_found"] = export_summary["orphans_found"]
    summary["expired_exports_cleaned"] = export_summary["orphans_cleaned"]
    audit_summary = {
        **summary,
        "cleaned_files_count": len(summary["cleaned_files"]),
        "cleaned_files": summary["cleaned_files"][:50],
    }
    await record_audit_log(
        conn,
        actor=actor,
        action_type=AuditAction.STORAGE_GC,
        target_type="storage",
        ip_address=get_client_ip(request),
        details=audit_summary,
    )
    return SrFormat.ok(
        data=summary,
        message="스토리지 고아 파일 정리가 완료되었습니다.",
    ).model_dump()


async def _purge_expired_student_in_tx(
    cur: Any,
    sid: int,
    suuid: str | None,
    files_to_unlink: list[str],
) -> None:
    """트랜잭션 내부에서 보존 기한 만료 학생의 모든 하위 데이터 및 PII를 완전 파기합니다."""
    for stu_fp_sql in (
        "SELECT file_path FROM submissions WHERE student_id = %s AND file_path IS NOT NULL AND file_path != ''",
        "SELECT file_path FROM volunteer_plans WHERE student_id = %s AND file_path IS NOT NULL AND file_path != ''",
        "SELECT file_path FROM volunteer_records WHERE student_id = %s AND file_path IS NOT NULL AND file_path != ''",
    ):
        await cur.execute(stu_fp_sql, (sid,))
        for fp_row in await cur.fetchall() or []:
            if fp_row.get("file_path"):
                files_to_unlink.append(str(fp_row["file_path"]))

    await cur.execute(
        "DELETE sl FROM submissions_logs sl JOIN submissions s ON sl.submission_id = s.submission_id WHERE s.student_id = %s",
        (sid,),
    )
    await cur.execute("DELETE FROM submissions WHERE student_id = %s", (sid,))
    await cur.execute("DELETE FROM volunteer_records WHERE student_id = %s", (sid,))
    await cur.execute("DELETE FROM volunteer_plans WHERE student_id = %s", (sid,))
    await cur.execute(
        "DELETE ml FROM merits_log ml JOIN merits m ON ml.merits_point_id = m.merits_point_id WHERE m.student_id = %s",
        (sid,),
    )
    await cur.execute("DELETE FROM merits WHERE student_id = %s", (sid,))
    await cur.execute("DELETE FROM student_academic_records WHERE student_id = %s", (sid,))
    await cur.execute("DELETE FROM student_certification_snapshots WHERE student_id = %s", (sid,))
    await cur.execute("DELETE FROM certification_awards WHERE student_id = %s", (sid,))
    await cur.execute(
        """
        UPDATE promotion_batch_items
        SET student_name = CONCAT('파기완료_', COALESCE(student_id, batch_item_id)),
            student_uid = CONCAT('PURGED-', COALESCE(student_id, batch_item_id))
        WHERE student_id = %s
        """,
        (sid,),
    )
    # M-06: 교사에게 발송된 만료 학생 관련 벌점 임계치 알림도 함께 파기
    await cur.execute(
        "DELETE FROM notifications WHERE target_type = 'MERIT_THRESHOLD' AND target_id LIKE %s",
        (f"{sid}:%",),
    )

    if suuid:
        await cur.execute(
            "DELETE cm FROM chat_messages cm JOIN chat_conversations cc ON cm.conversation_id = cc.conversation_id WHERE cc.user_uuid = %s",
            (suuid,),
        )
        await cur.execute("DELETE FROM chat_conversations WHERE user_uuid = %s", (suuid,))
        await cur.execute("DELETE FROM notifications WHERE recipient_uuid = %s", (suuid,))
        await cur.execute("DELETE FROM password_reset_tokens WHERE user_uuid = %s", (suuid,))
        await cur.execute(
            """
            UPDATE users
            SET id = CONCAT('purged_', uuid),
                password = '!PURGED!',
                email = NULL,
                is_deleted = TRUE
            WHERE uuid = %s
            """,
            (suuid,),
        )

    await cur.execute(
        """
        UPDATE students
        SET student_uid = CONCAT('PURGED-', student_id),
            name = CONCAT('파기완료_', student_id),
            email = CONCAT('purged_', student_id, '@deleted.invalid'),
            is_deleted = TRUE,
            retention_until = NULL
        WHERE student_id = %s
        """,
        (sid,),
    )


@system_router.post("/admin/system/purge")
async def purge_soft_deleted_records(
    req: SystemPurgeRequest,
    request: Request,
    actor: Actor = Depends(require_roles("admin")),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """[SYS-PURGE] 보관 기한 만료 소프트 삭제 레코드 및 만료 학생 PII 영구 파기 (관리자 전용)."""
    await check_rate_limit(redis, f"rl:system_purge:{actor.uuid}", limit=10, window_seconds=60)
    today_kst = datetime.now(KST).date().isoformat()
    results: dict[str, int] = {
        "expired_students": 0,
        "deleted_submissions": 0,
        "deleted_volunteer_plans": 0,
        "deleted_volunteer_records": 0,
        "deleted_merits": 0,
        "deleted_files": 0,
    }
    files_to_unlink: list[str] = []
    purged_uuids: list[str] = []

    include_soft = req.target in ("all", "soft_deleted")
    include_expired = req.target in ("all", "expired_students")

    if req.dry_run:
        async with conn.cursor(**_cursor_kwargs()) as cur:
            if include_expired:
                await cur.execute(
                    "SELECT student_id, uuid FROM students WHERE retention_until IS NOT NULL AND retention_until < %s",
                    (today_kst,),
                )
                results["expired_students"] = len(list(await cur.fetchall() or []))

            if include_soft:
                await cur.execute(
                    "SELECT COUNT(*) AS cnt FROM submissions WHERE is_deleted = TRUE AND updated_at < DATE_SUB(NOW(), INTERVAL %s DAY)",
                    (req.retention_days,),
                )
                results["deleted_submissions"] = int((await cur.fetchone() or {}).get("cnt", 0))

                await cur.execute(
                    "SELECT COUNT(*) AS cnt FROM volunteer_plans WHERE is_deleted = TRUE AND updated_at < DATE_SUB(NOW(), INTERVAL %s DAY)",
                    (req.retention_days,),
                )
                results["deleted_volunteer_plans"] = int((await cur.fetchone() or {}).get("cnt", 0))

                await cur.execute(
                    "SELECT COUNT(*) AS cnt FROM volunteer_records WHERE is_deleted = TRUE AND updated_at < DATE_SUB(NOW(), INTERVAL %s DAY)",
                    (req.retention_days,),
                )
                results["deleted_volunteer_records"] = int((await cur.fetchone() or {}).get("cnt", 0))

                await cur.execute(
                    "SELECT COUNT(*) AS cnt FROM merits WHERE is_deleted = TRUE AND COALESCE(deleted_at, created_at) < DATE_SUB(NOW(), INTERVAL %s DAY)",
                    (req.retention_days,),
                )
                results["deleted_merits"] = int((await cur.fetchone() or {}).get("cnt", 0))

        await record_audit_log(
            conn,
            actor=actor,
            action_type=AuditAction.SYSTEM_PURGE,
            target_type="system",
            ip_address=get_client_ip(request),
            details={"dry_run": True, "target": req.target, "retention_days": req.retention_days, **results},
        )
    else:
        await redis.ping()
        await conn.autocommit(False)
        try:
            async with conn.cursor(**_cursor_kwargs()) as cur:
                if include_soft:
                    for fp_sql in (
                        "SELECT file_path FROM submissions WHERE is_deleted = TRUE AND updated_at < DATE_SUB(NOW(), INTERVAL %s DAY) AND file_path IS NOT NULL AND file_path != ''",
                        "SELECT file_path FROM volunteer_plans WHERE is_deleted = TRUE AND updated_at < DATE_SUB(NOW(), INTERVAL %s DAY) AND file_path IS NOT NULL AND file_path != ''",
                        "SELECT file_path FROM volunteer_records WHERE is_deleted = TRUE AND updated_at < DATE_SUB(NOW(), INTERVAL %s DAY) AND file_path IS NOT NULL AND file_path != ''",
                    ):
                        await cur.execute(fp_sql, (req.retention_days,))
                        for fp_row in await cur.fetchall() or []:
                            if fp_row.get("file_path"):
                                files_to_unlink.append(str(fp_row["file_path"]))

                    await cur.execute(
                        """
                        DELETE sl FROM submissions_logs sl
                        JOIN submissions s ON sl.submission_id = s.submission_id
                        WHERE s.is_deleted = TRUE AND s.updated_at < DATE_SUB(NOW(), INTERVAL %s DAY)
                        """,
                        (req.retention_days,),
                    )
                    await cur.execute(
                        "DELETE FROM submissions WHERE is_deleted = TRUE AND updated_at < DATE_SUB(NOW(), INTERVAL %s DAY)",
                        (req.retention_days,),
                    )
                    results["deleted_submissions"] = int(getattr(cur, "rowcount", 0) or 0)
                    await cur.execute(
                        "DELETE FROM volunteer_records WHERE is_deleted = TRUE AND updated_at < DATE_SUB(NOW(), INTERVAL %s DAY)",
                        (req.retention_days,),
                    )
                    results["deleted_volunteer_records"] = int(getattr(cur, "rowcount", 0) or 0)
                    await cur.execute(
                        "DELETE FROM volunteer_plans WHERE is_deleted = TRUE AND updated_at < DATE_SUB(NOW(), INTERVAL %s DAY)",
                        (req.retention_days,),
                    )
                    results["deleted_volunteer_plans"] = int(getattr(cur, "rowcount", 0) or 0)
                    await cur.execute(
                        """
                        DELETE ml FROM merits_log ml
                        JOIN merits m ON ml.merits_point_id = m.merits_point_id
                        WHERE m.is_deleted = TRUE AND COALESCE(m.deleted_at, m.created_at) < DATE_SUB(NOW(), INTERVAL %s DAY)
                        """,
                        (req.retention_days,),
                    )
                    await cur.execute(
                        "DELETE FROM merits WHERE is_deleted = TRUE AND COALESCE(deleted_at, created_at) < DATE_SUB(NOW(), INTERVAL %s DAY)",
                        (req.retention_days,),
                    )
                    results["deleted_merits"] = int(getattr(cur, "rowcount", 0) or 0)

                if include_expired:
                    # TOCTOU 방지: 트랜잭션 내부에서 FOR UPDATE로 만료 학생 재조회
                    await cur.execute(
                        "SELECT student_id, uuid FROM students WHERE retention_until IS NOT NULL AND retention_until < %s FOR UPDATE",
                        (today_kst,),
                    )
                    expired_students_rows = list(await cur.fetchall() or [])
                    results["expired_students"] = len(expired_students_rows)

                    for stu in expired_students_rows:
                        sid = int(stu["student_id"])
                        suuid = stu.get("uuid")
                        await _purge_expired_student_in_tx(cur, sid, suuid, files_to_unlink)
                        if suuid:
                            purged_uuids.append(str(suuid))

            # SEC-07 Fail-Closed: Critical 감사 로그를 트랜잭션 내부(commit 직전)에 기록하여 실패 시 파기 롤백 보장
            audit_counts = {k: v for k, v in results.items() if k != "deleted_files"}
            await record_audit_log(
                conn,
                actor=actor,
                action_type=AuditAction.SYSTEM_PURGE,
                target_type="system",
                ip_address=get_client_ip(request),
                details={
                    "dry_run": False,
                    "target": req.target,
                    "retention_days": req.retention_days,
                    **audit_counts,
                    "planned_files": len(files_to_unlink),
                },
            )
            await conn.commit()
        except BaseException:
            await rollback_or_close(conn)
            raise
        finally:
            await restore_autocommit_or_close(conn)

        for suuid in purged_uuids:
            try:
                await revoke_all_user_tokens(redis, suuid)
            except (RedisUnavailableError, OSError, TimeoutError, RuntimeError) as exc:
                logger.error("만료 학생 파기 후 세션 무효화 실패 (uuid=%s, err=%s)", suuid, type(exc).__name__)

        results["deleted_files"] = await delete_upload_files_safely(files_to_unlink)

    return SrFormat.ok(
        data={"dry_run": req.dry_run, **results},
        message="보관 기한 만료 데이터 정리가 완료되었습니다." if not req.dry_run else "영구 정리 대상 시뮬레이션 결과를 조회했습니다.",
    ).model_dump()


@system_router.post("/admin/graduates/purge")
async def purge_expired_graduates(
    req: GraduatePurgeRequest,
    request: Request,
    actor: Actor = Depends(require_roles("admin")),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """[DATA-03] 보존 기한 만료 졸업생/전출생 PII 전용 파기 엔드포인트 (개인정보보호법 제21조)."""
    await check_rate_limit(redis, f"rl:graduates_purge:{actor.uuid}", limit=10, window_seconds=60)
    files_to_unlink: list[str] = []
    purged_uuids: list[str] = []
    purged_count = 0
    deleted_files = 0
    cutoff_str = req.cutoff_date.isoformat() if req.cutoff_date is not None else None
    effective_cutoff = cutoff_str if cutoff_str is not None else datetime.now(KST).date().isoformat()

    if req.dry_run:
        async with conn.cursor(**_cursor_kwargs()) as cur:
            await cur.execute(
                "SELECT student_id, uuid FROM students WHERE retention_until IS NOT NULL AND retention_until < %s",
                (effective_cutoff,),
            )
            purged_count = len(list(await cur.fetchall() or []))
        await record_audit_log(
            conn,
            actor=actor,
            action_type=AuditAction.PII_PURGE,
            target_type="students",
            ip_address=get_client_ip(request),
            details={"dry_run": True, "cutoff_date": cutoff_str, "purged_students": purged_count, "deleted_files": 0},
        )
    else:
        await redis.ping()
        await conn.autocommit(False)
        try:
            async with conn.cursor(**_cursor_kwargs()) as cur:
                await cur.execute(
                    "SELECT student_id, uuid FROM students WHERE retention_until IS NOT NULL AND retention_until < %s FOR UPDATE",
                    (effective_cutoff,),
                )
                expired_rows = list(await cur.fetchall() or [])
                purged_count = len(expired_rows)
                for stu in expired_rows:
                    sid = int(stu["student_id"])
                    suuid = stu.get("uuid")
                    await _purge_expired_student_in_tx(cur, sid, suuid, files_to_unlink)
                    if suuid:
                        purged_uuids.append(str(suuid))

            # SEC-07 Fail-Closed: Critical 감사 로그를 트랜잭션 내부(commit 직전)에 기록하여 실패 시 파기 롤백 보장
            await record_audit_log(
                conn,
                actor=actor,
                action_type=AuditAction.PII_PURGE,
                target_type="students",
                ip_address=get_client_ip(request),
                details={
                    "dry_run": False,
                    "cutoff_date": cutoff_str,
                    "purged_students": purged_count,
                    "planned_files": len(files_to_unlink),
                },
            )
            await conn.commit()
        except BaseException:
            await rollback_or_close(conn)
            raise
        finally:
            await restore_autocommit_or_close(conn)

        for suuid in purged_uuids:
            try:
                await revoke_all_user_tokens(redis, suuid)
            except (RedisUnavailableError, OSError, TimeoutError, RuntimeError) as exc:
                logger.error("졸업생 파기 후 세션 무효화 실패 (uuid=%s, err=%s)", suuid, type(exc).__name__)

        deleted_files = await delete_upload_files_safely(files_to_unlink)

    return SrFormat.ok(
        data={
            "dry_run": req.dry_run,
            "cutoff_date": cutoff_str,
            "expired_students": purged_count,
            "deleted_files": deleted_files,
        },
        message="만료 학생 개인정보 파기가 완료되었습니다." if not req.dry_run else "만료 학생 개인정보 파기 대상 시뮬레이션 결과를 조회했습니다.",
    ).model_dump()


@system_router.post("/notifications/stream-ticket")
async def issue_sse_stream_ticket(
    request: Request,
    actor: Actor = Depends(get_current_user),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """[SEC-11e] SSE 연결용 60초 1회용 스트림 티켓 발급 (URL 장기 JWT 노출 차단 + JTI/iat/exp 세션 바인딩)."""
    await check_rate_limit(redis, f"rl:sse_ticket:{actor.uuid}", limit=30, window_seconds=60)
    ticket = secrets.token_urlsafe(32)
    issued_iat = actor.iat if actor.iat > 0 else time.time()
    issued_exp = actor.exp if actor.exp > 0 else int(time.time()) + get_settings().ACCESS_TOKEN_EXPIRE_MINUTES * 60
    await redis.setex(f"sse_ticket:{ticket}", 60, f"{actor.uuid}:{issued_iat}:{actor.jti}:{issued_exp}")
    await record_audit_log(
        conn,
        actor=actor,
        action_type=AuditAction.SSE_TICKET_ISSUE,
        target_type="notifications",
        ip_address=get_client_ip(request),
    )
    return SrFormat.ok(
        data={"ticket": ticket, "expires_in": 60},
        message="SSE 스트림 연결 티켓이 발급되었습니다. (유효시간: 60초, 1회용)",
    ).model_dump()


@system_router.get("/notifications/unread-count")
async def get_unread_notification_count(
    actor: Actor = Depends(get_current_user),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> dict[str, Any]:
    """[NOTIF-COUNT] 현재 사용자의 읽지 않은 알림 개수를 조회합니다 (권한 회수 교사·만료 학생 DEMERIT_ALERT 제외)."""
    await check_rate_limit(redis, f"rl:notif_unread:{actor.uuid}", limit=120, window_seconds=60)
    async with conn.cursor(**_cursor_kwargs()) as cur:
        if actor.role != "teacher":
            await cur.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM notifications
                WHERE recipient_uuid = %s
                  AND is_read = FALSE
                  AND category != 'DEMERIT_ALERT'
                """,
                (actor.uuid,),
            )
        else:
            today_kst = datetime.now(KST).date().isoformat()
            await cur.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM notifications n
                WHERE n.recipient_uuid = %s
                  AND n.is_read = FALSE
                  AND (
                    n.category != 'DEMERIT_ALERT'
                    OR (
                      n.target_type = 'MERIT_THRESHOLD'
                      AND n.target_id REGEXP '^[0-9]+:[0-9]+:[0-9]+$'
                      AND EXISTS (
                        SELECT 1
                        FROM teachers t
                        JOIN student_academic_records sar
                          ON sar.student_id = CAST(SUBSTRING_INDEX(n.target_id, ':', 1) AS UNSIGNED)
                         AND sar.year_id = CAST(SUBSTRING_INDEX(SUBSTRING_INDEX(n.target_id, ':', 2), ':', -1) AS UNSIGNED)
                        JOIN students s
                          ON s.student_id = sar.student_id
                         AND COALESCE(s.is_deleted, FALSE) = FALSE
                         AND (s.retention_until IS NULL OR s.retention_until >= %s)
                        WHERE t.uuid = %s
                          AND COALESCE(t.is_deleted, FALSE) = FALSE
                          AND (
                            EXISTS (
                              SELECT 1
                              FROM teacher_yearly_assignments tya
                              WHERE tya.teacher_id = t.teachers_id
                                AND tya.is_active = TRUE
                                AND tya.year_id = sar.year_id
                                AND tya.position IN ('정담임', '부담임')
                                AND tya.grade = sar.grade
                                AND tya.class = sar.class
                            )
                            OR EXISTS (
                              SELECT 1
                              FROM teacher_delegated_permissions dp
                              WHERE dp.teacher_id = t.teachers_id
                                AND dp.permission_code = 'DEMERIT_ALERT_RECEIVER'
                            )
                          )
                      )
                    )
                  )
                """,
                (actor.uuid, today_kst, actor.uuid),
            )
        row = await cur.fetchone()
    cnt = int(row["cnt"]) if row else 0
    return SrFormat.ok(
        data={"unread_count": cnt},
        message="읽지 않은 알림 개수를 조회했습니다.",
    ).model_dump()
