from datetime import UTC, date, datetime, timedelta
from secrets import token_hex

from core.authorization import normalize_role, role_to_code
from core.email import mask_email
from core.exceptions import AppException, ErrorCode
from core.security_utils import mask_login_id, mask_name
from schemas.common import KST, now_kst_iso
from services.operations import operation
from services.partd_dates import kst_today
from services.partd_sessions import revoke_committed_sessions


def as_kst(value):
    return value.replace(tzinfo=UTC).astimezone(KST).isoformat() if value else None


def search_prefix(value):
    return (value or "").replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%"


async def graduates(cur, year, search, page):
    today = kst_today()
    start = date(year, 1, 1) if year else None
    end = date(year + 1, 1, 1) if year else None
    filters = (start, start, end, search or "", today, search_prefix(search))
    await cur.execute(
        """SELECT COUNT(*) AS total FROM students
        WHERE enrollment_status='GRADUATED' AND COALESCE(is_deleted,0)=0 AND retention_until IS NOT NULL
        AND (%s IS NULL OR (graduated_at>=%s AND graduated_at<%s))
        AND (%s='' OR (retention_until>=%s AND name LIKE %s ESCAPE '!'))""",
        filters,
    )
    total = (await cur.fetchone())["total"]
    await cur.execute(
        """SELECT s.student_id,IF(s.retention_until<%s,'***',s.name) AS name,s.graduated_at,s.retention_until,
        s.retention_until<%s AS is_retention_expired,
        f.total_score AS final_score,IF(f.is_certified,'달성','미달성') AS cert_status
        FROM students s LEFT JOIN student_certification_snapshots f
        ON f.student_id=s.student_id AND f.snapshot_type='GRADUATION_FINAL' AND s.retention_until>=%s
        WHERE s.enrollment_status='GRADUATED' AND COALESCE(s.is_deleted,0)=0 AND s.retention_until IS NOT NULL
        AND (%s IS NULL OR (s.graduated_at>=%s AND s.graduated_at<%s))
        AND (%s='' OR (s.retention_until>=%s AND s.name LIKE %s ESCAPE '!'))
        ORDER BY s.graduated_at DESC,s.student_id LIMIT %s OFFSET %s""",
        (today, today, today, *filters, page.size, page.offset),
    )
    rows = await cur.fetchall()
    for row in rows:
        row["name"] = mask_name(row["name"])
        if row["final_score"] is not None:
            row["final_score"] = float(row["final_score"])
        else:
            row["cert_status"] = None
    return total, rows


async def users(cur, role, deleted, search, page):
    filters = (deleted, role, role_to_code(role) if role else None, kst_today())
    if search:
        # Deduplicate matches before looking up accounts. A correlated UNION scans every active user.
        query = search_prefix(search)
        await cur.execute(
            """WITH matches AS (
                SELECT uuid FROM users WHERE id LIKE %s ESCAPE '!'
                UNION SELECT uuid FROM users WHERE email LIKE %s ESCAPE '!'
                UNION SELECT uuid FROM students WHERE name LIKE %s ESCAPE '!'
                UNION SELECT uuid FROM teachers WHERE name LIKE %s ESCAPE '!'
            ), eligible AS (
                SELECT u.uuid,u.created_at FROM matches m JOIN users u ON u.uuid=m.uuid
                LEFT JOIN students s ON s.uuid=u.uuid LEFT JOIN teachers t ON t.uuid=u.uuid
                WHERE u.is_deleted=%s AND (%s IS NULL OR u.role=%s)
                AND COALESCE(s.is_deleted,0)=0 AND COALESCE(t.is_deleted,0)=0
                AND u.password<>'!PURGED!' AND (s.retention_until IS NULL OR s.retention_until>=%s)
            ), page AS (
                SELECT uuid FROM eligible ORDER BY created_at DESC,uuid LIMIT %s OFFSET %s
            )
            SELECT totals.total,u.uuid,u.id,COALESCE(s.name,t.name,u.id) name,u.email,u.role,
            u.is_deleted,u.must_change_password,r.grade,r.class class_no,r.number,u.created_at
            FROM (SELECT COUNT(*) total FROM eligible) totals LEFT JOIN page p ON TRUE
            LEFT JOIN users u ON u.uuid=p.uuid LEFT JOIN students s ON s.uuid=u.uuid
            LEFT JOIN teachers t ON t.uuid=u.uuid
            LEFT JOIN student_academic_records r ON r.student_id=s.student_id AND r.year_id=(
                SELECT year_id FROM academic_years WHERE status='ACTIVE')
            ORDER BY u.created_at DESC,u.uuid""",
            (query, query, query, query, *filters, page.size, page.offset),
        )
        results = await cur.fetchall()
        total = results[0]["total"]
        rows = [row for row in results if row["uuid"] is not None]
        for row in rows:
            del row["total"]
    else:
        await cur.execute(
            """SELECT COUNT(*) AS total FROM users u LEFT JOIN students s ON s.uuid=u.uuid
            LEFT JOIN teachers t ON t.uuid=u.uuid WHERE u.is_deleted=%s AND (%s IS NULL OR u.role=%s)
            AND COALESCE(s.is_deleted,0)=0 AND COALESCE(t.is_deleted,0)=0
            AND u.password<>'!PURGED!' AND (s.retention_until IS NULL OR s.retention_until>=%s)""",
            filters,
        )
        total = (await cur.fetchone())["total"]
        await cur.execute(
            """SELECT u.uuid,u.id,COALESCE(s.name,t.name,u.id) name,u.email,u.role,
            u.is_deleted,u.must_change_password,r.grade,r.class class_no,r.number,u.created_at
            FROM users u LEFT JOIN students s ON s.uuid=u.uuid LEFT JOIN teachers t ON t.uuid=u.uuid
            LEFT JOIN student_academic_records r ON r.student_id=s.student_id AND r.year_id=(
                SELECT year_id FROM academic_years WHERE status='ACTIVE')
            WHERE u.is_deleted=%s AND (%s IS NULL OR u.role=%s)
            AND COALESCE(s.is_deleted,0)=0 AND COALESCE(t.is_deleted,0)=0
            AND u.password<>'!PURGED!' AND (s.retention_until IS NULL OR s.retention_until>=%s)
            ORDER BY u.created_at DESC,u.uuid LIMIT %s OFFSET %s""",
            (*filters, page.size, page.offset),
        )
        rows = await cur.fetchall()
    for row in rows:
        row.update(
            name=mask_name(row["name"]),
            id=mask_login_id(row["id"]),
            email=mask_email(row["email"]) if row["email"] else None,
            role=normalize_role(row["role"]),
            is_deleted=bool(row["is_deleted"]),
            must_change_password=bool(row["must_change_password"]),
            created_at=as_kst(row["created_at"]),
        )
    return total, rows


async def change_state(actor, ip, redis, uid, reason=None):
    deleted = reason is not None
    if uid.casefold() == actor.uuid.casefold():
        raise AppException(ErrorCode.FORBIDDEN)
    action = "USER_DEACTIVATE" if deleted else "USER_RESTORE"
    async with operation(actor, ip, action, "USER", uid, {"reason_provided": deleted}) as (_, cur):
        await cur.execute(
            """SELECT u.uuid,u.role,u.is_deleted,s.retention_until<%s expired
            FROM users u LEFT JOIN students s ON s.uuid=u.uuid LEFT JOIN teachers t ON t.uuid=u.uuid
            WHERE u.uuid=%s AND u.password<>'!PURGED!'
              AND COALESCE(s.is_deleted,0)=0 AND COALESCE(t.is_deleted,0)=0
              AND (u.role<>0 OR s.student_id IS NOT NULL)
              AND (u.role<>1 OR t.teachers_id IS NOT NULL) FOR UPDATE""",
            (kst_today(), uid),
        )
        row = await cur.fetchone()
        if not row or row["expired"]:
            raise AppException(ErrorCode.NOT_FOUND)
        if row["role"] == 2:
            raise AppException(ErrorCode.FORBIDDEN)
        uid = row["uuid"]
        if bool(row["is_deleted"]) == deleted:
            raise AppException(ErrorCode.CONFLICT)
        await cur.execute("UPDATE users SET is_deleted=%s WHERE uuid=%s", (deleted, uid))
    if not await revoke_committed_sessions(redis, uid):
        raise AppException(ErrorCode.SERVICE_UNAVAILABLE, "계정 상태 변경은 완료했으나 세션 폐기에 실패했습니다.")
    data = {"user_uuid": uid, "is_deleted": deleted, "updated_at": now_kst_iso()}
    if deleted:
        data["sessions_revoked"] = True
    return data


async def issue(cur, actor, body):
    expires = (datetime.now(KST) + timedelta(days=body.expires_days)).replace(microsecond=0)
    codes = ["INV-" + token_hex(16).upper() for _ in range(body.count)]
    await cur.executemany(
        """INSERT INTO invitations(code,role,reason,expires_at,created_by_uuid)
        VALUES(%s,%s,%s,%s,%s)""",
        [
            (code, role_to_code(body.role), body.memo, expires.astimezone(UTC).replace(tzinfo=None), actor.uuid)
            for code in codes
        ],
    )
    return [{"code": code, "role": body.role, "expires_at": expires.isoformat()} for code in codes]


async def invitations(cur, role, page):
    filters = (role, role_to_code(role) if role else None)
    await cur.execute(
        "SELECT COUNT(*) total FROM invitations WHERE role IN (0,1) AND revoked_at IS NULL AND (%s IS NULL OR role=%s)",
        filters,
    )
    total = (await cur.fetchone())["total"]
    await cur.execute(
        """SELECT code,role role_code,max_uses,used_count,expires_at<=NOW() is_expired,
        expires_at,created_at FROM invitations WHERE role IN (0,1) AND revoked_at IS NULL AND (%s IS NULL OR role=%s)
        ORDER BY invitation_id DESC LIMIT %s OFFSET %s""",
        (*filters, page.size, page.offset),
    )
    rows = await cur.fetchall()
    for row in rows:
        row.update(
            role=normalize_role(row["role_code"]),
            is_expired=bool(row["is_expired"]),
            expires_at=as_kst(row["expires_at"]),
            created_at=as_kst(row["created_at"]),
        )
    return total, rows


async def revoke(cur, code):
    await cur.execute(
        "UPDATE invitations SET revoked_at=NOW() WHERE code=%s AND role IN (0,1) AND revoked_at IS NULL", (code,)
    )
    if not cur.rowcount:
        raise AppException(ErrorCode.NOT_FOUND)
    return {"code": code, "revoked": True}
