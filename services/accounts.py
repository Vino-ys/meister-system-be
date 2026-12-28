import json
from datetime import UTC, date, datetime, timedelta
from secrets import token_hex
from uuid import uuid4

from core.audit import AuditAction, record_audit_log
from core.authorization import normalize_role, role_to_code
from core.email import mask_email
from core.exceptions import AppException, ErrorCode
from core.name_utils import (
    derive_login_id_from_email,
    derive_student_placeholder_email,
    derive_student_placeholder_id,
    is_placeholder_email,
    strip_homonym_suffix,
)
from core.security import ensure_password_complexity, generate_initial_password, hash_password
from core.security_utils import mask_login_id, mask_name
from schemas.common import KST, now_kst_iso
from services.account_imports import INVITE_ONLY_MARKER
from services.operations import operation, school_year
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
        row["name"] = mask_name(strip_homonym_suffix(row["name"]))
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
            u.is_deleted,u.must_change_password,
            COALESCE(r.grade,tya.grade) AS grade,COALESCE(r.class,tya.class) AS class_no,r.number,
            tya.position,t.teachers_id AS teacher_id,u.created_at
            FROM (SELECT COUNT(*) total FROM eligible) totals LEFT JOIN page p ON TRUE
            LEFT JOIN users u ON u.uuid=p.uuid LEFT JOIN students s ON s.uuid=u.uuid
            LEFT JOIN teachers t ON t.uuid=u.uuid
            LEFT JOIN student_academic_records r ON r.student_id=s.student_id AND r.year_id=(
                SELECT year_id FROM academic_years WHERE status='ACTIVE')
            LEFT JOIN teacher_yearly_assignments tya ON tya.teacher_id=t.teachers_id AND tya.is_active=TRUE
                AND tya.year_id=(SELECT year_id FROM academic_years WHERE status='ACTIVE')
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
            u.is_deleted,u.must_change_password,
            COALESCE(r.grade,tya.grade) AS grade,COALESCE(r.class,tya.class) AS class_no,r.number,
            tya.position,t.teachers_id AS teacher_id,u.created_at
            FROM users u LEFT JOIN students s ON s.uuid=u.uuid LEFT JOIN teachers t ON t.uuid=u.uuid
            LEFT JOIN student_academic_records r ON r.student_id=s.student_id AND r.year_id=(
                SELECT year_id FROM academic_years WHERE status='ACTIVE')
            LEFT JOIN teacher_yearly_assignments tya ON tya.teacher_id=t.teachers_id AND tya.is_active=TRUE
                AND tya.year_id=(SELECT year_id FROM academic_years WHERE status='ACTIVE')
            WHERE u.is_deleted=%s AND (%s IS NULL OR u.role=%s)
            AND COALESCE(s.is_deleted,0)=0 AND COALESCE(t.is_deleted,0)=0
            AND u.password<>'!PURGED!' AND (s.retention_until IS NULL OR s.retention_until>=%s)
            ORDER BY u.created_at DESC,u.uuid LIMIT %s OFFSET %s""",
            (*filters, page.size, page.offset),
        )
        rows = await cur.fetchall()
    teacher_ids = [row["teacher_id"] for row in rows if row.get("teacher_id") is not None]
    perms_by_teacher: dict[int, list[str]] = {}
    if teacher_ids:
        await cur.execute(
            """SELECT d.teacher_id, d.permission_code
            FROM teacher_delegated_permissions d
            JOIN JSON_TABLE(%s, '$[*]' COLUMNS(tid INT PATH '$')) AS t ON t.tid = d.teacher_id
            ORDER BY d.teacher_id, d.permission_code""",
            (json.dumps(sorted(set(teacher_ids))),),
        )
        for perm_row in await cur.fetchall():
            perms_by_teacher.setdefault(perm_row["teacher_id"], []).append(perm_row["permission_code"])
    for row in rows:
        teacher_id = row.pop("teacher_id", None)
        normalized_role = normalize_role(row["role"])
        position = row.get("position")
        if normalized_role == "teacher":
            position = position or "일반교사"
            delegated = perms_by_teacher.get(teacher_id, [])
        else:
            position = None
            delegated = []
        row.update(
            name=mask_name(strip_homonym_suffix(row["name"])),
            id=mask_login_id(row["id"]),
            email=mask_email(row["email"]) if row["email"] else None,
            role=normalized_role,
            is_deleted=bool(row["is_deleted"]),
            must_change_password=bool(row["must_change_password"]),
            position=position,
            delegated_permissions=delegated,
            created_at=as_kst(row["created_at"]),
        )
    return total, rows


async def update_teacher_role(actor, ip, user_uuid, body):
    details = {}
    async with operation(actor, ip, AuditAction.ROLE_CHANGE.value, "USER", user_uuid, details) as (conn, cur):
        if body.year is None:
            await cur.execute("SELECT year_id,year,status FROM academic_years WHERE status='ACTIVE' FOR UPDATE")
        else:
            await cur.execute("SELECT year_id,year,status FROM academic_years WHERE year=%s FOR UPDATE", (body.year,))
        target = await cur.fetchone()
        if not target:
            raise AppException(ErrorCode.NOT_FOUND, "학년도를 찾을 수 없습니다.")
        if target["status"] == "CLOSED":
            raise AppException(ErrorCode.INACTIVE_YEAR, "마감된 학년도의 교사 직책은 변경할 수 없습니다.")
        await cur.execute(
            """SELECT u.uuid, t.teachers_id
            FROM users u
            JOIN teachers t ON t.uuid=u.uuid AND COALESCE(t.is_deleted,0)=0
            WHERE u.uuid=%s AND u.is_deleted=FALSE AND u.role=1 AND u.password<>'!PURGED!'
            FOR UPDATE""",
            (user_uuid,),
        )
        teacher = await cur.fetchone()
        if not teacher:
            raise AppException(ErrorCode.NOT_FOUND, "대상 교사 계정을 찾을 수 없습니다.")
        resolved_uuid = teacher["uuid"]
        teacher_id = teacher["teachers_id"]
        year_id = target["year_id"]

        await cur.execute(
            """SELECT position, grade, `class` AS class_no, is_active
            FROM teacher_yearly_assignments
            WHERE teacher_id=%s AND year_id=%s
            FOR UPDATE""",
            (teacher_id, year_id),
        )
        prev_assignment = await cur.fetchone()
        await cur.execute(
            """SELECT permission_code
            FROM teacher_delegated_permissions
            WHERE teacher_id=%s
            FOR UPDATE""",
            (teacher_id,),
        )
        prev_perms = sorted({r["permission_code"] for r in await cur.fetchall()})

        displaced_teacher_ids = []
        if body.position in ("정담임", "부담임"):
            await cur.execute(
                """SELECT teacher_id FROM teacher_yearly_assignments
                WHERE year_id=%s AND grade=%s AND `class`=%s AND position=%s
                  AND teacher_id<>%s AND is_active=TRUE
                FOR UPDATE""",
                (year_id, body.grade, body.class_no, body.position, teacher_id),
            )
            displaced_teacher_ids = [r["teacher_id"] for r in await cur.fetchall()]
            if displaced_teacher_ids:
                await cur.execute(
                    """UPDATE teacher_yearly_assignments SET is_active=FALSE
                    WHERE year_id=%s AND grade=%s AND `class`=%s AND position=%s
                      AND teacher_id<>%s AND is_active=TRUE""",
                    (year_id, body.grade, body.class_no, body.position, teacher_id),
                )

        await cur.execute(
            """INSERT INTO teacher_yearly_assignments(teacher_id,year_id,position,grade,`class`,is_active)
            VALUES (%s,%s,%s,%s,%s,TRUE)
            ON DUPLICATE KEY UPDATE position=%s,grade=%s,`class`=%s,is_active=TRUE""",
            (
                teacher_id,
                year_id,
                body.position,
                body.grade,
                body.class_no,
                body.position,
                body.grade,
                body.class_no,
            ),
        )

        before_set = set(prev_perms)
        after_perms = sorted(set(body.delegated_permissions))
        after_set = set(after_perms)
        removed = sorted(before_set - after_set)
        added = sorted(after_set - before_set)
        if removed:
            await cur.executemany(
                "DELETE FROM teacher_delegated_permissions WHERE teacher_id=%s AND permission_code=%s",
                [(teacher_id, code) for code in removed],
            )
        if added:
            await cur.executemany(
                """INSERT INTO teacher_delegated_permissions(teacher_id,permission_code,granted_by_uuid)
                VALUES (%s,%s,%s)""",
                [(teacher_id, code, actor.uuid) for code in added],
            )
        if added or removed:
            await record_audit_log(
                conn,
                actor=actor,
                action_type=AuditAction.DELEGATED_PERMISSION_CHANGE.value,
                target_type="teachers",
                target_id=teacher_id,
                ip_address=ip,
                details={"year_id": year_id, "added": added, "removed": removed},
                raise_on_error=True,
            )

        details.update(
            {
                "year": target["year"],
                "year_id": year_id,
                "teacher_id": teacher_id,
                "before": {
                    "position": prev_assignment["position"] if prev_assignment else None,
                    "grade": prev_assignment["grade"] if prev_assignment else None,
                    "class_no": prev_assignment["class_no"] if prev_assignment else None,
                    "is_active": bool(prev_assignment["is_active"]) if prev_assignment else False,
                    "delegated_permissions": prev_perms,
                },
                "after": {
                    "position": body.position,
                    "grade": body.grade,
                    "class_no": body.class_no,
                    "is_active": True,
                    "delegated_permissions": after_perms,
                },
                "displaced_teacher_ids": displaced_teacher_ids,
            }
        )
    return {
        "user_uuid": resolved_uuid,
        "teacher_id": teacher_id,
        "year": target["year"],
        "position": body.position,
        "grade": body.grade,
        "class_no": body.class_no,
        "delegated_permissions": after_perms,
        "updated_at": now_kst_iso(),
    }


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


async def _unique_login_id(cur, base_id: str) -> str:
    candidate = base_id[:50]
    for _ in range(6):
        await cur.execute("SELECT uuid FROM users WHERE id=%s LIMIT 1", (candidate,))
        if not await cur.fetchone():
            return candidate
        suffix = f"_{token_hex(2)}"
        candidate = f"{base_id[: 50 - len(suffix)]}{suffix}"
    raise AppException(ErrorCode.CONFLICT, "사용 가능한 로그인 아이디를 생성할 수 없습니다.")


async def create_student(actor, ip, body):
    clean_name = strip_homonym_suffix(body.name)
    admission_year = body.admission_year or (body.target_year - body.grade + 1)
    if admission_year > body.target_year:
        raise AppException(ErrorCode.VALIDATION_ERROR, "입학년도는 대상 학년도보다 클 수 없습니다.")
    email = body.email or derive_student_placeholder_email(body.student_uid)
    base_id = body.id or (derive_login_id_from_email(body.email) if body.email else derive_student_placeholder_id(body.student_uid))
    issued_initial_password: str | None = None
    if body.initial_password is not None:
        ensure_password_complexity(body.initial_password, username=base_id, email=email)
        pw_hash = await hash_password(body.initial_password)
    elif not is_placeholder_email(email):
        issued_initial_password = generate_initial_password(12)
        pw_hash = await hash_password(issued_initial_password)
    else:
        pw_hash = INVITE_ONLY_MARKER
    user_uuid = str(uuid4())
    details = {"target_year": body.target_year, "grade": body.grade, "class_no": body.class_no, "number": body.number}
    async with operation(actor, ip, "CREATE_STUDENT_ACCOUNT", "STUDENT", body.student_uid, details) as (_, cur):
        year_row = await school_year(cur, body.target_year, write=True)
        year_id = year_row["year_id"]
        await cur.execute("SELECT student_id FROM students WHERE student_uid=%s LIMIT 1 FOR UPDATE", (body.student_uid,))
        if await cur.fetchone():
            raise AppException(ErrorCode.CONFLICT, "이미 등록된 학생고유번호입니다.")
        await cur.execute(
            """SELECT student_id FROM student_academic_records
            WHERE year_id=%s AND grade=%s AND `class`=%s AND number=%s
              AND record_status IN ('ACTIVE','TRANSFERRED_IN','RETAINED') LIMIT 1 FOR UPDATE""",
            (year_id, body.grade, body.class_no, body.number),
        )
        if await cur.fetchone():
            raise AppException(ErrorCode.CONFLICT, "이미 배정된 학급 번호입니다.")
        if body.id is not None:
            await cur.execute("SELECT uuid FROM users WHERE id=%s LIMIT 1", (body.id,))
            if await cur.fetchone():
                raise AppException(ErrorCode.DUPLICATE_LOGIN_ID, "이미 사용 중인 로그인 아이디입니다.")
            login_id = body.id
        else:
            login_id = await _unique_login_id(cur, base_id)
        await cur.execute("SELECT uuid FROM users WHERE LOWER(email)=%s LIMIT 1", (email.lower(),))
        if await cur.fetchone():
            raise AppException(ErrorCode.DUPLICATE_LOGIN_ID, "이미 사용 중인 이메일 주소입니다.")
        await cur.execute("SELECT student_id FROM students WHERE LOWER(email)=%s LIMIT 1", (email.lower(),))
        if await cur.fetchone():
            raise AppException(ErrorCode.DUPLICATE_LOGIN_ID, "이미 등록된 학생 이메일 주소입니다.")
        await cur.execute(
            """INSERT INTO users(uuid,id,email,password,role,must_change_password)
            VALUES(%s,%s,%s,%s,0,TRUE)""",
            (user_uuid, login_id, email, pw_hash),
        )
        await cur.execute(
            """INSERT INTO students(uuid,student_uid,admission_year,name,email)
            VALUES(%s,%s,%s,%s,%s)""",
            (user_uuid, body.student_uid, admission_year, clean_name, email),
        )
        student_id = cur.lastrowid
        await cur.execute(
            """INSERT INTO student_academic_records(student_id,year_id,department,grade,`class`,number)
            VALUES(%s,%s,%s,%s,%s,%s)""",
            (student_id, year_id, body.department, body.grade, body.class_no, body.number),
        )
    return {
        "user_uuid": user_uuid,
        "student_id": student_id,
        "student_uid": body.student_uid,
        "id": login_id,
        "email": email,
        "name": clean_name,
        "target_year": body.target_year,
        "grade": body.grade,
        "class_no": body.class_no,
        "number": body.number,
        "must_change_password": True,
        "initial_password": issued_initial_password,
        "created_at": now_kst_iso(),
    }


async def create_teacher(actor, ip, body):
    clean_name = strip_homonym_suffix(body.name)
    base_id = body.id or derive_login_id_from_email(body.email)
    issued_initial_password: str | None = None
    if body.initial_password is not None:
        ensure_password_complexity(body.initial_password, username=base_id, email=body.email)
        pw_hash = await hash_password(body.initial_password)
    else:
        issued_initial_password = generate_initial_password(12)
        pw_hash = await hash_password(issued_initial_password)
    user_uuid = str(uuid4())
    details = {"position": body.position, "grade": body.grade, "class_no": body.class_no, "year": body.year}
    async with operation(actor, ip, "CREATE_TEACHER_ACCOUNT", "TEACHER", body.email, details) as (_, cur):
        target_year_row = None
        if body.position is not None:
            if body.year is None:
                await cur.execute("SELECT year_id,year,status FROM academic_years WHERE status='ACTIVE' FOR UPDATE")
            else:
                await cur.execute("SELECT year_id,year,status FROM academic_years WHERE year=%s FOR UPDATE", (body.year,))
            target_year_row = await cur.fetchone()
            if not target_year_row:
                raise AppException(ErrorCode.NOT_FOUND, "학년도를 찾을 수 없습니다.")
            if target_year_row["status"] == "CLOSED":
                raise AppException(ErrorCode.INACTIVE_YEAR, "마감된 학년도에는 교사 직책을 배정할 수 없습니다.")
        if body.id is not None:
            await cur.execute("SELECT uuid FROM users WHERE id=%s LIMIT 1", (body.id,))
            if await cur.fetchone():
                raise AppException(ErrorCode.DUPLICATE_LOGIN_ID, "이미 사용 중인 로그인 아이디입니다.")
            login_id = body.id
        else:
            login_id = await _unique_login_id(cur, base_id)
        await cur.execute("SELECT uuid FROM users WHERE LOWER(email)=%s LIMIT 1", (body.email.lower(),))
        if await cur.fetchone():
            raise AppException(ErrorCode.DUPLICATE_LOGIN_ID, "이미 사용 중인 이메일 주소입니다.")
        await cur.execute("SELECT teachers_id FROM teachers WHERE LOWER(email)=%s LIMIT 1", (body.email.lower(),))
        if await cur.fetchone():
            raise AppException(ErrorCode.DUPLICATE_LOGIN_ID, "이미 등록된 교사 이메일 주소입니다.")
        await cur.execute(
            """INSERT INTO users(uuid,id,email,password,role,must_change_password)
            VALUES(%s,%s,%s,%s,1,TRUE)""",
            (user_uuid, login_id, body.email, pw_hash),
        )
        await cur.execute(
            """INSERT INTO teachers(uuid,name,email,position,grade,`class`)
            VALUES(%s,%s,%s,%s,%s,%s)""",
            (user_uuid, clean_name, body.email, body.position or "일반교사", body.grade, body.class_no),
        )
        teacher_id = cur.lastrowid
        if body.position is not None and target_year_row is not None:
            year_id = target_year_row["year_id"]
            if body.position in ("정담임", "부담임"):
                await cur.execute(
                    """UPDATE teacher_yearly_assignments SET is_active=FALSE
                    WHERE year_id=%s AND grade=%s AND `class`=%s AND position=%s AND is_active=TRUE""",
                    (year_id, body.grade, body.class_no, body.position),
                )
            await cur.execute(
                """INSERT INTO teacher_yearly_assignments(teacher_id,year_id,position,grade,`class`,is_active)
                VALUES(%s,%s,%s,%s,%s,TRUE)""",
                (teacher_id, year_id, body.position, body.grade, body.class_no),
            )
    return {
        "user_uuid": user_uuid,
        "teacher_id": teacher_id,
        "id": login_id,
        "email": body.email,
        "name": clean_name,
        "position": body.position,
        "grade": body.grade,
        "class_no": body.class_no,
        "year": target_year_row["year"] if target_year_row else None,
        "must_change_password": True,
        "initial_password": issued_initial_password,
        "created_at": now_kst_iso(),
    }


async def revoke(cur, code):
    await cur.execute(
        "UPDATE invitations SET revoked_at=NOW() WHERE code=%s AND role IN (0,1) AND revoked_at IS NULL", (code,)
    )
    if not cur.rowcount:
        raise AppException(ErrorCode.NOT_FOUND)
    return {"code": code, "revoked": True}
