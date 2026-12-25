import hashlib
import json
import secrets
from collections import Counter
from datetime import datetime

from asyncmy.errors import IntegrityError

from core.audit import AuditAction, record_audit_log
from core.exceptions import AppException, ErrorCode
from schemas.common import KST, now_kst_iso
from schemas.promotions import Confirmed, Prepared, Preview, Reassign, Reassigned, Reviewed, StudentView, Uploaded
from services.calculator import copy_criteria_from_year
from services.partd_sessions import revoke_committed_sessions
from services.promotion_db import transaction
from services.promotion_roster import classify
from services.promotion_snapshot import save_graduation
from services.years import ensure_ready

STATES = {
    "PROMOTE": ("NORMAL_PROMOTED", "PROMOTED", "ENROLLED"),
    "RETAIN": ("REPEATER", "RETAINED", "RETAINED"),
    "GRADUATE": ("GRADUATED", "GRADUATED", "GRADUATED"),
    "TRANSFER_OUT": ("TRANSFERRED_OUT", "TRANSFERRED_OUT", "TRANSFERRED_OUT"),
    "TRANSFER_IN": ("TRANSFERRED_IN", "TRANSFERRED_IN", "ENROLLED"),
    "LEAVE": ("LEAVE", "LEAVE", "LEAVE_OF_ABSENCE"),
    "DROP_OUT": ("DROPOUT", "DROPPED_OUT", "DROPPED_OUT"),
}
LEAVING = {"GRADUATE", "TRANSFER_OUT", "DROP_OUT"}


async def prepare(conn, actor, body, ip):
    try:
        counts = await copy_criteria_from_year(
            conn,
            body.source_year,
            body.target_year,
            actor_uuid=actor.uuid,
            actor=actor,
            ip_address=ip,
            prepare_promotion=True,
        )
    except IntegrityError as exc:
        if exc.args[:1] == (1062,):
            raise AppException(ErrorCode.CONFLICT) from exc
        raise
    return Prepared(target_year=body.target_year, copied_items_count=counts["copied_items_count"])


async def lock_years(cur, year):
    await cur.execute(
        """SELECT year_id,year,status,copied_from_year_id FROM academic_years
        WHERE year IN (%s,%s) ORDER BY year FOR UPDATE""",
        (year - 1, year),
    )
    years = await cur.fetchall()
    if len(years) != 2:
        raise AppException(ErrorCode.NOT_FOUND)
    source, target = years
    if (
        source["status"] != "ACTIVE"
        or target["status"] != "GRACE_PERIOD"
        or target["copied_from_year_id"] != source["year_id"]
    ):
        raise AppException(ErrorCode.CONFLICT, "진급 준비 상태를 확인하세요.")
    await cur.execute(
        """SELECT batch_id FROM promotion_batches WHERE source_year_id=%s AND target_year_id=%s
        AND roster_hash IS NULL AND source_hash IS NULL LIMIT 1""",
        (source["year_id"], target["year_id"]),
    )
    if not await cur.fetchone():
        raise AppException(ErrorCode.CONFLICT, "진급 준비 이력이 없습니다.")
    return source["year_id"], target["year_id"]


async def students(cur, source, target):
    await cur.execute(
        """SELECT s.student_id,s.student_uid,s.name,s.uuid,s.enrollment_status,
        s.admission_year,r.grade,r.`class` AS class_no,r.number,r.department,r.record_status,r.record_id
        FROM students s LEFT JOIN users su ON su.uuid=s.uuid LEFT JOIN student_academic_records r ON r.student_id=s.student_id AND r.year_id=%s
        WHERE COALESCE(s.is_deleted,FALSE)=FALSE AND COALESCE(su.is_deleted,FALSE)=FALSE AND s.enrollment_status IN ('ENROLLED','RETAINED','LEAVE_OF_ABSENCE')
        AND (r.record_status IN ('ACTIVE','RETAINED','TRANSFERRED_IN','LEAVE') OR r.record_id IS NULL)
        ORDER BY s.student_id FOR UPDATE""",
        (source,),
    )
    rows = await cur.fetchall()
    await cur.execute("SELECT record_id FROM student_academic_records WHERE year_id=%s LIMIT 1 FOR UPDATE", (target,))
    if await cur.fetchone():
        raise AppException(ErrorCode.CONFLICT, "대상 연도에 학적이 이미 존재합니다.")
    return {r["student_uid"].casefold(): r for r in rows}


def fingerprint(people, keys):
    records = [people.get(k) for k in sorted(keys)]
    return hashlib.sha256(json.dumps(records, sort_keys=True).encode()).digest()


def digest(token):
    return hashlib.sha256(token.encode()).digest()


async def upload(conn, actor, year, roster, ip):
    token = secrets.token_urlsafe(32)
    async with transaction(conn, actor, "PROMOTION_UPLOAD", year, ip, {"count": len(roster)}) as cur:
        source, target = await lock_years(cur, year)
        people = await students(cur, source, target)
        keys = set(roster) | {k for k, v in people.items() if v["record_id"]}
        await cur.execute(
            """UPDATE promotion_batches SET status='CANCELLED',teacher_mappings=NULL
            WHERE target_year_id=%s AND created_by=%s AND status='PREVIEW' AND roster_hash IS NOT NULL""",
            (target, actor.uuid),
        )
        await cur.execute(
            """INSERT INTO promotion_batches
            (source_year_id,target_year_id,created_by,roster_hash,source_hash) VALUES (%s,%s,%s,%s,%s)""",
            (source, target, actor.uuid, digest(token), fingerprint(people, keys)),
        )
        batch = cur.lastrowid
        items = []
        for key in sorted(keys):
            person = people.get(key, {})
            entry = roster.get(key)
            change = classify(person.get("grade"), entry.grade if entry else None) if person else "UNMATCHED"
            if person.get("enrollment_status") == "LEAVE_OF_ABSENCE" and not entry:
                change = "LEAVE"
            items.append(
                (
                    batch,
                    person.get("student_id"),
                    person["student_uid"] if person else entry.student_uid,
                    person.get("name", "미매칭"),
                    person.get("grade"),
                    person.get("class_no"),
                    person.get("number"),
                    entry.grade if entry else None,
                    entry.class_no if entry else None,
                    entry.number if entry else None,
                    (entry.department if entry else None) or person.get("department"),
                    change,
                    change != "PROMOTE" or person.get("enrollment_status") == "LEAVE_OF_ABSENCE",
                )
            )
        await cur.executemany(
            """INSERT INTO promotion_batch_items
            (batch_id,student_id,student_uid,student_name,prev_grade,prev_class,prev_number,next_grade,next_class,
             next_number,next_department,change_type,needs_review) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            items,
        )
    return Uploaded(roster_token=token, parsed_students_count=len(roster))


async def get_batch(cur, actor, year, token=None):
    source, target = await lock_years(cur, year)
    token_hash = digest(token) if token else None
    await cur.execute(
        """SELECT batch_id,status,previewed_at,teacher_mappings,source_hash,
        created_at < CURRENT_TIMESTAMP() - INTERVAL 1 DAY AS expired
        FROM promotion_batches WHERE target_year_id=%s AND source_year_id=%s AND created_by=%s
        AND roster_hash IS NOT NULL AND ((%s IS NULL AND status='PREVIEW') OR roster_hash=%s) ORDER BY batch_id DESC LIMIT 1 FOR UPDATE""",
        (target, source, actor.uuid, token_hash, token_hash),
    )
    batch = await cur.fetchone()
    if not batch or batch["expired"] or batch["status"] == "CANCELLED":
        raise AppException(ErrorCode.NOT_FOUND, "유효한 반편성 명단이 없습니다. 다시 업로드하세요.")
    if batch["status"] != "PREVIEW":
        raise AppException(ErrorCode.CONFLICT)
    return batch, source, target


async def load_items(cur, batch_id):
    await cur.execute(
        """SELECT student_id,student_uid,student_name,prev_grade,prev_class,next_grade,next_class,
        next_number,next_department,change_type,needs_review FROM promotion_batch_items
        WHERE batch_id=%s ORDER BY batch_item_id FOR UPDATE""",
        (batch_id,),
    )
    return await cur.fetchall()


def summarize(items):
    counts = Counter(i["change_type"] for i in items)
    views = []
    for row in items:
        kind = row["change_type"]
        views.append(
            StudentView(
                student_id=row["student_id"],
                name=row["student_name"],
                current_grade=row["prev_grade"],
                current_class=row["prev_class"],
                new_grade=row["next_grade"],
                new_class=row["next_class"],
                new_number=row["next_number"],
                status=STATES[kind][0] if kind in STATES else "UNMATCHED",
                needs_review=bool(row["needs_review"]),
                retention_until=retention_date().isoformat() if kind in LEAVING else None,
            )
        )
    return Preview(
        total_students=len(items),
        normal_promoted_count=counts["PROMOTE"],
        graduates_count=counts["GRADUATE"],
        transferred_in_count=counts["TRANSFER_IN"],
        transferred_out_count=counts["TRANSFER_OUT"],
        repeaters_count=counts["RETAIN"],
        unmatched_count=counts["UNMATCHED"],
        promotions=views,
    )


def retention_date():
    day = datetime.now(KST).date()
    try:
        return day.replace(year=day.year + 2)
    except ValueError:
        return day.replace(year=day.year + 2, day=28)


async def preview(conn, actor, body, ip):
    async with transaction(conn, actor, "PROMOTION_PREVIEW", body.target_year, ip, {}) as cur:
        batch, _, _ = await get_batch(cur, actor, body.target_year, body.roster_token)
        items = await load_items(cur, batch["batch_id"])
        await cur.execute(
            "UPDATE promotion_batches SET previewed_at=UTC_TIMESTAMP() WHERE batch_id=%s", (batch["batch_id"],)
        )
        return summarize(items)


def reviewed_change(item, status):
    grade = item["prev_grade"]
    if status == "ENROLLED" and item["next_grade"]:
        kind = classify(grade, item["next_grade"])
        if kind != "UNMATCHED":
            return kind
    if grade and status in {"TRANSFERRED_OUT", "LEAVE", "DROPOUT"}:
        return {"TRANSFERRED_OUT": "TRANSFER_OUT", "LEAVE": "LEAVE", "DROPOUT": "DROP_OUT"}[status]
    if grade == 3 and status == "GRADUATED":
        return "GRADUATE"
    raise AppException(ErrorCode.VALIDATION_ERROR, "학년과 반편성에 맞는 학적 상태를 지정하세요.")


async def review(conn, actor, student_id, body, ip):
    async with transaction(conn, actor, "PROMOTION_REVIEW", student_id, ip, {"status": body.enrollment_status}) as cur:
        await cur.execute(
            """SELECT y.year FROM promotion_batches b JOIN academic_years y ON b.target_year_id=y.year_id
            WHERE b.roster_hash=%s AND b.created_by=%s""",
            (digest(body.roster_token), actor.uuid),
        )
        year = await cur.fetchone()
        if not year:
            raise AppException(ErrorCode.NOT_FOUND)
        batch, _, _ = await get_batch(cur, actor, year["year"], body.roster_token)
        if not batch["previewed_at"]:
            raise AppException(ErrorCode.VALIDATION_ERROR)
        params = (batch["batch_id"], student_id)
        await cur.execute(
            """SELECT prev_grade,next_grade FROM promotion_batch_items
            WHERE batch_id=%s AND student_id=%s FOR UPDATE""",
            params,
        )
        item = await cur.fetchone()
        if not item:
            raise AppException(ErrorCode.NOT_FOUND)
        kind = reviewed_change(item, body.enrollment_status)
        await cur.execute(
            """UPDATE promotion_batch_items SET change_type=%s,needs_review=FALSE,review_note=%s
            WHERE batch_id=%s AND student_id=%s""",
            (kind, body.reason, *params),
        )
    return Reviewed(student_id=student_id, enrollment_status=body.enrollment_status, reason=body.reason)


async def validate_teacher_mappings(cur, body):
    await cur.execute("""SELECT t.teachers_id FROM teachers t LEFT JOIN users u ON t.uuid=u.uuid
        WHERE COALESCE(t.is_deleted,FALSE)=FALSE AND (t.uuid IS NULL OR (u.role=1 AND u.is_deleted=FALSE))
        FOR UPDATE""")
    ids = {row["teachers_id"] for row in await cur.fetchall()}
    if any(m.teacher_id not in ids for m in body.mappings):
        raise AppException(ErrorCode.VALIDATION_ERROR, "유효하지 않은 교사입니다.")

    # Delegations have no year column. Require an explicit decision for every current grant.
    await cur.execute("""SELECT d.teacher_id,d.permission_code FROM teacher_delegated_permissions d
        JOIN teachers t ON t.teachers_id=d.teacher_id LEFT JOIN users u ON t.uuid=u.uuid
        WHERE COALESCE(t.is_deleted,FALSE)=FALSE AND (t.uuid IS NULL OR (u.role=1 AND u.is_deleted=FALSE))
        FOR UPDATE""")
    granted = {}
    for row in await cur.fetchall():
        granted.setdefault(row["teacher_id"], set()).add(row["permission_code"])
    if granted.keys() - {m.teacher_id for m in body.mappings}:
        raise AppException(ErrorCode.VALIDATION_ERROR, "기존 위임 권한 보유자의 배정을 확인하세요.")
    return granted


async def reassign(conn, actor, body, ip):
    async with transaction(
        conn, actor, "PROMOTION_REASSIGN", body.target_year, ip, {"count": len(body.mappings)}
    ) as cur:
        batch, _, _ = await get_batch(cur, actor, body.target_year)
        if not batch["previewed_at"]:
            raise AppException(ErrorCode.VALIDATION_ERROR)
        await validate_teacher_mappings(cur, body)
        await cur.execute(
            "UPDATE promotion_batches SET teacher_mappings=%s WHERE batch_id=%s",
            (body.model_dump_json(), batch["batch_id"]),
        )
    return Reassigned(target_year=body.target_year, reassigned_count=len(body.mappings))


async def apply_teachers(conn, cur, actor, target, body, ip):
    granted = await validate_teacher_mappings(cur, body)
    # 대상 연도에서 교체되는 담임 직책만 비활성화합니다. 이전 연도 유예 심사 권한은 유지합니다.
    for m in body.mappings:
        if m.grade is not None:
            await cur.execute(
                """UPDATE teacher_yearly_assignments SET is_active=FALSE
                WHERE year_id=%s AND grade=%s AND `class`=%s AND position=%s AND teacher_id<>%s AND is_active=TRUE""",
                (target, m.grade, m.class_num, m.position, m.teacher_id),
            )
        await cur.execute(
            """INSERT INTO teacher_yearly_assignments(teacher_id,year_id,position,grade,`class`)
            VALUES (%s,%s,%s,%s,%s) ON DUPLICATE KEY UPDATE position=%s,grade=%s,`class`=%s,is_active=TRUE""",
            (m.teacher_id, target, m.position, m.grade, m.class_num, m.position, m.grade, m.class_num),
        )
        before = granted.get(m.teacher_id, set())
        after = set(m.delegated_permissions)
        if before == after:
            continue
        await record_audit_log(
            conn,
            actor=actor,
            action_type=AuditAction.DELEGATED_PERMISSION_CHANGE,
            target_type="teachers",
            target_id=m.teacher_id,
            ip_address=ip,
            details={"year_id": target, "added": sorted(after - before), "removed": sorted(before - after)},
            raise_on_error=True,
        )
        await cur.execute("DELETE FROM teacher_delegated_permissions WHERE teacher_id=%s", (m.teacher_id,))
        for code in m.delegated_permissions:
            await cur.execute(
                """INSERT INTO teacher_delegated_permissions(teacher_id,permission_code,granted_by_uuid)
                VALUES (%s,%s,%s)""",
                (m.teacher_id, code, actor.uuid),
            )


async def apply_students(cur, people, items, target, target_year, batch_id, actor_uuid):
    records, placements, enrollments, messages, departing = [], [], [], [], []
    graduates = []
    day = datetime.now(KST).date().isoformat()
    for item in items:
        person = people[item["student_uid"].casefold()]
        sid, uid, kind = person["student_id"], person["uuid"], item["change_type"]
        _, record_status, enrollment = STATES[kind]
        if kind == "GRADUATE":
            graduates.append(person)
        if person["record_id"]:
            records.append((person["record_id"], record_status))
        if kind in {"PROMOTE", "RETAIN", "TRANSFER_IN"}:
            placements.append(
                (sid, target, item["next_grade"], item["next_class"], item["next_number"], item["next_department"])
            )
        enrollments.append((sid, enrollment, day if kind in LEAVING else None))
        if uid:
            messages.append((uid, f"{target_year}학년도 학적 처리가 완료되었습니다.", batch_id))
            if kind in {"TRANSFER_OUT", "DROP_OUT"}:
                departing.append(uid)

    await save_graduation(cur, graduates, actor_uuid, target_year)
    if records:
        await cur.execute(
            """UPDATE student_academic_records r JOIN JSON_TABLE(%s,'$[*]' COLUMNS(
            rid INT PATH '$[0]',state VARCHAR(32) PATH '$[1]')) j ON j.rid=r.record_id
            SET r.record_status=j.state""",
            (json.dumps(records),),
        )
    if placements:
        await cur.executemany(
            """INSERT INTO student_academic_records(student_id,year_id,grade,`class`,number,department)
            VALUES (%s,%s,%s,%s,%s,%s)""",
            placements,
        )
    await cur.execute(
        """UPDATE students s JOIN JSON_TABLE(%s,'$[*]' COLUMNS(
        sid INT PATH '$[0]',state VARCHAR(32) PATH '$[1]',end_day DATE PATH '$[2]')) j ON j.sid=s.student_id
        SET s.enrollment_status=j.state,s.graduated_at=j.end_day,s.retention_until=DATE_ADD(j.end_day, INTERVAL 2 YEAR)""",
        (json.dumps(enrollments),),
    )
    if departing:
        await cur.execute(
            """UPDATE users u JOIN JSON_TABLE(%s,'$[*]' COLUMNS(uid VARCHAR(36) PATH '$')) j
            ON u.uuid=j.uid COLLATE utf8mb4_unicode_ci SET u.is_deleted=TRUE WHERE u.role=0""",
            (json.dumps(departing),),
        )
    if messages:
        await cur.executemany(
            """INSERT INTO notifications(recipient_uuid,category,title,message,target_type,target_id)
            VALUES (%s,'PROMOTION','학적 변동 안내',%s,'promotion_batches',%s)""",
            messages,
        )
    return len(placements), departing


async def confirm(conn, actor, body, ip, *, redis):
    details = {}
    async with transaction(conn, actor, "PROMOTION_CONFIRM", body.target_year, ip, details) as cur:
        batch, source, target = await get_batch(cur, actor, body.target_year, body.roster_token)
        items = await load_items(cur, batch["batch_id"])
        if (
            not items
            or not batch["previewed_at"]
            or not batch["teacher_mappings"]
            or any(i["needs_review"] or not i["student_id"] or i["change_type"] not in STATES for i in items)
        ):
            raise AppException(ErrorCode.VALIDATION_ERROR, "명단 검수와 교사 배정을 완료하세요.")
        people = await students(cur, source, target)
        keys = {i["student_uid"].casefold() for i in items} | {k for k, v in people.items() if v["record_id"]}
        if fingerprint(people, keys) != batch["source_hash"]:
            raise AppException(ErrorCode.CONFLICT, "학적이 변경되었습니다. 명단을 다시 업로드하세요.")
        await ensure_ready(cur, target)
        await apply_teachers(conn, cur, actor, target, Reassign.model_validate_json(batch["teacher_mappings"]), ip)
        created, departing = await apply_students(
            cur, people, items, target, body.target_year, batch["batch_id"], actor.uuid
        )
        details["deactivated_students"] = len(departing)
        await cur.execute("UPDATE promotion_batch_items SET is_confirmed=TRUE WHERE batch_id=%s", (batch["batch_id"],))
        await cur.execute(
            """UPDATE promotion_batches SET status='CONFIRMED',confirmed_by=%s,confirmed_at=UTC_TIMESTAMP()
            WHERE batch_id=%s""",
            (actor.uuid, batch["batch_id"]),
        )
        await cur.execute(
            """UPDATE promotion_batches SET status='CANCELLED',teacher_mappings=NULL
            WHERE target_year_id=%s AND status='PREVIEW' AND roster_hash IS NOT NULL""",
            (target,),
        )
        await cur.execute(
            "UPDATE academic_years SET status='GRACE_PERIOD',is_activated=FALSE,archived_at=NULL WHERE year_id=%s",
            (source,),
        )
        await cur.execute("UPDATE academic_years SET status='ACTIVE',is_activated=TRUE WHERE year_id=%s", (target,))
        counts = Counter(i["change_type"] for i in items)
        details.update(batch_id=batch["batch_id"], created=created, graduated=counts["GRADUATE"])
        result = Confirmed(
            target_year=body.target_year,
            promoted_count=counts["PROMOTE"],
            graduated_count=counts["GRADUATE"],
            academic_records_created=created,
            executed_at=now_kst_iso(),
        )
    for uid in departing:
        await revoke_committed_sessions(redis, uid)
    return result
