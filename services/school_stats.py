import json
from collections import Counter, defaultdict
from itertools import batched
from time import monotonic

from core.exceptions import AppException, ErrorCode
from services.operations import operation, school_year
from services.partd_dates import kst_today
from services.student_annual_status import annual_status
from services.thresholds import load_thresholds


async def activity_batch(cur, year_id, students):
    """Restrict each aggregate to the IDs already selected by the authorized class query."""
    args = (json.dumps([s["student_id"] for s in students]), year_id)
    await cur.execute(
        """SELECT b.student_id,b.status_code,b.granted_score,i.item_id,i.area_id,i.name item_name,
            i.group_id,i.max_score item_max_score,i.scoring_type,i.rule_config,i.target_grade,
            i.max_count_per_year,i.max_score_per_grade,COALESCE(b.activity_year_id,a.year_id) activity_year_id
        FROM JSON_TABLE(%s,'$[*]' COLUMNS(sid INT PATH '$')) ids
        JOIN submissions b ON b.student_id=ids.sid JOIN evaluation_items i ON b.item_id=i.item_id
        JOIN certification_areas a ON a.area_id=i.area_id
        WHERE COALESCE(b.activity_year_id,a.year_id)=%s AND COALESCE(b.is_deleted,0)=0
        ORDER BY b.submission_id""",
        args,
    )
    submissions = defaultdict(list)
    for row in await cur.fetchall():
        submissions[row["student_id"]].append(row)
    await cur.execute(
        """SELECT m.student_id,m.type,m.points,m.related_area
        FROM JSON_TABLE(%s,'$[*]' COLUMNS(sid INT PATH '$')) ids JOIN merits m ON ids.sid=m.student_id
        WHERE m.year_id=%s AND m.is_reflected=TRUE AND COALESCE(m.is_deleted,0)=0""",
        args,
    )
    merits = defaultdict(list)
    for row in await cur.fetchall():
        merits[row["student_id"]].append(row)
    await cur.execute(
        """SELECT v.student_id,COALESCE(SUM(v.approved_hours),0) hours
        FROM JSON_TABLE(%s,'$[*]' COLUMNS(sid INT PATH '$')) ids JOIN volunteer_records v ON v.student_id=ids.sid
        WHERE v.year_id=%s AND v.status='APPROVED' AND v.is_counted_as_volunteer=TRUE
          AND v.is_disciplinary=FALSE AND COALESCE(v.is_deleted,0)=0 GROUP BY v.student_id""",
        args,
    )
    hours = {row["student_id"]: row["hours"] for row in await cur.fetchall()}
    return submissions, merits, hours


async def cohort(conn, cur, year, grade=None, class_no=None, progress=None):
    year_id = year["year_id"]
    await cur.execute(
        """SELECT s.student_id,s.name,r.grade,r.class AS class_no,r.number
        FROM students s JOIN student_academic_records r ON r.student_id=s.student_id
        LEFT JOIN users su ON su.uuid=s.uuid
        WHERE r.year_id=%s AND (%s IS NULL OR r.grade=%s) AND (%s IS NULL OR r.class=%s)
        AND r.record_status NOT IN ('TRANSFERRED_OUT','DROPPED_OUT','LEAVE')
        AND COALESCE(s.is_deleted,0)=0 AND COALESCE(su.is_deleted,0)=0 AND (s.retention_until IS NULL OR s.retention_until>=%s)
        ORDER BY r.grade,r.class,r.number,s.student_id""",
        (year_id, grade, grade, class_no, class_no, kst_today()),
    )
    students = await cur.fetchall()
    if not students:
        return []
    await cur.execute(
        """SELECT area_id,grade,name,ratio_pct,max_score FROM certification_areas
        WHERE year_id=%s ORDER BY display_order,area_id""",
        (year_id,),
    )
    areas = defaultdict(list)
    for area in await cur.fetchall():
        areas[area["grade"]].append(area)
    await cur.execute(
        """SELECT g.group_id,g.name,g.max_score,g.aggregation_type,g.rule_config
        FROM evaluation_item_groups g JOIN certification_areas a ON a.area_id=g.area_id
        WHERE a.year_id=%s""",
        (year_id,),
    )
    groups = {row["group_id"]: row for row in await cur.fetchall()}
    await cur.execute(
        """SELECT min_total_score,required_min_area_grade,min_achieved_area_count,pass_grades_json
        FROM certification_policies WHERE year_id=%s""",
        (year_id,),
    )
    policy = await cur.fetchone()
    thresholds = {g: await load_thresholds(conn, year["year"], g) for g in sorted({s["grade"] for s in students})}
    for offset in range(0, len(students), 100):
        chunk = students[offset : offset + 100]
        submissions, merits, hours = await activity_batch(cur, year_id, chunk)
        for index, student in enumerate(chunk, offset):
            if progress and index % 10 == 0:
                await progress(index, len(students))
            sid, g = student["student_id"], student["grade"]
            student["year"] = year["year"]
            student.update(
                annual_status(
                    student,
                    areas[g] or areas[0],
                    submissions[sid],
                    merits[sid],
                    policy,
                    groups,
                    hours.get(sid, 0),
                    thresholds[g],
                )
            )
    return students


def overview(year, rows):
    statuses = Counter(r["cert_status"] for r in rows)
    counts = Counter()
    passed = Counter()
    for row in rows:
        for area in row["areas"]:
            counts[area["name"]] += 1
            passed[area["name"]] += area["status"] == "달성"
    return {
        "year": year,
        "total_students": len(rows),
        "certifiable_count": statuses["달성"],
        "reviewing_count": statuses["검토중"],
        "unmet_count": statuses["미달성"],
        "area_stats": [{"area_name": k, "pass_rate": round(100 * passed[k] / n, 2)} for k, n in counts.items()],
    }


async def correct_scores(cur, year_id, grade, actor):
    # Historical items count toward totals but deactivated rules must not rewrite prior approvals.
    await cur.execute(
        """SELECT b.submission_id,b.status_code,b.approval_stage,b.granted_score,i.max_score,
        r.grade,b.activity_date,m.is_closed
        FROM submissions b JOIN evaluation_items i ON i.item_id=b.item_id
        JOIN certification_areas a ON a.area_id=i.area_id
        JOIN student_academic_records r ON r.student_id=b.student_id AND r.year_id=COALESCE(b.activity_year_id,a.year_id)
        JOIN students s ON s.student_id=b.student_id LEFT JOIN users su ON su.uuid=s.uuid
        LEFT JOIN monthly_evaluation_closures m ON m.year_id=r.year_id AND m.grade=r.grade
           AND m.eval_month=MONTH(b.activity_date)
        WHERE r.year_id=%s AND (%s IS NULL OR r.grade=%s) AND COALESCE(b.is_deleted,0)=0
        AND COALESCE(s.is_deleted,0)=0 AND COALESCE(su.is_deleted,0)=0 AND (s.retention_until IS NULL OR s.retention_until>=%s) AND s.enrollment_status IN ('ENROLLED','RETAINED')
        AND r.record_status NOT IN ('TRANSFERRED_OUT','DROPPED_OUT','LEAVE')
        AND i.is_active=TRUE AND b.status_code IN (3,7,8) AND (b.granted_score>i.max_score OR b.granted_score<0)
        ORDER BY b.submission_id FOR UPDATE""",
        (year_id, grade, grade, kst_today()),
    )
    anomalies = await cur.fetchall()
    changes, logs = [], []
    for row in anomalies:
        if row["status_code"] in (7, 8) or row["approval_stage"] in ("COMMITTEE_APPROVED", "AWARDED"):
            raise AppException(ErrorCode.CONFLICT, "위원회 심의 또는 수여가 끝난 증빙의 배점을 변경할 수 없습니다.")
        if row["is_closed"] or (row["grade"] == 3 and not row["activity_date"]):
            raise AppException(ErrorCode.CONFLICT, "월별 마감 상태와 활동일을 확인하세요.")
        score = max(0, min(row["granted_score"], row["max_score"] or 0))
        changes.append((row["submission_id"], str(score)))
        logs.append(
            (row["submission_id"], actor.uuid, row["status_code"], row["status_code"], row["granted_score"], score)
        )
    for group in batched(changes, 100):
        await cur.execute(
            """UPDATE submissions b JOIN JSON_TABLE(%s,'$[*]' COLUMNS(
            sid INT PATH '$[0]',score DECIMAL(6,2) PATH '$[1]')) j ON j.sid=b.submission_id
            SET b.granted_score=j.score,b.version=b.version+1""",
            (json.dumps(group),),
        )
    if logs:
        await cur.executemany(
            """INSERT INTO submissions_logs(submission_id,modifier_uuid,action_type,
            old_status_code,new_status_code,old_score,new_score,comment)
            VALUES(%s,%s,'SCORE_MODIFY',%s,%s,%s,%s,'배점 범위 보정')""",
            logs,
        )
    return len(anomalies)


async def _save_scores(cur, year_id, rows):
    # Lock existing snapshots in stable order. Concurrent inserts must conflict, never overwrite a final.
    for group in batched(sorted(rows, key=lambda row: row["student_id"]), 100):
        keys = [(r["student_id"], f"GRADE_{r['grade']}") for r in group]
        await cur.execute(
            """SELECT f.student_id,f.finalized_at,f.policy_year_id FROM student_certification_snapshots f
            JOIN JSON_TABLE(%s,'$[*]' COLUMNS(sid INT PATH '$[0]',kind VARCHAR(20) PATH '$[1]')) j
              ON f.student_id=j.sid AND f.snapshot_type=j.kind COLLATE utf8mb4_unicode_ci
            ORDER BY f.student_id FOR UPDATE OF f""",
            (json.dumps(keys),),
        )
        existing = {r["student_id"]: r for r in await cur.fetchall()}
        if any(r["finalized_at"] or r["policy_year_id"] != year_id for r in existing.values()):
            raise AppException(ErrorCode.CONFLICT, "확정된 학년 또는 다른 학년도의 기록입니다.")
        updates, inserts = [], []
        for row, (sid, kind) in zip(group, keys, strict=True):
            score = row["total_score"]
            passed = row["cert_status"] == "달성"
            if sid in existing:
                updates.append((sid, kind, score, passed, row["areas"]))
            else:
                inserts.append(
                    (score, passed, json.dumps(row["areas"], ensure_ascii=False, default=str), sid, year_id, kind)
                )
        if updates:
            await cur.execute(
                """UPDATE student_certification_snapshots f JOIN JSON_TABLE(%s,'$[*]' COLUMNS(
                sid INT PATH '$[0]',kind VARCHAR(20) PATH '$[1]',score DECIMAL(6,2) PATH '$[2]',
                certified BOOL PATH '$[3]',areas JSON PATH '$[4]')) j
                ON f.student_id=j.sid AND f.snapshot_type=j.kind COLLATE utf8mb4_unicode_ci
                SET f.total_score=j.score,f.is_certified=j.certified,f.area_scores_json=j.areas,f.calculated_at=NOW()
                WHERE f.finalized_at IS NULL AND f.policy_year_id=%s""",
                (json.dumps(updates, default=str), year_id),
            )
        if inserts:
            await cur.executemany(
                """INSERT INTO student_certification_snapshots
                (total_score,is_certified,area_scores_json,student_id,policy_year_id,snapshot_type)
                VALUES(%s,%s,%s,%s,%s,%s)""",
                inserts,
            )


async def recalculate(actor, ip, body, progress=None):
    start = monotonic()
    details = body.model_dump()
    async with operation(actor, ip, "SCORE_RECALCULATE", "ACADEMIC_YEAR", body.year, details) as (conn, cur):
        year = await school_year(cur, body.year, write=True)
        year_id = year["year_id"]
        fixed = await correct_scores(cur, year_id, body.grade, actor) if body.fix_anomalies else 0
        rows = await cohort(conn, cur, year, body.grade, progress=progress)
        await _save_scores(cur, year_id, rows)
        details.update(fixed=fixed, count=len(rows))
    return {
        "recalculated_count": len(rows),
        "fixed_anomalies_count": fixed,
        "elapsed_time_ms": int((monotonic() - start) * 1000),
    }
