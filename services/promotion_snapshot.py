"""Freeze the admission cohort's cumulative result at graduation."""

import json
from collections import defaultdict
from itertools import batched

from core.exceptions import AppException, ErrorCode
from services.calculator import calculate_cumulative_certification


def certification_grade(result):
    if not result["graduationCertEligible"]:
        return "미달성"
    grades = {area["grade"] for area in result["areas"]}
    return next(grade for grade in ("미달성", "B", "A", "S") if grade in grades)


async def save_graduation(cur, graduates, actor_uuid, target_year):
    by_admission = defaultdict(list)
    for person in graduates:
        by_admission[person["admission_year"]].append(person["student_id"])
    for admission, ids in sorted(by_admission.items()):
        for group in batched(sorted(ids), 100):
            await _save_cohort(cur, admission, group, actor_uuid, target_year)


async def _save_cohort(cur, admission, ids, actor_uuid, target_year):
    await cur.execute(
        """SELECT f.student_id,f.finalized_at FROM student_certification_snapshots f
        JOIN JSON_TABLE(%s,'$[*]' COLUMNS(sid INT PATH '$')) j ON f.student_id=j.sid
        WHERE f.snapshot_type='GRADUATION_FINAL' ORDER BY f.student_id FOR UPDATE OF f""",
        (json.dumps(ids),),
    )
    existing = {row["student_id"]: row["finalized_at"] for row in await cur.fetchall()}
    pending = [sid for sid in ids if not existing.get(sid)]
    if not pending:
        return
    await cur.execute(
        """SELECT y.year_id, y.year, p.min_total_score,p.min_achieved_area_count,
        p.required_min_area_grade,p.pass_grades_json FROM academic_years y JOIN certification_policies p ON p.year_id=y.year_id
        WHERE y.year=%s FOR SHARE""",
        (admission,),
    )
    policy = await cur.fetchone()
    if not policy:
        raise AppException(ErrorCode.CONFLICT, "졸업 대상자의 입학년도 인증 기준을 확인하세요.")
    year_id = policy["year_id"]
    await cur.execute(
        """SELECT a.area_id,a.name,a.max_score,a.ratio_pct,t.s_threshold_pct,t.a_threshold_pct,
        t.b_threshold_pct,t.s_min_score,t.a_min_score,t.b_min_score FROM certification_areas a
        JOIN area_grade_thresholds t ON t.area_id=a.area_id AND t.year_id=a.year_id AND t.grade=0
        WHERE a.year_id=%s AND a.grade=0 ORDER BY a.display_order FOR SHARE""",
        (year_id,),
    )
    areas = await cur.fetchall()
    if len({a["name"] for a in areas}) != 5 or len(areas) != 5:
        raise AppException(ErrorCode.CONFLICT, "졸업 인증 5영역과 공통 급간을 확인하세요.")
    await cur.execute(
        """SELECT g.group_id,g.name,g.max_score,g.aggregation_type,g.rule_config
        FROM evaluation_item_groups g JOIN certification_areas a ON a.area_id=g.area_id
        WHERE a.year_id=%s AND a.grade=0 FOR SHARE""",
        (year_id,),
    )
    groups = {g["group_id"]: g for g in await cur.fetchall()}
    bounds = (json.dumps(pending), policy["year"], target_year)
    await cur.execute(
        """SELECT s.student_id,s.item_id,COALESCE(s.activity_year_id, a.year_id) AS activity_year_id,
        s.status_code,s.granted_score,i.name AS item_name,
        i.max_score AS item_max_score,i.max_score_per_grade,i.max_count_per_year,i.rule_config,i.scoring_type,
        i.group_id,g.name AS group_name,a.area_id,a.name AS area_name
        FROM JSON_TABLE(%s,'$[*]' COLUMNS(sid INT PATH '$')) j JOIN submissions s ON s.student_id=j.sid JOIN evaluation_items i ON i.item_id=s.item_id
        JOIN certification_areas a ON a.area_id=i.area_id LEFT JOIN evaluation_item_groups g ON g.group_id=i.group_id
        JOIN academic_years y ON y.year_id=COALESCE(s.activity_year_id,a.year_id)
        WHERE y.year>=%s AND y.year<%s AND COALESCE(s.is_deleted,FALSE)=FALSE
        ORDER BY y.year,s.submission_id FOR SHARE OF s,i,a,g,y""",
        bounds,
    )
    submissions = await _by_student(cur)
    await cur.execute(
        """SELECT m.student_id,m.type,m.points,m.related_area FROM JSON_TABLE(%s,'$[*]' COLUMNS(sid INT PATH '$')) j JOIN merits m ON m.student_id=j.sid
        LEFT JOIN academic_years y ON y.year_id=m.year_id WHERE COALESCE(y.year,YEAR(DATE_SUB(m.occurred_at,INTERVAL 2 MONTH))) BETWEEN %s AND %s-1
        AND m.is_reflected AND COALESCE(m.is_deleted,FALSE)=FALSE FOR SHARE OF m,y""",
        bounds,
    )
    merits = await _by_student(cur)
    await cur.execute(
        """SELECT v.student_id,v.status,v.approved_hours FROM JSON_TABLE(%s,'$[*]' COLUMNS(sid INT PATH '$')) j JOIN volunteer_records v ON v.student_id=j.sid
        JOIN academic_years y ON y.year_id=v.year_id WHERE y.year>=%s AND y.year<%s
        AND v.is_counted_as_volunteer AND NOT v.is_disciplinary AND NOT v.is_deleted FOR SHARE OF v,y""",
        bounds,
    )
    volunteers = await _by_student(cur)
    updates, inserts = [], []
    for sid in pending:
        result = _calculate_snapshot(areas, groups, policy, submissions[sid], merits[sid], volunteers[sid])
        scores = (result["totalScore"], result["graduationCertEligible"], certification_grade(result))
        if sid in existing:
            updates.append((sid, *scores, result))
        else:
            inserts.append((year_id, *scores, json.dumps(result, ensure_ascii=False, default=str), actor_uuid, sid))
    if updates:
        await cur.execute(
            """UPDATE student_certification_snapshots f JOIN JSON_TABLE(%s,'$[*]' COLUMNS(
            sid INT PATH '$[0]',score DECIMAL(6,2) PATH '$[1]',certified BOOL PATH '$[2]',
            grade VARCHAR(10) PATH '$[3]',areas JSON PATH '$[4]')) j ON f.student_id=j.sid
            SET f.policy_year_id=%s,f.total_score=j.score,f.is_certified=j.certified,f.cert_grade=j.grade,
                f.area_scores_json=j.areas,f.finalized_by=%s,f.finalized_at=UTC_TIMESTAMP(),f.calculated_at=UTC_TIMESTAMP()
            WHERE f.snapshot_type='GRADUATION_FINAL' AND f.finalized_at IS NULL""",
            (json.dumps(updates, ensure_ascii=False, default=str), year_id, actor_uuid),
        )
    if inserts:
        await cur.executemany(
            """INSERT INTO student_certification_snapshots
            (policy_year_id,total_score,is_certified,cert_grade,area_scores_json,finalized_by,student_id,snapshot_type,finalized_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,'GRADUATION_FINAL',UTC_TIMESTAMP())""",
            inserts,
        )


async def _by_student(cur):
    grouped = defaultdict(list)
    for row in await cur.fetchall():
        grouped[row["student_id"]].append(row)
    return grouped


def _calculate_snapshot(areas, groups, policy, submissions, merits, volunteer_records):
    result = calculate_cumulative_certification(
        areas,
        submissions,
        merits,
        volunteer_records,
        thresholds_by_area={a["area_id"]: a for a in areas},
        policy=policy,
        item_groups=groups,
        strict_thresholds=True,
    )
    if result["pendingCount"] > 0 or any(row["status"] == "SUBMITTED" for row in volunteer_records):
        raise AppException(ErrorCode.CONFLICT, "졸업 대상자의 증빙 및 봉사 실적 심사를 완료하세요.")
    return result
