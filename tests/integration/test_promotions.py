"""Run against an empty, disposable MySQL schema initialized from databases_v2.sql."""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import asyncmy
import pytest
from asyncmy.cursors import DictCursor

from core.config import get_settings
from core.exceptions import AppException
from schemas.promotions import Prepare, Reassign, Review, RosterRequest, RosterRow
from services import promotion_db, promotions
from services.criteria_seed import seed


@pytest.mark.integration
async def test_promotion_flow(mysql_conn, monkeypatch, redis_wrapper):
    if not get_settings().DATABASE_NAME.startswith("promotion_test_"):
        pytest.skip("Requires a disposable promotion_test_* schema. This test commits.")
    actor = SimpleNamespace(uuid="admin-33", role="admin", name="관리자", id="admin")
    async with mysql_conn.cursor(cursor=DictCursor) as cur:
        await cur.execute("SELECT COUNT(*) AS n FROM academic_years")
        assert (await cur.fetchone())["n"] == 0
        await cur.execute(
            "INSERT INTO users(uuid,id,password,role) VALUES ('admin-33','admin','unused',2),('s1','s1','unused',0)"
        )
        await cur.execute("INSERT INTO academic_years(year,status,is_activated) VALUES (2026,'ACTIVE',TRUE)")
        year = cur.lastrowid
        await seed(cur, year)
        await cur.execute(
            """INSERT INTO merit_rules(year_id,rule_code,type,category,title,description,default_points)
            VALUES (%s,'MR-01','MERIT','기본','봉사','특별 활동 기준',2)""",
            (year,),
        )
        await cur.execute(
            """INSERT INTO volunteer_criteria
            (year_id,weekday_daily_cap_hours,weekday_max_special_cap_hours,holiday_daily_cap_hours,assistant_semester_cap_hours)
            VALUES (%s,1,4,6,12)""",
            (year,),
        )
        await cur.execute("INSERT INTO teachers(name,email) VALUES ('교사','teacher@example.org')")
        teacher = cur.lastrowid
        await cur.execute("""INSERT INTO students(student_uid,uuid,name,email,admission_year)
            VALUES ('001','s1','학생','s1@example.org',2026),('002',NULL,'졸업','s2@example.org',2024)""")
        await cur.execute(
            """INSERT INTO student_academic_records(student_id,year_id,grade,`class`,number)
            SELECT student_id,%s,IF(student_uid='001',1,3),1,1 FROM students""",
            (year,),
        )
        await cur.execute("SELECT student_id FROM students WHERE student_uid='002'")
        graduate = (await cur.fetchone())["student_id"]
        await cur.execute("INSERT INTO users(uuid,id,password,role,is_deleted) VALUES ('s4','s4','unused',0,TRUE)")
        await cur.execute(
            """INSERT INTO students(student_uid,uuid,name,email,admission_year)
            VALUES ('004','s4','비활성','s4@example.org',2026)"""
        )
        await cur.execute(
            """INSERT INTO student_academic_records(student_id,year_id,grade,`class`,number)
            VALUES (%s,%s,1,1,4)""",
            (cur.lastrowid, year),
        )
        await cur.execute("INSERT INTO academic_years(year,status) VALUES (2024,'CLOSED')")
        admission = cur.lastrowid
        await seed(cur, admission)
        # Legacy submissions have no activity year. The per-year cap must be applied twice.
        for activity in (admission, year):
            await cur.execute(
                """INSERT INTO evaluation_items(area_id,name,max_score,max_score_per_grade,max_count_per_year,scoring_type)
                SELECT area_id,'연간 활동',30,10,1,1 FROM certification_areas WHERE year_id=%s AND display_order=1""",
                (activity,),
            )
            await cur.execute(
                "INSERT INTO submissions(student_id,item_id,status_code,granted_score) VALUES (%s,%s,3,10)",
                (graduate, cur.lastrowid),
            )
        await cur.execute(
            "INSERT INTO students(student_uid,name,email,admission_year) VALUES ('003','학생','new@example.org',2027)"
        )
        newcomer = cur.lastrowid
    await mysql_conn.commit()
    args = (mysql_conn, actor)
    prep = Prepare(source_year=2026, target_year=2027)
    assert (await promotions.prepare(*args, prep, None)).status == "GRACE_PERIOD"
    async with mysql_conn.cursor() as cur:
        await cur.execute("SELECT year_id FROM academic_years WHERE year=2027")
        target = (await cur.fetchone())[0]
        await cur.execute("SELECT COUNT(*) FROM promotion_batch_items WHERE student_uid='004'")
        assert (await cur.fetchone())[0] == 0
        await cur.execute("SELECT description FROM merit_rules WHERE year_id=%s", (target,))
        assert await cur.fetchone() == ("특별 활동 기준",)
        await cur.execute(
            """SELECT graduation_goal_hours,weekday_daily_cap_hours,weekday_max_special_cap_hours,
            holiday_daily_cap_hours,assistant_semester_cap_hours FROM volunteer_criteria WHERE year_id=%s""",
            (target,),
        )
        assert await cur.fetchone() == (85, 1, 4, 6, 12)
    with pytest.raises(AppException) as conflict:
        await promotions.prepare(*args, prep, None)
    assert conflict.value.status_code == 409
    roster = {"001": RosterRow(student_uid="001", grade=2, class_no=3, number=4)}
    roster["003"] = RosterRow(student_uid="003", grade=1, class_no=1, number=1)
    first = await promotions.upload(*args, 2027, roster, None)
    upload = await promotions.upload(*args, 2027, roster, None)
    with pytest.raises(AppException) as stale:
        await promotions.preview(*args, RosterRequest(target_year=2027, roster_token=first.roster_token), None)
    assert stale.value.status_code == 404
    body = RosterRequest(target_year=2027, roster_token=upload.roster_token)
    with pytest.raises(AppException) as forbidden:
        await promotions.preview(mysql_conn, SimpleNamespace(uuid="other"), body, None)
    assert forbidden.value.status_code == 404
    view = await promotions.preview(*args, body, None)
    assert view.normal_promoted_count == view.graduates_count == 1
    assert view.transferred_in_count == 1
    assert {p.student_id for p in view.promotions if p.needs_review} == {graduate, newcomer}
    async with mysql_conn.cursor() as cur:
        await cur.execute("SELECT status FROM promotion_batches WHERE roster_hash IS NULL")
        assert (await cur.fetchone())[0] == "PREVIEW"
    mapping = Reassign(
        target_year=2027,
        mappings=[
            {
                "teacher_id": teacher,
                "position": "정담임",
                "grade": 2,
                "class_num": 3,
                "delegated_permissions": ["EXCEL_UPLOAD"],
            }
        ],
    )
    async with mysql_conn.cursor() as cur:
        await cur.execute("INSERT INTO teachers(name,email) VALUES ('이전 담임','other@example.org')")
        previous = cur.lastrowid
        grant = """INSERT INTO teacher_delegated_permissions(teacher_id,permission_code,granted_by_uuid)
            VALUES (%s,'BATCH_CONFIRM',%s)"""
        await cur.execute(grant, (previous, actor.uuid))
    with pytest.raises(AppException) as missing:
        await promotions.reassign(*args, mapping, None)
    assert missing.value.status_code == 400
    async with mysql_conn.cursor() as cur:
        await cur.execute(
            "SELECT teacher_mappings FROM promotion_batches WHERE roster_hash=%s",
            (promotions.digest(body.roster_token),),
        )
        assert await cur.fetchone() == (None,)
        await cur.execute("DELETE FROM teacher_delegated_permissions WHERE teacher_id=%s", (previous,))
    await promotions.reassign(*args, mapping, None)
    with pytest.raises(AppException) as incomplete:
        await promotions.confirm(*args, body, None, redis=redis_wrapper)
    assert incomplete.value.status_code == 400
    await promotions.review(
        *args, graduate, Review(roster_token=body.roster_token, enrollment_status="GRADUATED"), None
    )
    await promotions.review(*args, newcomer, Review(roster_token=body.roster_token, enrollment_status="ENROLLED"), None)
    async with mysql_conn.cursor() as cur:
        await cur.execute("SELECT target_type,target_id FROM system_audit_logs WHERE action_type='PROMOTION_REVIEW'")
        assert set(await cur.fetchall()) == {("students", str(s)) for s in (graduate, newcomer)}
        await cur.execute("UPDATE student_academic_records SET number=2 WHERE student_id=%s", (graduate,))
    with pytest.raises(AppException) as changed:
        await promotions.confirm(*args, body, None, redis=redis_wrapper)
    assert changed.value.status_code == 409
    async with mysql_conn.cursor() as cur:
        await cur.execute("UPDATE student_academic_records SET number=1 WHERE student_id=%s", (graduate,))
        await cur.execute(grant, (previous, actor.uuid))
    with pytest.raises(AppException) as changed_grants:
        await promotions.confirm(*args, body, None, redis=redis_wrapper)
    assert changed_grants.value.status_code == 400
    async with mysql_conn.cursor() as cur:
        await cur.execute("SELECT teacher_id FROM teacher_delegated_permissions")
        assert await cur.fetchone() == (previous,)
        await cur.execute("DELETE FROM teacher_delegated_permissions WHERE teacher_id=%s", (previous,))
        await cur.execute("UPDATE area_grade_thresholds SET b_threshold_pct=80 WHERE year_id=%s", (target,))
    with pytest.raises(AppException) as invalid:
        await promotions.confirm(*args, body, None, redis=redis_wrapper)
    assert invalid.value.status_code == 409
    async with mysql_conn.cursor() as cur:
        await cur.execute("UPDATE area_grade_thresholds SET b_threshold_pct=70 WHERE year_id=%s", (target,))
        await cur.execute("UPDATE submissions SET status_code=6 WHERE student_id=%s", (graduate,))
    with pytest.raises(AppException) as pending:
        await promotions.confirm(*args, body, None, redis=redis_wrapper)
    assert pending.value.status_code == 409
    async with mysql_conn.cursor() as cur:
        await cur.execute("SELECT COUNT(*) FROM student_academic_records WHERE year_id=%s", (target,))
        assert (await cur.fetchone())[0] == 0
        await cur.execute("UPDATE submissions SET status_code=3 WHERE student_id=%s", (graduate,))
        await cur.execute(
            """INSERT INTO volunteer_records
            (student_id,year_id,title,location_type,organization,activity_date,applied_hours)
            VALUES (%s,%s,'봉사','INSCHOOL','학교','2026-04-01',1)""",
            (graduate, year),
        )
    with pytest.raises(AppException) as unreviewed_hours:
        await promotions.confirm(*args, body, None, redis=redis_wrapper)
    assert unreviewed_hours.value.status_code == 409
    async with mysql_conn.cursor() as cur:
        await cur.execute(
            "UPDATE volunteer_records SET status='APPROVED',approved_hours=1 WHERE student_id=%s", (graduate,)
        )
    with monkeypatch.context() as patch:
        patch.setattr(promotion_db, "record_audit_log", AsyncMock(side_effect=RuntimeError("audit unavailable")))
        with pytest.raises(RuntimeError, match="audit unavailable"):
            await promotions.confirm(*args, body, None, redis=redis_wrapper)
    async with mysql_conn.cursor() as cur:
        await cur.execute("SELECT COUNT(*) FROM teacher_yearly_assignments")
        assert (await cur.fetchone())[0] == 0
        await cur.execute("SELECT COUNT(*) FROM student_certification_snapshots")
        assert (await cur.fetchone())[0] == 0
        # The failed audit exercised INSERT. Final confirmation must also update an existing draft.
        await cur.execute(
            """INSERT INTO student_certification_snapshots(student_id,policy_year_id,snapshot_type,area_scores_json)
            VALUES (%s,%s,'GRADUATION_FINAL',JSON_OBJECT())""",
            (graduate, admission),
        )
        await cur.executemany(
            """INSERT INTO teacher_yearly_assignments(teacher_id,year_id,position,grade,`class`)
            VALUES (%s,%s,'정담임',2,3)""",
            [(previous, year), (previous, target)],
        )
    cfg = get_settings()
    other = await asyncmy.connect(
        host=cfg.DATABASE_HOST,
        port=cfg.DATABASE_PORT,
        user=cfg.DATABASE_USER,
        password=cfg.DATABASE_PASSWORD,
        db=cfg.DATABASE_NAME,
        charset="utf8mb4",
        autocommit=True,
    )
    try:
        outcomes = await asyncio.gather(
            promotions.confirm(*args, body, None, redis=redis_wrapper),
            promotions.confirm(other, actor, body, None, redis=redis_wrapper),
            return_exceptions=True,
        )
    finally:
        other.close()
    conflicts = [r for r in outcomes if isinstance(r, AppException)]
    assert len(conflicts) == 1 and conflicts[0].status_code == 409, outcomes
    result = next(r for r in outcomes if not isinstance(r, BaseException))
    assert result.academic_records_created == 2 and result.graduated_count == 1
    with pytest.raises(AppException) as repeated:
        await promotions.confirm(*args, body, None, redis=redis_wrapper)
    assert repeated.value.status_code == 409
    async with mysql_conn.cursor() as cur:
        await cur.execute("SELECT year FROM academic_years WHERE status='ACTIVE'")
        assert (await cur.fetchone())[0] == 2027
        await cur.execute(
            "SELECT retention_until=DATE_ADD(graduated_at,INTERVAL 2 YEAR) FROM students WHERE student_id=%s",
            (graduate,),
        )
        assert (await cur.fetchone())[0] == 1
        await cur.execute("SELECT status,is_activated,archived_at FROM academic_years WHERE year=2026")
        assert await cur.fetchone() == ("GRACE_PERIOD", 0, None)
        await cur.execute("SELECT teacher_id,year_id FROM teacher_yearly_assignments WHERE is_active")
        assert set(await cur.fetchall()) == {(teacher, target), (previous, year)}
        await cur.execute(
            "SELECT total_score,cert_grade FROM student_certification_snapshots WHERE finalized_at IS NOT NULL"
        )
        assert await cur.fetchone() == (20, "미달성")
        await cur.execute("SELECT COUNT(*) FROM system_audit_logs WHERE action_type='DELEGATED_PERMISSION_CHANGE'")
        assert (await cur.fetchone())[0] == 1
        await cur.execute("SELECT permission_code FROM teacher_delegated_permissions")
        assert (await cur.fetchone())[0] == "EXCEL_UPLOAD"
        await cur.execute("SELECT COUNT(*) FROM notifications WHERE category='PROMOTION'")
        assert (await cur.fetchone())[0] == 1
