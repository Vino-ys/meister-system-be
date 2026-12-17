"""남은 Part C API의 실제 MySQL/Redis HTTP·서비스 통합 재현."""

import asyncio
import io
import json
import os
from contextlib import asynccontextmanager
from datetime import date
from decimal import Decimal
from pathlib import Path
from uuid import uuid4

import asyncmy
import httpx
import openpyxl
import pytest
import pytest_asyncio
from redis.asyncio import Redis

from core.authorization import Actor
from core.circuit_breaker import CircuitBreaker, StrictRedisWrapper
from core.config import get_settings
from core.database import get_db, get_redis
from core.exceptions import AppException
from core.security import create_access_token
from main import app
from schemas.points import PointCreate
from services import points
from services.volunteer_db import get_plan_database
from services.volunteer_excel_parser import HEADERS

pytestmark = [pytest.mark.integration, pytest.mark.security]


@pytest_asyncio.fixture
async def env(monkeypatch, tmp_path):
    paths = [os.environ.get("PARTC_MYSQL_CONFIG"), os.environ.get("PARTC_REDIS_CONFIG")]
    if not all(paths):
        pytest.skip("Isolated Part C MySQL/Redis config required")
    cfg, rcfg = [json.loads(Path(p).read_text()) for p in paths]
    if cfg.get("host") != "127.0.0.1" or cfg.get("db") != "partc_test" or rcfg.get("host") != "127.0.0.1":
        pytest.fail("Only isolated loopback partc_test is supported")
    monkeypatch.setattr(get_settings(), "UPLOAD_ROOT", str(tmp_path))
    monkeypatch.setattr(get_settings(), "UPLOAD_DIR", str(tmp_path))
    raw = Redis(**rcfg)
    redis = StrictRedisWrapper(raw, breaker=CircuitBreaker("partc-final"), timeout_seconds=2)

    @asynccontextmanager
    async def database():
        conn = await asyncmy.connect(**cfg, autocommit=True)
        try:
            async with conn.cursor() as cur:
                await cur.execute("SET time_zone='+00:00'")
                await cur.execute("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED")
            yield conn
        finally:
            conn.close()

    actors = []
    async with database() as conn, conn.cursor() as cur:
        await cur.execute("UPDATE academic_years SET status='CLOSED',is_activated=FALSE")
        await cur.execute(
            "INSERT INTO academic_years(year,status,is_activated) VALUES(2035,'ACTIVE',TRUE) ON DUPLICATE KEY UPDATE year_id=LAST_INSERT_ID(year_id),status='ACTIVE',is_activated=TRUE"
        )
        yid = int(cur.lastrowid)
        await cur.execute("DELETE FROM volunteer_criteria WHERE year_id=%s", (yid,))
        for index, role in enumerate(["student", "student", "teacher", "teacher", "admin", "teacher"]):
            uid = str(uuid4())
            code = {"student": 0, "teacher": 1, "admin": 2}[role]
            await cur.execute(
                "INSERT INTO users(uuid,id,password,role,must_change_password) VALUES(%s,%s,%s,%s,FALSE)",
                (uid, uid, "unused-test-hash", code),
            )
            data = {"uuid": uid, "id": uid, "name": "Test", "role": role, "role_code": code, "year_id": yid}
            if role == "student":
                await cur.execute(
                    "INSERT INTO students(uuid,student_uid,admission_year,name,email) VALUES(%s,%s,2034,%s,%s)",
                    (uid, uid[:20], "Test", uid + "@example.invalid"),
                )
                data["student_id"] = int(cur.lastrowid)
                data["student_uid"] = uid[:20]
                await cur.execute(
                    "INSERT INTO student_academic_records(student_id,year_id,grade,`class`,number) VALUES(%s,%s,2,%s,1)",
                    (data["student_id"], yid, index + 1),
                )
            if role == "teacher":
                await cur.execute(
                    "INSERT INTO teachers(uuid,name,email,position) VALUES(%s,'Test',%s,'일반교사')",
                    (uid, uid + "@example.invalid"),
                )
                data["teachers_id"] = int(cur.lastrowid)
                if index == 2:
                    await cur.execute(
                        "INSERT INTO teacher_yearly_assignments(teacher_id,year_id,position,grade,`class`) VALUES(%s,%s,'정담임',2,1)",
                        (data["teachers_id"], yid),
                    )
                    data.update(position="정담임", grade=2, class_no=1)
            actors.append(Actor(**data))
        await cur.execute(
            "INSERT INTO teacher_delegated_permissions(teacher_id,permission_code,granted_by_uuid) VALUES(%s,'DEMERIT_ALERT_RECEIVER',%s)",
            (actors[5].teachers_id, actors[4].uuid),
        )

    async def dbdep():
        async with database() as c:
            yield c

    async def redisdep():
        yield redis

    original = dict(app.dependency_overrides)
    app.dependency_overrides.update({get_db: dbdep, get_redis: redisdep, get_plan_database: lambda: database})
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:

        def h(index):
            return {"Authorization": "Bearer " + create_access_token(actors[index].uuid)}

        try:
            yield database, redis, raw, actors, client, h, tmp_path
        finally:
            app.dependency_overrides.clear()
            app.dependency_overrides.update(original)
            async with database() as conn, conn.cursor() as cur:
                await cur.execute("DROP TRIGGER IF EXISTS partc_completion_audit_failure")
                # 해당 fixture의 사용자/학생으로 범위를 한정합니다.
                for actor in actors[:2]:
                    sid = actor.student_id
                    await cur.execute(
                        "DELETE l FROM merits_log l JOIN merits m ON m.merits_point_id=l.merits_point_id WHERE m.student_id=%s",
                        (sid,),
                    )
                    await cur.execute("DELETE FROM merits WHERE student_id=%s", (sid,))
                    await cur.execute("DELETE FROM volunteer_records WHERE student_id=%s", (sid,))
                    await cur.execute("DELETE FROM student_academic_records WHERE student_id=%s", (sid,))
                    await cur.execute("DELETE FROM students WHERE student_id=%s", (sid,))
                for actor in actors:
                    await cur.execute("DELETE FROM notifications WHERE recipient_uuid=%s", (actor.uuid,))
                    await cur.execute(
                        "DELETE FROM teacher_delegated_permissions WHERE teacher_id=%s OR granted_by_uuid=%s",
                        (actor.teachers_id, actor.uuid),
                    )
                    await cur.execute(
                        "DELETE FROM teacher_yearly_assignments WHERE teacher_id=%s", (actor.teachers_id,)
                    )
                    await cur.execute("DELETE FROM teachers WHERE teachers_id=%s", (actor.teachers_id,))
                    await cur.execute("DELETE FROM users WHERE uuid=%s", (actor.uuid,))
                await cur.execute(
                    "UPDATE academic_years SET status='CLOSED',is_activated=FALSE WHERE year_id=%s", (yid,)
                )
            await raw.aclose()


def workbook(rows):
    wb = openpyxl.Workbook()
    wb.active.append(HEADERS)
    for row in rows:
        wb.active.append(row)
    stream = io.BytesIO()
    wb.save(stream)
    wb.close()
    return stream.getvalue()


async def upload(client, h, content, who=2, source="1365"):
    return await client.post(
        "/api/v2/volunteer/records/upload-excel",
        headers=h(who),
        data={"source_type": source},
        files={"file": ("official.xlsx", content, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    )


async def create_rule(client, h, **changes):
    r = await client.post(
        "/api/v2/merit/rules",
        headers=h(4),
        json={"code": "DM-" + uuid4().hex[:8].upper(), "name": "규정", "type": "DEMERIT", "points": -10, **changes},
    )
    assert r.status_code == 201, r.text
    return r.json()["data"]


async def test_criteria_stats_and_scope_http(env):
    database, _, _, a, c, h, _ = env
    base = "/api/v2/volunteer"
    r = await c.get(base + "/criteria", headers=h(0))
    assert r.status_code == 200, r.text
    settings = {
        "year": 2035,
        "total_target_hours": 85,
        "weekday_max_hours": 1,
        "weekday_reason_max_hours": 8,
        "holiday_max_hours": 8,
        "semester_assistant_max_hours": 20,
    }
    assert (await c.put(base + "/criteria", headers=h(2), json=settings)).status_code == 403
    r = await c.put(base + "/criteria", headers=h(4), json=settings)
    assert r.status_code == 200, r.text
    assert (await c.put(base + "/criteria", headers=h(4), json={**settings, "holiday_max_hours": 9})).status_code == 400
    grant = {
        "student_id": a[0].student_id,
        "title": "활동",
        "category": "GENERAL",
        "organization": "학교",
        "activity_date": "2035-03-05",
        "approved_hours": 2,
        "activity_content": "활동",
    }
    r = await c.post(base + "/records/grant", headers=h(2), json=grant)
    assert r.json()["code"] == "VOLUNTEER_DAILY_LIMIT_EXCEEDED", r.text
    r = await c.post(base + "/records/grant", headers=h(2), json={**grant, "approved_hours": 1})
    assert r.status_code == 201, r.text
    async with database() as conn, conn.cursor() as cur:
        await cur.execute(
            "INSERT INTO volunteer_records(student_id,year_id,title,location_type,organization,activity_date,applied_hours,approved_hours,status,is_counted_as_volunteer,is_disciplinary) VALUES(%s,%s,'징계','INSCHOOL','학교','2035-03-05',8,8,'APPROVED',FALSE,TRUE)",
            (a[0].student_id, a[0].year_id),
        )
        await cur.execute(
            "INSERT INTO volunteer_records(student_id,year_id,title,location_type,organization,activity_date,applied_hours,status) VALUES(%s,%s,'미승인','INSCHOOL','학교','2035-03-06',8,'SUBMITTED')",
            (a[0].student_id, a[0].year_id),
        )
    r = await c.get(base + "/stats/me", headers=h(0))
    assert r.status_code == 200, r.text
    assert Decimal(str(r.json()["data"]["cumulative_hours"])) == 1
    assert Decimal(str(r.json()["data"]["disciplinary_hours"])) == 8
    assert (await c.get(base + f"/stats/students/{a[1].student_id}", headers=h(2))).status_code == 403
    assert (await c.get(base + "/stats/summary", headers=h(3))).status_code == 403
    assert (await c.get(base + "/stats/summary?class_no=2", headers=h(2))).status_code == 403
    async with database() as conn, conn.cursor() as cur:
        await cur.execute(
            "SELECT COUNT(*) FROM system_audit_logs WHERE actor_uuid=%s AND action_type='CLASS_SCOPE_VIOLATION'",
            (a[2].uuid,),
        )
        assert (await cur.fetchone())[0] >= 2
    r = await c.get(base + "/stats/summary?unmet_only=true", headers=h(2))
    assert r.status_code == 200, r.text
    assert [i["student_id"] for i in r.json()["data"]["items"]] == [a[0].student_id]
    r = await c.get(base + "/stats/summary?page=2&size=1", headers=h(2))
    assert r.status_code == 200 and r.json()["data"]["total"] == 1 and not r.json()["data"]["items"], r.text
    r = await c.get(base + f"/stats/students/{a[0].student_id}", headers=h(2))
    assert r.status_code == 200, r.text


async def test_point_catalog_sign_grant_owner_and_admin_transfer(env):
    database, _, _, a, c, h, _ = env
    rule = await create_rule(c, h)
    assert (await c.get("/api/v2/merit/rules", headers=h(0))).status_code == 200
    bad = await c.post(
        "/api/v2/merit/rules", headers=h(4), json={"code": "BAD", "name": "잘못된 부호", "type": "DEMERIT", "points": 1}
    )
    assert bad.json()["code"] == "INVALID_POINT_SIGN", bad.text
    r = await c.put("/api/v2/merit/rules/" + str(rule["id"]), headers=h(4), json={"description": "설명"})
    assert r.status_code == 200, r.text
    body = {
        "student_id": a[0].student_id,
        "rule_code": rule["code"],
        "reason": "규정 위반",
        "occurred_at": "2035-03-05",
    }
    assert (await c.post("/api/v2/points", headers=h(4), json=body)).status_code == 403
    assert (await c.post("/api/v2/points", headers=h(3), json={**body, "points": -99})).status_code == 400
    r = await c.post("/api/v2/points", headers=h(3), json=body)
    assert r.status_code == 201, r.text
    pid = r.json()["data"]["point_id"]
    assert r.json()["data"]["threshold_alert_triggered"]
    assert (await c.patch(f"/api/v2/points/{pid}", headers=h(2), json={"points": -11})).status_code == 403
    assert (await c.patch(f"/api/v2/points/{pid}", headers=h(4), json={"points": -11})).status_code == 403
    r = await c.patch(f"/api/v2/points/{pid}", headers=h(3), json={"points": -11})
    assert r.status_code == 200, r.text
    r = await c.patch(f"/api/v2/points/{pid}", headers=h(3), json={"points": 11})
    assert r.json()["code"] == "INVALID_POINT_SIGN", r.text
    r = await c.get("/api/v2/points", headers=h(0))
    assert r.status_code == 200 and r.json()["data"]["total"] == 1, r.text
    assert (await c.get("/api/v2/points", headers=h(1))).json()["data"]["total"] == 0
    assert (await c.get("/api/v2/points", headers=h(3))).status_code == 403
    r = await c.get("/api/v2/points/notifications/threshold?level=10", headers=h(2))
    assert r.status_code == 200, r.text
    assert r.json()["data"][0]["student_id"] == a[0].student_id and r.json()["data"][0]["homeroom_notified"]
    assert (await c.get("/api/v2/points/notifications/threshold", headers=h(4))).status_code == 403
    async with database() as conn, conn.cursor() as cur:
        await cur.execute("UPDATE teachers SET is_deleted=TRUE WHERE teachers_id=%s", (a[3].teachers_id,))
    r = await c.delete(f"/api/v2/points/{pid}", headers=h(4))
    assert r.status_code == 200, r.text
    r = await c.delete("/api/v2/merit/rules/" + str(rule["id"]), headers=h(4))
    assert r.status_code == 200 and not r.json()["data"]["is_active"], r.text


async def test_point_threshold_concurrency_dedup_and_audit_rollback(env):
    database, _, _, a, c, h, _ = env
    rule = await create_rule(c, h, points=-5)
    payload = PointCreate(
        student_id=a[0].student_id, rule_code=rule["code"], reason="규정", occurred_at=date(2035, 3, 5)
    )
    async with database() as first, database() as second:
        results = await asyncio.wait_for(
            asyncio.gather(points.create_point(first, a[2], payload), points.create_point(second, a[3], payload)), 15
        )
        assert sum(r.threshold_alert_triggered for r in results) == 1
        async with first.cursor() as cur:
            await cur.execute(
                "SELECT recipient_uuid,COUNT(*) FROM notifications WHERE target_type='MERIT_THRESHOLD' AND target_id LIKE %s GROUP BY recipient_uuid",
                (str(a[0].student_id) + ":%",),
            )
            assert dict(await cur.fetchall()) == {a[2].uuid: 1, a[5].uuid: 1}
            await cur.execute("""CREATE TRIGGER partc_completion_audit_failure BEFORE INSERT ON system_audit_logs
                FOR EACH ROW BEGIN IF @partc_final_fail=1 THEN SIGNAL SQLSTATE '45000'
                SET MESSAGE_TEXT='test audit failure'; END IF; END""")
            await cur.execute("SET @partc_final_fail=1")
        with pytest.raises(AppException):
            await points.create_point(first, a[2], payload)
        async with first.cursor() as cur:
            await cur.execute("SET @partc_final_fail=0")
            await cur.execute("SELECT COUNT(*) FROM merits WHERE student_id=%s", (a[0].student_id,))
            assert (await cur.fetchone())[0] == 2
            await cur.execute(
                "SELECT COUNT(*) FROM merits_log l JOIN merits m ON m.merits_point_id=l.merits_point_id WHERE m.student_id=%s",
                (a[0].student_id,),
            )
            assert (await cur.fetchone())[0] == 2
    # .99는 표시 반올림과 무관하게 원액으로 비교합니다.
    rule2 = await create_rule(c, h, points=-9.99)
    async with database() as conn:
        result = await points.create_point(
            conn, a[2], payload.model_copy(update={"student_id": a[1].student_id, "rule_code": rule2["code"]})
        )
        assert not result.threshold_alert_triggered
    async with database() as conn, conn.cursor() as cur:
        await cur.execute(
            "INSERT INTO merits(student_id,year_id,type,points,reason,occurred_at) VALUES(%s,%s,NULL,0.01,'legacy','2035-03-05')",
            (a[0].student_id, a[0].year_id),
        )
    panel = await c.get("/api/v2/points/notifications/threshold?level=10", headers=h(2))
    assert panel.status_code == 200 and Decimal(str(panel.json()["data"][0]["net_demerit"])) == Decimal("10.01"), (
        panel.text
    )


async def test_excel_preview_owner_once_duplicate_and_skip_errors(env):
    database, _, _, a, c, h, tmp = env
    rows = [
        [a[0].student_uid, "CERT-1", "활동", "기관", "2035-03-06", 1, False, False, None],
        ["missing-uid", "CERT-X", "활동", "기관", "2035-03-06", 1, False, False, None],
    ]
    data = workbook(rows)
    r = await upload(c, h, data)
    assert r.status_code == 200, r.text
    p = r.json()["data"]
    assert p["valid_rows_count"] == p["error_rows_count"] == 1 and "student_uid" not in json.dumps(p["errors"])
    token = p["preview_token"]
    path = "/api/v2/volunteer/records/upload-excel/confirm"
    assert (await c.post(path, headers=h(3), json={"preview_token": token, "skip_errors": True})).status_code == 404
    r = await c.post(path, headers=h(2), json={"preview_token": token, "skip_errors": True})
    assert r.status_code == 200 and r.json()["data"]["applied_count"] == 1, r.text
    assert (await c.post(path, headers=h(2), json={"preview_token": token, "skip_errors": True})).status_code == 404
    r = await upload(c, h, data)
    assert r.json()["data"]["valid_rows_count"] == 0, r.text
    assert not list(tmp.rglob("*.xlsx"))
    async with database() as conn, conn.cursor() as cur:
        await cur.execute(
            "SELECT source,file_path,confirmation_number FROM volunteer_records WHERE student_id=%s", (a[0].student_id,)
        )
        assert await cur.fetchone() == ("EXCEL_1365", None, "CERT-1")


async def test_excel_confirm_revalidates_atomic_budget_and_year(env):
    database, _, _, a, c, h, _ = env
    content = workbook(
        [
            [a[0].student_uid, "CERT-A", "활동A", "기관", "2035-03-07", 1.5, False, False, None],
            [a[0].student_uid, "CERT-B", "활동B", "기관", "2035-03-07", 1.5, False, False, None],
        ]
    )
    r = await upload(c, h, content, source="NEIS")
    assert r.status_code == 200, r.text
    assert r.json()["data"]["valid_rows_count"] == 2
    path = "/api/v2/volunteer/records/upload-excel/confirm"
    token = r.json()["data"]["preview_token"]
    r = await c.post(path, headers=h(2), json={"preview_token": token})
    assert r.json()["code"] == "VOLUNTEER_DAILY_LIMIT_EXCEEDED", r.text
    async with database() as conn, conn.cursor() as cur:
        await cur.execute("SELECT COUNT(*) FROM volunteer_records WHERE student_id=%s", (a[0].student_id,))
        assert (await cur.fetchone())[0] == 0
        await cur.execute("SELECT COUNT(*) FROM volunteer_import_entries WHERE year_id=%s", (a[0].year_id,))
        assert (await cur.fetchone())[0] == 0
    r = await upload(c, h, content)
    token = r.json()["data"]["preview_token"]
    async with database() as conn, conn.cursor() as cur:
        await cur.execute("UPDATE academic_years SET status='CLOSED' WHERE year_id=%s", (a[0].year_id,))
    r = await c.post(path, headers=h(2), json={"preview_token": token, "skip_errors": True})
    assert r.json()["code"] == "INACTIVE_YEAR", r.text


async def test_sql_alembic_upgrade_downgrade_and_fresh_ddl_compatibility(env):
    import subprocess

    database, _, _, _, _, _, _ = env
    cfg = json.loads(Path(os.environ["PARTC_MYSQL_CONFIG"]).read_text())
    settings = {
        **os.environ,
        "DATABASE_HOST": cfg["host"],
        "DATABASE_PORT": str(cfg["port"]),
        "DATABASE_USER": cfg["user"],
        "DATABASE_PASSWORD": cfg["password"],
        "DATABASE_NAME": cfg["db"],
    }
    python = str(Path(".venv/bin/python").absolute())
    for args in [("stamp", "0002_years"), ("upgrade", "head"), ("downgrade", "0002_years"), ("upgrade", "head")]:
        result = await asyncio.to_thread(
            subprocess.run, [python, "-m", "alembic", *args], env=settings, capture_output=True, text=True
        )
        assert result.returncode == 0, result.stderr
    async with database() as conn, conn.cursor() as cur:
        await cur.execute(
            "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('volunteer_criteria','volunteer_import_entries')"
        )
        assert (await cur.fetchone())[0] == 2
        await cur.execute(
            "SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='merit_rules' AND COLUMN_NAME='description'"
        )
        assert (await cur.fetchone())[0] == 1


async def test_excel_concurrent_previews_dedup_and_confirmation_audit_rollback(env):
    from schemas.volunteer_imports import ImportConfirm
    from services import volunteer_imports

    database, redis, _, a, c, h, _ = env
    content = workbook([[a[0].student_uid, "STABLE-ID", "활동", "기관", "2035-03-05", 1, False, False, None]])
    previews = [await upload(c, h, content) for _ in range(2)]
    tokens = [r.json()["data"]["preview_token"] for r in previews]
    async with database() as first, database() as second:
        results = await asyncio.wait_for(
            asyncio.gather(
                volunteer_imports.confirm(first, a[2], ImportConfirm(preview_token=tokens[0]), redis),
                volunteer_imports.confirm(second, a[2], ImportConfirm(preview_token=tokens[1]), redis),
                return_exceptions=True,
            ),
            15,
        )
        assert len([r for r in results if isinstance(r, AppException) and r.error_code.value == "CONFLICT"]) == 1, (
            results
        )
        async with first.cursor() as cur:
            await cur.execute("SELECT COUNT(*) FROM volunteer_records WHERE student_id=%s", (a[0].student_id,))
            assert (await cur.fetchone())[0] == 1
    changed = workbook([[a[0].student_uid, "STABLE-ID", "바뀐 제목", "다른 기관", "2035-03-07", 2, False, False, None]])
    r = await upload(c, h, changed)
    assert r.json()["data"]["valid_rows_count"] == 0, r.text
    other = workbook([[a[0].student_uid, "STABLE-ID-2", "활동", "기관", "2035-03-06", 1, False, False, None]])
    token = (await upload(c, h, other)).json()["data"]["preview_token"]
    async with database() as conn, conn.cursor() as cur:
        await cur.execute("""CREATE TRIGGER partc_completion_audit_failure BEFORE INSERT ON system_audit_logs
            FOR EACH ROW BEGIN IF @partc_final_fail=1 THEN SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT='test audit failure'; END IF; END""")
        await cur.execute("SET @partc_final_fail=1")
        with pytest.raises(AppException):
            await volunteer_imports.confirm(conn, a[2], ImportConfirm(preview_token=token), redis)
        await cur.execute("SET @partc_final_fail=0")
        await cur.execute("SELECT COUNT(*) FROM volunteer_records WHERE student_id=%s", (a[0].student_id,))
        assert (await cur.fetchone())[0] == 1
        await cur.execute("SELECT COUNT(*) FROM volunteer_import_entries WHERE volunteer_id IS NULL")
        assert (await cur.fetchone())[0] == 0
        await cur.execute(
            "SELECT COUNT(*) FROM notifications WHERE recipient_uuid=%s AND category='VOLUNTEER'", (a[0].uuid,)
        )
        assert (await cur.fetchone())[0] == 1
