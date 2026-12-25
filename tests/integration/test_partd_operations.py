"""Use a disposable partd_test_* schema and dedicated Redis. Application requests commit."""

import base64
from io import BytesIO
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4
from zipfile import ZipFile

import httpx
import pytest
from asyncmy.cursors import DictCursor
from openpyxl import Workbook, load_workbook

from core.config import get_settings
from core.database import close_pools
from core.security import create_access_token
from main import app
from services import account_imports, advice, neis, streams
from services.criteria_seed import seed
from services.school_stats import cohort
from services.student_annual_status import load_annual_status


def excel(*rows):
    buf = BytesIO()
    book = Workbook()
    for row in rows:
        book.active.append(row)
    book.save(buf)
    return buf.getvalue()


def full_size_book(data):
    # Add an uncompressed ZIP entry and comment without changing the worksheet.
    stream = BytesIO(data)
    with ZipFile(stream, "a") as archive:
        archive.writestr("xl/media/pad.bin", bytes(account_imports.MAX_BYTES - len(data) - 1024))
    with ZipFile(stream, "a") as archive:
        archive.comment = b"x" * (account_imports.MAX_BYTES - len(stream.getvalue()))
    assert len(stream.getvalue()) == account_imports.MAX_BYTES
    return stream.getvalue()


async def record_rows(client, ticket):
    response = await client.get(ticket["download_url"])
    assert response.status_code == 200
    return list(load_workbook(BytesIO(response.content)).active.values)[1:]


@pytest.mark.integration
async def test_admin_workflows(mysql_conn, monkeypatch, tmp_path):
    cfg = get_settings()
    if not cfg.DATABASE_NAME.startswith("partd_test_") or cfg.AI_PROVIDER != "none":
        pytest.skip("Requires empty partd_test_* schema and disabled external AI")
    admin = str(uuid4())
    peer = str(uuid4())
    purged = str(uuid4())
    async with mysql_conn.cursor(cursor=DictCursor) as cur:
        await cur.execute("SELECT COUNT(*) n FROM academic_years")
        assert not (await cur.fetchone())["n"]
        await cur.execute(
            "INSERT INTO users(uuid,id,password,role,must_change_password) VALUES(%s,'admin55','unused',2,0)", (admin,)
        )
        await cur.execute(
            "INSERT INTO users(uuid,id,password,role,must_change_password) VALUES(%s,'peer55','unused',2,0)", (peer,)
        )
        await cur.execute(
            """INSERT INTO users(uuid,id,password,role,must_change_password,is_deleted)
            VALUES(%s,'purged_test','!PURGED!',0,0,1)""",
            (purged,),
        )
        await cur.execute(
            """INSERT INTO students(uuid,student_uid,admission_year,name,email,is_deleted,enrollment_status)
            VALUES(%s,'purged',2020,'파기완료','purged@deleted.invalid',1,'GRADUATED')""",
            (purged,),
        )
        await cur.execute("INSERT INTO academic_years(year,status,is_activated) VALUES(2026,'ACTIVE',TRUE)")
        year = cur.lastrowid
        await seed(cur, year)
        await cur.execute("""INSERT INTO students(student_uid,admission_year,name,email,enrollment_status,graduated_at,retention_until)
            VALUES ('old',2022,'졸업','old@example.org','GRADUATED',DATE(UTC_TIMESTAMP()+INTERVAL 9 HOUR),DATE(UTC_TIMESTAMP()+INTERVAL 9 HOUR)),
            ('expired',2020,'만료','expired@example.org','GRADUATED',CURDATE()-INTERVAL 3 YEAR,CURDATE()-INTERVAL 1 YEAR)""")
        await mysql_conn.commit()
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:

            async def call(method, path, who=admin, expected=200, **kw):
                response = await client.request(
                    method, "/api/v2" + path, headers={"Authorization": "Bearer " + create_access_token(who)}, **kw
                )
                assert response.status_code == expected, (path, response.text[:300])
                if response.headers.get("content-type", "").startswith("text/event-stream"):
                    return response.text
                return response.json()["data"]

            current, expired_record = await call("GET", "/admin/graduates")
            assert current["name"] == "졸*" and current["is_retention_expired"] is False
            assert expired_record["is_retention_expired"] is True and expired_record["name"] == "***"
            assert expired_record["final_score"] is None and expired_record["cert_status"] is None
            assert not await call("GET", "/admin/graduates?search=만료")
            await call("PATCH", "/admin/users/" + peer + "/soft-delete", expected=403, json={"reason": "테스트"})
            await call("PATCH", "/admin/users/" + purged + "/restore", expected=404)
            assert (await call("GET", "/admin/users?is_deleted=true"))["total"] == 0
            invites = await call("POST", "/admin/users/invitations", expected=201, json={"role": "student", "count": 2})
            assert len(await call("GET", "/admin/users/invitations")) == 2
            await call("DELETE", "/admin/users/invitations/" + invites[0]["code"])
            columns = ["id", "name", "email"]
            data = excel(
                columns + ["student_uid", "grade", "class_no", "number"],
                ["s01", "학생", "a@example.org", "A001", 1, 1, 1],
                ["s02", "학생", "b@example.org", "A002", 1, 2, 1],
            )
            teacher = excel(columns, ["t01", "교사", "t@example.org"])
            await call("POST", "/admin/users/batch/teachers", files={"file": ("t.xlsx", full_size_book(teacher))})
            result = await call(
                "POST",
                "/admin/users/batch/students",
                files={"file": ("s.xlsx", full_size_book(data))},
                data={"target_year": "2026"},
            )
            assert result["created_count"] == 2
            await call(
                "POST",
                "/admin/users/batch/students",
                expected=413,
                files={"file": ("s.xlsx", full_size_book(data) + b"x")},
                data={"target_year": "2026"},
            )
            listed = await call("GET", "/admin/users?search=학생")
            assert listed["total"] == 2
            empty_page = await call("GET", "/admin/users?search=학생&page=3&size=1")
            assert empty_page["total"] == 2 and not empty_page["items"]
            assert (await call("GET", "/admin/users?search=s0"))["total"] == 2
            assert (await call("GET", "/admin/users?search=s_"))["total"] == 0
            async with mysql_conn.cursor(cursor=DictCursor) as cur:
                await cur.execute("SELECT password,must_change_password FROM users WHERE id IN ('s01','s02','t01')")
                credentials = await cur.fetchall()
                assert len(credentials) == 3 and all(
                    row["password"] == account_imports.INVITE_ONLY_MARKER and row["must_change_password"]
                    for row in credentials
                )
            assert all(r["name"] == "학*" and r["id"] == "s0*" and "***" in r["email"] for r in listed["items"])
            assert (await call("GET", "/admin/users?size=0", expected=400)) is None
            bad = excel(columns, ["t02", "추가", "new@example.org"], ["t01", "교사", "t@example.org"])
            await call("POST", "/admin/users/batch/teachers", expected=409, files={"file": ("rollback.xlsx", bad)})
            assert (await call("GET", "/admin/users?search=new@example.org"))["total"] == 0
            sync = {"year": 2026, "grade": 1, "class_no": 1, "roster_base64": base64.b64encode(data).decode()}
            monkeypatch.setattr(neis, "INBOX", tmp_path)
            mounted = {"year": 2026, "grade": 1, "class_no": 1}
            await call("POST", "/admin/neis/sync-students", expected=503, json=mounted)
            assert (await call("POST", "/admin/neis/sync-students", json=sync))["updated_students"] == 1
            (tmp_path / "2026.xlsx").write_bytes(data)
            assert (await call("POST", "/admin/neis/sync-students", json=mounted))["updated_students"] == 1
            async with mysql_conn.cursor(cursor=DictCursor) as cur:
                await cur.execute("SELECT id,uuid FROM users")
                ids = {r["id"]: r["uuid"] for r in await cur.fetchall()}
                user, other, t = ids["s01"], ids["s02"], ids["t01"]
                await cur.execute("UPDATE users SET must_change_password=0")
                await cur.execute("SELECT student_id FROM students WHERE student_uid='A001'")
                sid = (await cur.fetchone())["student_id"]
                await cur.execute(
                    """INSERT INTO teacher_yearly_assignments(teacher_id,year_id,position,grade,class)
                 SELECT teachers_id,%s,'정담임',1,1 FROM teachers WHERE uuid=%s""",
                    (year, t),
                )
                await cur.execute("""INSERT INTO evaluation_items(area_id,name,max_score,scoring_type,is_active,requires_evidence)
                 SELECT area_id,'기능사',20,1,TRUE,FALSE FROM certification_areas WHERE display_order=2""")
                item = cur.lastrowid
                await cur.execute(
                    """INSERT INTO submissions(student_id,item_id,activity_year_id,activity_grade,status_code,granted_score,reviewed_at)
                  VALUES(%s,%s,%s,1,3,30,NOW())""",
                    (sid, item, year),
                )
                sub = cur.lastrowid
                await cur.execute(
                    """INSERT INTO notifications(recipient_uuid,category,title,message)
                    VALUES(%s,'SYSTEM','test','hello'),(%s,'SYSTEM','other','secret')""",
                    (user, other),
                )
                await mysql_conn.commit()
            await call("GET", "/admin/users", user, 403)
            await call("POST", "/admin/users/batch/students", t, 403, content=b"bad")
            assert (await call("GET", "/admin/overview"))["total_students"] == 2
            async with mysql_conn.cursor(cursor=DictCursor) as cur:
                enrolled = await cohort(mysql_conn, cur, {"year_id": year, "year": 2026})
                for record in enrolled:
                    single = await load_annual_status(mysql_conn, record["student_id"], 2026)
                    assert single == {key: record[key] for key in single}
                class_one = await cohort(mysql_conn, cur, {"year_id": year, "year": 2026}, 1, 1)
                assert [s["student_id"] for s in class_one] == [sid]
                await cur.execute("UPDATE evaluation_items SET is_active=FALSE WHERE item_id=%s", (item,))
                inactive = await cohort(mysql_conn, cur, {"year_id": year, "year": 2026}, 1, 1)
                assert inactive[0]["total_score"] == class_one[0]["total_score"] > 0
                assert (await load_annual_status(mysql_conn, sid, 2026))["total_score"] == class_one[0]["total_score"]
                await mysql_conn.commit()
                historical = await call("POST", "/admin/recalculate", json={"year": 2026, "fix_anomalies": True})
                assert historical["fixed_anomalies_count"] == 0
                await cur.execute("UPDATE evaluation_items SET max_score=NULL WHERE item_id=%s", (item,))
                await cur.execute(
                    """UPDATE submissions SET activity_grade=NULL,detail='기능사 취득',teacher_comment='승인 의견'
                    WHERE submission_id=%s""",
                    (sub,),
                )
                await cur.execute(
                    """INSERT INTO scoring_rules(item_id,rule_type,condition_value,target_grade,score)
                    VALUES(%s,'KEYWORD','기능사',1,15)""",
                    (item,),
                )
                await mysql_conn.commit()
                draft = await call("POST", "/ai/teacher/review-draft", t, json={"submission_id": sub})
                assert draft["recommended_status"] == "APPROVED" and draft["recommended_score"] == 15
                assert "최대 270" in draft["guideline_summary"]
                exported = await record_rows(client, await call("GET", "/admin/neis/export-record?year=2026", t))
                assert len(exported) == 1 and exported[0][-1] == "승인 의견"
                assert "전문기술역량 30" in exported[0][6]
                await cur.execute("UPDATE evaluation_items SET is_active=TRUE,max_score=20 WHERE item_id=%s", (item,))
                await mysql_conn.commit()
            class_data = {"AY": "2026", "SD_SCHUL_CODE": "test", "GRADE": "1", "CLASS_NM": "1"}
            school = {
                "SCHUL_NM": neis.SCHOOL,
                "SD_SCHUL_CODE": "test",
                "ATPT_OFCDC_SC_CODE": "C10",
                "ATPT_OFCDC_SC_NM": "부산",
                "FOND_YMD": "20210301",
            }
            monkeypatch.setattr(neis, "fetch", AsyncMock(side_effect=[[school], [class_data]]))
            assert (await call("GET", "/admin/neis/school-info"))["api_status"] == "ONLINE"
            assert (await call("GET", "/admin/neis/classes"))[0]["student_count"] == 1
            await call("GET", "/admin/neis/export-record?year=2026&grade=2", t, 403)
            await call("GET", "/admin/neis/export-record?year=2026", t)
            for fmt, magic in [("xlsx", b"PK"), ("pdf", b"%PDF"), ("csv", b"\xef\xbb\xbf")]:
                ticket = await call("GET", "/admin/export/stats?year=2026&format=" + fmt)
                url = ticket["download_url"]
                assert url.split("?")[0].endswith("." + fmt)
                assert (await client.get(url)).content.startswith(magic)
                assert (await client.get(url)).status_code != 200
            assert (await call("POST", "/ai/classify-submission", user, json={"detail": "기능사"}))[
                "recommended_item_id"
            ] == item
            await call("POST", "/ai/student/recommendations", other, 403, json={"student_id": sid})
            assert (await call("POST", "/ai/student/recommendations", user, json={"student_id": sid}))[
                "recommendations"
            ]
            monkeypatch.setattr(advice, "CHAT_MESSAGE_LIMIT", 2)
            chat = await call("POST", "/ai/student/chat", user, json={"message": "봉사시간"})
            assert "85" in chat["reply"] and chat["fallback_used"]
            await call(
                "POST",
                "/ai/student/chat",
                other,
                403,
                json={"message": "재조회", "conversation_id": chat["conversation_id"]},
            )
            await call("POST", "/ai/teacher/review-draft", t, json={"submission_id": sub})
            payload = {"grade": 1, "class_no": 1, "message": "봉사시간"}
            assert len((await call("POST", "/ai/teacher/chat", t, json=payload))["at_risk_students"]) == 1
            await call("POST", "/ai/teacher/chat", t, 403, json={**payload, "class_no": 2})
            new_chat = await call("POST", "/ai/student/chat", user, json={"message": "졸업"})
            async with mysql_conn.cursor(cursor=DictCursor) as cur:
                await cur.execute(
                    """SELECT c.user_uuid,c.conversation_id,COUNT(m.message_id) n FROM chat_conversations c
                    LEFT JOIN chat_messages m ON m.conversation_id=c.conversation_id
                    GROUP BY c.user_uuid,c.conversation_id"""
                )
                history = await cur.fetchall()
                assert len(history) == 2 and {row["user_uuid"] for row in history} == {t, user}
                assert all(row["n"] == 2 for row in history)
                assert new_chat["conversation_id"] in {row["conversation_id"] for row in history}
                await mysql_conn.commit()
            report = await call("POST", "/ai/admin/summary-report", json={"year": 2026})
            assert report["status"] == "COMPLETED" and report["fallback_used"]
            flags = await call("POST", "/ai/admin/audit-anomalies", json={"year": 2026})
            assert flags["anomaly_count"] == 2
            assert all(r["student_name"] == "학*" for r in flags["anomalies"])
            async with mysql_conn.cursor(cursor=DictCursor) as cur:
                await cur.execute("UPDATE submissions SET approval_stage='AWARDED' WHERE submission_id=%s", (sub,))
                await mysql_conn.commit()
                await call("POST", "/admin/recalculate", expected=409, json={"year": 2026, "fix_anomalies": True})
                await cur.execute("SELECT granted_score FROM submissions WHERE submission_id=%s", (sub,))
                assert (await cur.fetchone())["granted_score"] == 30
                await cur.execute(
                    "UPDATE submissions SET approval_stage='TEACHER_CONFIRMED' WHERE submission_id=%s", (sub,)
                )
                await mysql_conn.commit()
            recalculated = await call("POST", "/admin/recalculate", json={"year": 2026, "fix_anomalies": True})
            assert recalculated["fixed_anomalies_count"] == 1
            async with mysql_conn.cursor(cursor=DictCursor) as cur:
                await cur.execute("SELECT new_score FROM submissions_logs WHERE submission_id=%s", (sub,))
                assert (await cur.fetchone())["new_score"] == 20
            job = {"task_type": "SCORE_RECALCULATE", "payload": {"year": 2026}}
            await call("POST", "/batch/tasks", t, 403, json=job)
            batch = await call("POST", "/batch/tasks", expected=202, json=job)
            path = "/batch/tasks/" + batch["task_id"]
            assert (await call("GET", path))["status"] == "COMPLETED"
            await call("GET", path, t, 403)
            assert "event: complete" in await call("GET", path + "/progress")
            stream_ticket = await call("POST", "/notifications/stream-ticket")
            event_path = "/api/v2" + path + "/progress?ticket=" + stream_ticket["ticket"]
            assert "event: complete" in (await client.get(event_path)).text
            assert (await client.get(event_path)).status_code == 401
            for job_type, job_payload, expected_status in [
                ("STORAGE_GC", {"dry_run": True}, "COMPLETED"),
                ("NEIS_SYNC", sync, "COMPLETED"),
                ("EXCEL_UPLOAD", {"file_base64": base64.b64encode(teacher).decode()}, "FAILED"),
                ("ANNUAL_PROMOTION", {"target_year": 2027, "roster_token": "not_prepared"}, "FAILED"),
            ]:
                job = await call(
                    "POST", "/batch/tasks", expected=202, json={"task_type": job_type, "payload": job_payload}
                )
                assert (await call("GET", "/batch/tasks/" + job["task_id"]))["status"] == expected_status
            # Access to a previous alert must stop once the teacher no longer has this class.
            async with mysql_conn.cursor(cursor=DictCursor) as cur:
                await cur.execute(
                    """INSERT INTO merit_alert_thresholds
                 (year_id,threshold_points,alert_level,target_roles_json,message_template)
                 VALUES(%s,10,'WARNING',JSON_ARRAY('HOMEROOM'),'alarm')""",
                    (year,),
                )
                target = f"{sid}:{year}:{cur.lastrowid}"
                await cur.execute(
                    """INSERT INTO notifications(recipient_uuid,category,title,message,target_type,target_id)
                    VALUES(%s,'DEMERIT_ALERT','test','demerit','MERIT_THRESHOLD',%s)""",
                    (t, target),
                )
                await mysql_conn.commit()
                teacher_actor = SimpleNamespace(uuid=t, role_code=1)
                assert len(await streams.notifications(teacher_actor, None)) == 1
                await cur.execute("UPDATE teacher_yearly_assignments SET is_active=FALSE WHERE year_id=%s", (year,))
                await mysql_conn.commit()
                assert not await streams.notifications(teacher_actor, None)
                assert (await call("PATCH", "/notifications/read-all", t))["updated_count"] == 0
                await cur.execute(
                    "SELECT is_read FROM notifications WHERE recipient_uuid=%s AND category='DEMERIT_ALERT'", (t,)
                )
                assert not (await cur.fetchone())["is_read"]
                await call("GET", "/admin/neis/export-record?year=2026", t, 403)
                # No current homeroom. Only the historical assignment may authorize these rows.
                await cur.execute("INSERT INTO academic_years(year,status) VALUES(2025,'GRACE_PERIOD')")
                previous = cur.lastrowid
                await seed(cur, previous)
                await cur.execute(
                    """INSERT INTO student_academic_records(student_id,year_id,grade,class,number)
                    SELECT student_id,%s,2,class,number FROM student_academic_records WHERE year_id=%s""",
                    (previous, year),
                )
                await cur.execute(
                    """INSERT INTO teacher_yearly_assignments(teacher_id,year_id,position,grade,class)
                    SELECT teachers_id,%s,'부담임',2,2 FROM teachers WHERE uuid=%s""",
                    (previous, t),
                )
                await mysql_conn.commit()
                path = "/admin/neis/export-record?year=2025"
                await call("GET", path + "&grade=1", t, 403)
                for status in ("GRACE_PERIOD", "CLOSED"):
                    await cur.execute("UPDATE academic_years SET status=%s WHERE year_id=%s", (status, previous))
                    await mysql_conn.commit()
                    rows = await record_rows(client, await call("GET", path, t))
                    assert [row[:3] for row in rows] == [(2025, 2, 2)]
                await cur.execute("UPDATE teacher_yearly_assignments SET is_active=FALSE WHERE year_id=%s", (previous,))
                await mysql_conn.commit()
                await call("GET", path, t, 403)
                assert len(await record_rows(client, await call("GET", path))) == 2
            monkeypatch.setattr(streams, "alive", AsyncMock(side_effect=[True, False]))
            events = await call("GET", "/notifications/stream", user)
            assert "hello" in events and "secret" not in events
            async with mysql_conn.cursor(cursor=DictCursor) as cur:
                await cur.execute(
                    "UPDATE student_certification_snapshots SET finalized_at=NOW(),total_score=87 WHERE student_id=%s",
                    (sid,),
                )
                await mysql_conn.commit()
                await call("POST", "/admin/recalculate", peer, expected=409, json={"year": 2026})
                await cur.execute("SELECT total_score FROM student_certification_snapshots WHERE student_id=%s", (sid,))
                assert (await cur.fetchone())["total_score"] == 87
                await mysql_conn.commit()
            large = excel(columns, *([f"tbulk{i}", "교사", f"bulk{i}@example.org"] for i in range(500)))
            registered = await call("POST", "/admin/users/batch/teachers", peer, files={"file": ("500.xlsx", large)})
            assert registered["created_count"] == 500
            old_token = create_access_token(user)
            await call("PATCH", "/admin/users/" + user + "/soft-delete", json={"reason": "테스트"})
            assert (await call("GET", "/admin/overview"))["total_students"] == 1
            assert (await call("GET", "/admin/neis/classes"))[0]["student_count"] == 0
            assert neis.fetch.await_count == 2
            remaining = await record_rows(
                client, await call("GET", "/admin/neis/export-record?year=2026&grade=1", admin)
            )
            assert [row[2] for row in remaining] == [2]
            await call("PATCH", "/admin/users/" + user + "/restore")
            expired = await client.get("/api/v2/auth/me", headers={"Authorization": "Bearer " + old_token})
            assert expired.status_code == 401
            async with mysql_conn.cursor(cursor=DictCursor) as cur:
                await cur.execute("SELECT action_type FROM system_audit_logs")
                actions = {row["action_type"] for row in await cur.fetchall()}
                assert {"NEIS_SCHOOL_INFO", "FILE_DOWNLOAD_TICKET", "FORBIDDEN_CLASS_ACCESS"} <= actions
                await cur.execute("SELECT details FROM system_audit_logs WHERE action_type='USER_DEACTIVATE'")
                assert "테스트" not in (await cur.fetchone())["details"]

                parse = account_imports.run_in_threadpool

                async def disable_before_write(*args):
                    rows = await parse(*args)
                    await cur.execute("UPDATE users SET is_deleted=TRUE WHERE uuid=%s", (admin,))
                    await mysql_conn.commit()
                    return rows

                monkeypatch.setattr(account_imports, "run_in_threadpool", disable_before_write)
                invitation = excel(columns, ["t03", "등록", "newteacher@example.org"])
                await call("POST", "/admin/users/batch/teachers", expected=403, files={"file": ("t.xlsx", invitation)})
                await cur.execute("SELECT uuid FROM users WHERE id='t03'")
                assert not await cur.fetchone()
    finally:
        await close_pools()


@pytest.mark.integration
@pytest.mark.security
@pytest.mark.parametrize("kind", ["TRANSFER_OUT", "DROP_OUT"])
async def test_departure_stops_sessions(mysql_conn, kind):
    from contextlib import aclosing

    from core.database import get_redis
    from services.partd_sessions import revoke_committed_sessions
    from services.promotions import apply_students

    if not get_settings().DATABASE_NAME.startswith("partd_test_"):
        pytest.skip("Requires a disposable partd_test_* schema")
    uid = str(uuid4())
    try:
        async with mysql_conn.cursor() as cur, aclosing(get_redis()) as pool:
            redis = await anext(pool)
            await cur.execute("INSERT INTO users(uuid,id,password,role) VALUES (%s,%s,'unused',0)", (uid, uid))
            await redis.sadd(f"user_refresh_jtis:{uid}", "test")
            await redis.setex(f"refresh_token:{uid}:test", 60, "test")
            await cur.execute(
                "INSERT INTO students(student_uid,uuid,name,email,admission_year) VALUES(%s,%s,'전출',%s,2026)",
                (uid[:20], uid, uid + "@example.org"),
            )
            sid = cur.lastrowid
            await mysql_conn.commit()
            people = {"s": {"uuid": uid, "record_id": None, "student_id": sid}}
            items = [{"student_uid": "S", "change_type": kind}]
            await mysql_conn.autocommit(False)
            _, departing = await apply_students(cur, people, items, 1, 2027, 1, uid)
            assert departing == [uid]
            assert not await redis.get(f"user_token_revoked_at:{uid}")
            await mysql_conn.rollback()
            await cur.execute("SELECT is_deleted FROM users WHERE uuid=%s", (uid,))
            assert (await cur.fetchone())[0] == 0
            assert await redis.get(f"refresh_token:{uid}:test")
            await apply_students(cur, people, items, 1, 2027, 1, uid)
            await mysql_conn.commit()
            await revoke_committed_sessions(redis, uid)
            await cur.execute("SELECT is_deleted FROM users WHERE uuid=%s", (uid,))
            assert (await cur.fetchone())[0] == 1
            assert await redis.get(f"user_token_revoked_at:{uid}")
            assert await redis.get(f"refresh_token:{uid}:test") is None
    finally:
        await close_pools()
