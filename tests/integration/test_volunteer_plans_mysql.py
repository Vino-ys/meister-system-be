"""고립된 MySQL에서 Part C JOIN/버전 충돌/감사 로그 롤백 검증.

PARTC_MYSQL_CONFIG에는 테스트 전용 DB 접속 JSON 파일 경로를 지정합니다.
기존 DB를 사용하지 않으며 DB 이름이 partc_test인 경우에만 실행합니다.
"""

import asyncio
import io
import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import uuid4

import asyncmy
import pytest
from asyncmy.cursors import DictCursor
from fastapi import UploadFile
from redis.asyncio import Redis

from core.authorization import Actor, authenticate_bearer_token
from core.circuit_breaker import CircuitBreaker, StrictRedisWrapper
from core.config import get_settings
from core.exceptions import AppException, ErrorCode
from core.pagination import PaginationParams
from core.security import create_access_token
from schemas.volunteer_plans import PlanCreate, PlanReview, PlanUpdate
from services import volunteer_plans as service


@pytest.mark.integration
@pytest.mark.security
async def test_mysql_plan_lifecycle_scope_concurrency_and_audit_rollback(redis_wrapper, monkeypatch, tmp_path):
    filename = os.environ.get("PARTC_MYSQL_CONFIG")
    if not filename:
        pytest.skip("PARTC_MYSQL_CONFIG is required for isolated MySQL tests")
    cfg = json.loads(Path(filename).read_text())
    if cfg.get("db") != "partc_test" or cfg.get("host") != "127.0.0.1":
        pytest.fail("Only isolated loopback partc_test databases are supported")

    @asynccontextmanager
    async def database():
        conn = await asyncmy.connect(**cfg, autocommit=True)
        try:
            async with conn.cursor() as cur:
                await cur.execute("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED")
                await cur.execute("SET time_zone = '+00:00'")
            yield conn
        finally:
            conn.close()

    first = await asyncmy.connect(**cfg, autocommit=True)
    second = await asyncmy.connect(**cfg, autocommit=True)
    uuids = [str(uuid4()) for _ in range(3)]
    students = []
    year_id = teacher_id = None
    try:
        async with first.cursor(cursor=DictCursor) as cur:
            await cur.execute("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED")
            await cur.execute("SET time_zone = '+00:00'")
            await cur.execute("INSERT INTO academic_years (year, status, is_activated) VALUES (2026, 'ACTIVE', TRUE)")
            year_id = cur.lastrowid
            for uid, role in zip(uuids, [0, 0, 1]):
                await cur.execute(
                    "INSERT INTO users (uuid, id, password, role, must_change_password) VALUES (%s, %s, %s, %s, FALSE)",
                    (uid, uid, "unused-test-password-hash", role),
                )
            for uid, class_no in zip(uuids[:2], [1, 2]):
                await cur.execute(
                    "INSERT INTO students (uuid, student_uid, admission_year, name, email) VALUES (%s, %s, 2025, %s, %s)",
                    (uid, uid[:20], "Test Student", uid + "@example.invalid"),
                )
                students.append(cur.lastrowid)
                await cur.execute(
                    """INSERT INTO student_academic_records (student_id, year_id, grade, `class`, number)
                       VALUES (%s, %s, 2, %s, 1)""",
                    (students[-1], year_id, class_no),
                )
            await cur.execute(
                "INSERT INTO teachers (uuid, name, position, grade, `class`, email) VALUES (%s, %s, %s, 2, 1, %s)",
                (uuids[2], "Test Teacher", "정담임", uuids[2] + "@example.invalid"),
            )
            teacher_id = cur.lastrowid
            await cur.execute(
                """INSERT INTO teacher_yearly_assignments (teacher_id, year_id, position, grade, `class`)
                   VALUES (%s, %s, '정담임', 2, 1)""",
                (teacher_id, year_id),
            )
        async with second.cursor() as cur:
            await cur.execute("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED")
            await cur.execute("SET time_zone = '+00:00'")
        student = Actor(
            uuid=uuids[0],
            id=uuids[0],
            name="Test Student",
            role="student",
            role_code=0,
            student_id=students[0],
            year_id=year_id,
        )
        other = student.model_copy(update={"uuid": uuids[1], "id": uuids[1], "student_id": students[1]})
        teacher = Actor(
            uuid=uuids[2],
            id=uuids[2],
            name="Test Teacher",
            role="teacher",
            role_code=1,
            teachers_id=teacher_id,
            position="정담임",
            grade=2,
            class_no=1,
            year_id=year_id,
        )
        payload = PlanCreate(
            title="Test Plan",
            location_type="OUTSCHOOL",
            category="GENERAL",
            organization="Test Org",
            start_date="2026-12-14",
            end_date="2026-12-14",
            estimated_hours="2",
            plan_content="Test Plan",
        )
        plan = await service.create_plan(database, student, payload, redis_wrapper)
        other_plan = await service.create_plan(database, other, payload, redis_wrapper)
        listing = await service.list_plans(first, teacher, PaginationParams(), student_id=None, status=None, year=2026)
        assert listing.total == 1 and [p.plan_id for p in listing.items] == [plan.plan_id]
        with pytest.raises(AppException) as denied:
            await service.get_plan(first, teacher, other_plan.plan_id)
        assert denied.value.error_code == ErrorCode.NOT_FOUND
        with pytest.raises(AppException) as idor:
            await service.get_plan(first, other, plan.plan_id)
        assert idor.value.error_code == ErrorCode.NOT_FOUND

        # 두 커넥션이 같은 version으로 수정: 하나만 성공하고 나머지는 409여야 합니다.
        results = await asyncio.gather(
            service.mutate_plan(first, student, plan.plan_id, version=1, update=PlanUpdate(version=1, title="First")),
            service.mutate_plan(second, student, plan.plan_id, version=1, update=PlanUpdate(version=1, title="Second")),
            return_exceptions=True,
        )
        conflicts = [r for r in results if isinstance(r, AppException)]
        assert len(conflicts) == 1 and conflicts[0].error_code == ErrorCode.OPTIMISTIC_LOCK_CONFLICT
        current = await service.get_plan(first, student, plan.plan_id)
        assert current.version == 2

        # MySQL이 감사 INSERT를 실제 거부해도 계획서 갱신은 롤백되어야 합니다.
        async with first.cursor() as cur:
            await cur.execute(
                """CREATE TRIGGER partc_audit_failure BEFORE INSERT ON system_audit_logs FOR EACH ROW
                   BEGIN IF @partc_fail_audit = 1 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'test audit failure';
                   END IF; END"""
            )
            await cur.execute("SET @partc_fail_audit = 1")
        with pytest.raises(AppException):
            await service.mutate_plan(
                first, student, plan.plan_id, version=2, update=PlanUpdate(version=2, title="Must rollback")
            )
        async with first.cursor() as cur:
            await cur.execute("SET @partc_fail_audit = 0")
            await cur.execute("SELECT @@autocommit")
            assert (await cur.fetchone())[0] == 1
        after = await service.get_plan(first, student, plan.plan_id)
        assert after.version == 2 and after.title == current.title
        approved = await service.mutate_plan(
            first, teacher, plan.plan_id, version=2, review=PlanReview(version=2, status="APPROVED")
        )
        assert approved.status == "APPROVED" and approved.version == 3
        cancelled = await service.mutate_plan(first, other, other_plan.plan_id, version=1, delete=True)
        assert cancelled.deleted and cancelled.version == 2

        # 100개 목록도 SQL 수가 일정하며, 소프트 삭제 대상은 SQL에서 제외합니다.
        async with first.cursor() as cur:
            await cur.executemany(
                """INSERT INTO volunteer_plans (student_id,year_id,title,location_type,category,organization,
                   start_date,end_date,estimated_hours,plan_content)
                   VALUES (%s,%s,'Bulk','OUTSCHOOL','GENERAL','Org','2026-12-14','2026-12-14',2,'Plan')""",
                [(students[0], year_id)] * 100,
            )
            await cur.execute("UPDATE students SET is_deleted = TRUE WHERE student_id = %s", (students[1],))
        counted = CountingConnection(first)
        many = await service.list_plans(
            counted, teacher, PaginationParams(size=100), student_id=None, status=None, year=2026
        )
        assert many.total == 101 and len(many.items) == 100
        assert counted.queries == 4
        hidden = await service.list_plans(first, other, PaginationParams(), student_id=None, status=None, year=2026)
        assert hidden.total == 0
        async with first.cursor() as cur:
            await cur.execute("UPDATE students SET is_deleted = FALSE WHERE student_id = %s", (students[1],))
            await cur.execute(
                "UPDATE academic_years SET status='GRACE_PERIOD',is_activated=FALSE WHERE year_id=%s", (year_id,)
            )
            await cur.execute(
                "UPDATE teachers SET position='일반교사',grade=NULL,`class`=NULL WHERE teachers_id=%s", (teacher_id,)
            )
        transition_teacher = await authenticate_bearer_token(
            token=create_access_token(uuids[2]),
            conn=first,
            redis=redis_wrapper,
        )
        assert transition_teacher.position == "일반교사"
        assert (
            await service.list_plans(
                first, transition_teacher, PaginationParams(), student_id=None, status=None, year=None
            )
        ).total == 101
        await assert_grace_access_with_new_active(
            first, teacher, many.items[1].plan_id, teacher_id, year_id, students[0], redis_wrapper
        )
        await assert_review_revocation(first, second, teacher, many.items[0].plan_id, teacher_id, monkeypatch)
        redis_file = os.environ.get("PARTC_REDIS_CONFIG")
        if redis_file:
            await assert_upload_lifetime(first, cfg, student, payload, year_id, redis_file, monkeypatch, tmp_path)
    finally:
        # 같은 격리 DB에서 반복 실행해도 이전 fixture가 목록/연도 제약에 섞이지 않게 합니다.
        try:
            async with database() as cleanup, cleanup.cursor() as cur:
                await cur.execute("DROP TRIGGER IF EXISTS partc_audit_failure")
                for sid in students:
                    await cur.execute("DELETE FROM volunteer_records WHERE student_id=%s", (sid,))
                    await cur.execute("DELETE FROM volunteer_plans WHERE student_id=%s", (sid,))
                    await cur.execute("DELETE FROM student_academic_records WHERE student_id=%s", (sid,))
                    await cur.execute("DELETE FROM students WHERE student_id=%s", (sid,))
                if teacher_id is not None:
                    await cur.execute("DELETE FROM teacher_yearly_assignments WHERE teacher_id=%s", (teacher_id,))
                    await cur.execute("DELETE FROM teachers WHERE teachers_id=%s", (teacher_id,))
                for uid in uuids:
                    await cur.execute("DELETE FROM notifications WHERE recipient_uuid=%s", (uid,))
                    await cur.execute("DELETE FROM users WHERE uuid=%s", (uid,))
                if year_id is not None:
                    await cur.execute("DELETE FROM academic_years WHERE year_id=%s", (year_id,))
        finally:
            first.close()
            second.close()


class CountingCursor:
    def __init__(self, owner, cursor):
        self.owner, self.cursor = owner, cursor

    async def __aenter__(self):
        await self.cursor.__aenter__()
        return self

    async def __aexit__(self, *args):
        return await self.cursor.__aexit__(*args)

    async def execute(self, *args):
        self.owner.queries += 1
        return await self.cursor.execute(*args)

    def __getattr__(self, key):
        return getattr(self.cursor, key)


class CountingConnection:
    def __init__(self, conn):
        self.conn, self.queries = conn, 0

    def cursor(self, **kwargs):
        return CountingCursor(self, self.conn.cursor(**kwargs))

    def __getattr__(self, key):
        return getattr(self.conn, key)


async def assert_review_revocation(first, second, teacher, plan_id, teacher_id, monkeypatch):
    entered, resume = asyncio.Event(), asyncio.Event()
    original = service.lock_mutation_scope

    async def paused(*args, **kwargs):
        entered.set()
        await asyncio.wait_for(resume.wait(), 3)
        return await original(*args, **kwargs)

    monkeypatch.setattr(service, "lock_mutation_scope", paused)
    task = asyncio.create_task(
        service.mutate_plan(second, teacher, plan_id, version=1, review=PlanReview(version=1, status="APPROVED"))
    )
    try:
        await asyncio.wait_for(entered.wait(), 3)
        async with first.cursor() as cur:
            await cur.execute(
                "UPDATE teacher_yearly_assignments SET is_active=FALSE WHERE teacher_id=%s", (teacher_id,)
            )
        resume.set()
        with pytest.raises(AppException) as denied:
            await asyncio.wait_for(task, 3)
        assert denied.value.error_code == ErrorCode.NOT_FOUND
        async with first.cursor(cursor=DictCursor) as cur:
            await cur.execute("SELECT status,version FROM volunteer_plans WHERE plan_id=%s", (plan_id,))
            assert await cur.fetchone() == {"status": "SUBMITTED", "version": 1}
    finally:
        resume.set()
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        monkeypatch.setattr(service, "lock_mutation_scope", original)
        async with first.cursor() as cur:
            await cur.execute("UPDATE teacher_yearly_assignments SET is_active=TRUE WHERE teacher_id=%s", (teacher_id,))


async def assert_upload_lifetime(first, cfg, student, payload, year_id, redis_file, monkeypatch, tmp_path):
    redis_cfg = json.loads(Path(redis_file).read_text())
    assert redis_cfg["host"] == "127.0.0.1"
    raw = Redis(**redis_cfg)
    redis = StrictRedisWrapper(raw, breaker=CircuitBreaker("partc-real"), timeout_seconds=2)
    pool = await asyncmy.create_pool(
        **cfg,
        minsize=1,
        maxsize=1,
        autocommit=True,
        init_command="SET SESSION transaction_isolation='READ-COMMITTED',time_zone='+00:00'",
    )
    settings = get_settings()
    monkeypatch.setattr(settings, "UPLOAD_ROOT", str(tmp_path))
    monkeypatch.setattr(settings, "UPLOAD_DIR", str(tmp_path))
    original = service.save_plan_attachment

    @asynccontextmanager
    async def database():
        async with pool.acquire() as conn:
            yield conn

    try:
        for case in ("year_changed", "session_revoked"):
            async with first.cursor() as cur:
                await cur.execute(
                    "UPDATE academic_years SET status='ACTIVE',is_activated=TRUE WHERE year_id=%s", (year_id,)
                )
            fresh = await authenticate_bearer_token(token=create_access_token(student.uuid), conn=first, redis=redis)
            entered, resume = asyncio.Event(), asyncio.Event()

            async def paused(*args, start=entered, release=resume):
                assert pool.freesize == 1  # maxsize=1도 파일/Redis I/O 중 대여할 수 있어야 합니다.
                start.set()
                await asyncio.wait_for(release.wait(), 3)
                return await original(*args)

            monkeypatch.setattr(service, "save_plan_attachment", paused)
            file = UploadFile(io.BytesIO(b"safe plan"), filename="plan.txt")
            task = asyncio.create_task(
                service.create_plan(database, fresh, payload.model_copy(update={"file": file}), redis)
            )
            try:
                await asyncio.wait_for(entered.wait(), 3)
                # 같은 1개짜리 풀의 커넥션을 실제로 획득할 수 있습니다.
                async with asyncio.timeout(1):
                    async with pool.acquire() as free, free.cursor() as cur:
                        await cur.execute("SELECT 1")
                        assert (await cur.fetchone())[0] == 1
                if case == "year_changed":

                    async def change_year():
                        async with first.cursor() as cur:
                            await cur.execute(
                                "UPDATE academic_years SET status='GRACE_PERIOD' WHERE year_id=%s", (year_id,)
                            )

                    await asyncio.wait_for(change_year(), 1)  # Part B FOR UPDATE가 파일 I/O에 막히지 않습니다.
                else:
                    await raw.set("blacklist:" + fresh.jti, "1", ex=60)
                resume.set()
                with pytest.raises(AppException) as blocked:
                    await asyncio.wait_for(task, 5)
                expected = ErrorCode.INACTIVE_YEAR if case == "year_changed" else ErrorCode.UNAUTHORIZED
                assert blocked.value.error_code == expected
                assert not [p for p in tmp_path.rglob("*") if p.is_file()]
                assert int(await raw.get("quota:upload:bytes:" + fresh.uuid) or 0) == 0
            finally:
                resume.set()
                if not task.done():
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
                await file.close()
    finally:
        monkeypatch.setattr(service, "save_plan_attachment", original)
        pool.close()
        await pool.wait_closed()
        await raw.aclose()


async def assert_grace_access_with_new_active(conn, teacher, plan_id, teacher_id, old_year, student_id, redis):
    from services import volunteer_records as records

    new_year = None
    record_id = None
    try:
        async with conn.cursor() as cur:
            await cur.execute("SELECT @@session.time_zone")
            assert (await cur.fetchone())[0] == "+00:00"
            await cur.execute("INSERT INTO academic_years (year,status,is_activated) VALUES (2027,'ACTIVE',TRUE)")
            new_year = cur.lastrowid
            await cur.execute(
                """INSERT INTO teacher_yearly_assignments (teacher_id,year_id,position,grade,`class`)
                   VALUES (%s,%s,'일반교사',NULL,NULL)""",
                (teacher_id, new_year),
            )
            await cur.execute(
                """INSERT INTO volunteer_records
                   (student_id,year_id,semester,title,location_type,category,organization,activity_date,applied_hours)
                   VALUES (%s,%s,2,'Test Record','OUTSCHOOL','GENERAL','Test Org','2026-12-14',1)""",
                (student_id, old_year),
            )
            record_id = cur.lastrowid
        fresh = await authenticate_bearer_token(token=create_access_token(teacher.uuid), conn=conn, redis=redis)
        assert fresh.position == "일반교사" and fresh.year_id == new_year
        assert (await service.get_plan(conn, fresh, plan_id)).plan_id == plan_id
        assert (await records.get_record(conn, fresh, record_id)).volunteer_id == record_id
        reviewed = await service.mutate_plan(
            conn, fresh, plan_id, version=1, review=PlanReview(version=1, status="APPROVED")
        )
        assert reviewed.status == "APPROVED" and reviewed.version == 2
    finally:
        async with conn.cursor() as cur:
            if record_id is not None:
                await cur.execute("DELETE FROM volunteer_records WHERE volunteer_id=%s", (record_id,))
            if new_year is not None:
                await cur.execute("DELETE FROM teacher_yearly_assignments WHERE year_id=%s", (new_year,))
                await cur.execute("DELETE FROM academic_years WHERE year_id=%s", (new_year,))
