"""격리 MySQL 8.0 + Redis 7: 실제 합산 잠금/SQL/감사 롤백/버전 충돌 검증."""

import asyncio
import io
import json
import os
from contextlib import asynccontextmanager
from datetime import date, timedelta
from pathlib import Path
from uuid import uuid4

import asyncmy
import pytest
from fastapi import UploadFile
from redis.asyncio import Redis

from core.authorization import Actor
from core.circuit_breaker import CircuitBreaker, StrictRedisWrapper
from core.config import get_settings
from core.exceptions import AppException, ErrorCode
from core.pagination import PaginationParams
from schemas.volunteer_records import RecordCreate, RecordUpdate
from services import volunteer_records as service


@pytest.mark.integration
@pytest.mark.security
async def test_mysql_records_budget_race_scope_version_and_audit(monkeypatch, tmp_path):
    mysql_file, redis_file = os.environ.get("PARTC_MYSQL_CONFIG"), os.environ.get("PARTC_REDIS_CONFIG")
    if not mysql_file or not redis_file:
        pytest.skip("Isolated PARTC_MYSQL_CONFIG and PARTC_REDIS_CONFIG are required")
    cfg, redis_cfg = json.loads(Path(mysql_file).read_text()), json.loads(Path(redis_file).read_text())
    if cfg.get("db") != "partc_test" or cfg.get("host") != "127.0.0.1" or redis_cfg.get("host") != "127.0.0.1":
        pytest.fail("Only isolated loopback partc_test databases are supported")
    monkeypatch.setattr(get_settings(), "UPLOAD_ROOT", str(tmp_path))
    monkeypatch.setattr(get_settings(), "UPLOAD_DIR", str(tmp_path))
    raw = Redis(**redis_cfg)
    redis = StrictRedisWrapper(raw, breaker=CircuitBreaker("record-integration"), timeout_seconds=2)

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

    files = []
    uuids = [str(uuid4()) for _ in range(3)]
    async with database() as first, database() as second:
        # 데이터가 없는 격리 DB에서도, 기존 계획서 통합 테스트 다음에도 실행 가능합니다.
        async with first.cursor() as cur:
            await cur.execute("UPDATE academic_years SET status='CLOSED', is_activated=FALSE")
            await cur.execute(
                "INSERT INTO academic_years (year,status,is_activated) VALUES (2031,'ACTIVE',TRUE) ON DUPLICATE KEY UPDATE year_id=LAST_INSERT_ID(year_id),status='ACTIVE',is_activated=TRUE"
            )
            year_id = cur.lastrowid
            for uid, role in zip(uuids, [0, 0, 1]):
                await cur.execute(
                    "INSERT INTO users (uuid,id,password,role,must_change_password) VALUES (%s,%s,%s,%s,FALSE)",
                    (uid, uid, "unused-test-password-hash", role),
                )
            students = []
            for uid, class_no in zip(uuids[:2], [1, 2]):
                await cur.execute(
                    "INSERT INTO students (uuid,student_uid,admission_year,name,email) VALUES (%s,%s,2030,%s,%s)",
                    (uid, uid[:20], "Test Student", uid + "@example.invalid"),
                )
                students.append(cur.lastrowid)
                await cur.execute(
                    "INSERT INTO student_academic_records (student_id,year_id,grade,`class`,number) VALUES (%s,%s,2,%s,1)",
                    (students[-1], year_id, class_no),
                )
            await cur.execute(
                "INSERT INTO teachers (uuid,name,email,position,grade,`class`) VALUES (%s,%s,%s,'정담임',2,1)",
                (uuids[2], "Test Teacher", uuids[2] + "@example.invalid"),
            )
            teacher_id = cur.lastrowid
            await cur.execute(
                "INSERT INTO teacher_yearly_assignments (teacher_id,year_id,position,grade,`class`) VALUES (%s,%s,'정담임',2,1)",
                (teacher_id, year_id),
            )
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

        def payload(**changes):
            file = UploadFile(io.BytesIO(b"safe confirmation"), filename="confirmation.txt")
            files.append(file)
            return RecordCreate(
                title="Test record",
                location_type="OUTSCHOOL",
                category="GENERAL",
                organization="Test Org",
                activity_date=date(2031, 3, 3),
                applied_hours="1.5",
                activity_content="Test",
                confirmation_number="test-confirmation",
                file=file,
                **changes,
            )

        try:
            # 동시 사전 검사 통과 후에도 학생 독점 잠금으로 합산을 직렬화합니다.
            created = await asyncio.wait_for(
                asyncio.gather(
                    service.create_record(database, student, payload(), redis),
                    service.create_record(database, student, payload(), redis),
                    return_exceptions=True,
                ),
                15,
            )
            accepted = [r for r in created if not isinstance(r, BaseException)]
            rejected = [r for r in created if isinstance(r, AppException)]
            assert len(accepted) == len(rejected) == 1, created
            assert rejected[0].error_code == ErrorCode.VOLUNTEER_DAILY_LIMIT_EXCEEDED
            record = accepted[0]
            assert len([p for p in tmp_path.rglob("*") if p.is_file()]) == 1
            assert int(await raw.get("quota:upload:bytes:" + student.uuid)) == len(b"safe confirmation")
            foreign = await service.create_record(database, other, payload(), redis)
            with pytest.raises(AppException) as denied:
                await service.get_record(first, teacher, foreign.volunteer_id)
            assert denied.value.error_code == ErrorCode.NOT_FOUND
            listing = await service.list_records(first, teacher, PaginationParams(), student_id=students[0])
            assert listing.total == 1 and listing.items[0].volunteer_id == record.volunteer_id
            versions = await asyncio.wait_for(
                asyncio.gather(
                    service.mutate_record(
                        first, student, record.volunteer_id, version=1, update=RecordUpdate(version=1, title="First")
                    ),
                    service.mutate_record(
                        second, student, record.volunteer_id, version=1, update=RecordUpdate(version=1, title="Second")
                    ),
                    return_exceptions=True,
                ),
                10,
            )
            conflicts = [r for r in versions if isinstance(r, AppException)]
            assert len(conflicts) == 1 and conflicts[0].error_code == ErrorCode.OPTIMISTIC_LOCK_CONFLICT, versions
            current = await service.get_record(first, student, record.volunteer_id)
            assert current.version == 2
            async with first.cursor() as cur:
                await cur.execute("""CREATE TRIGGER partc_record_audit_failure BEFORE INSERT ON system_audit_logs
                    FOR EACH ROW BEGIN IF @partc_record_fail = 1 THEN
                    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='test audit failure'; END IF; END""")
                await cur.execute("SET @partc_record_fail=1")
            with pytest.raises(AppException):
                await service.mutate_record(
                    first,
                    student,
                    record.volunteer_id,
                    version=2,
                    update=RecordUpdate(version=2, title="Must roll back"),
                )
            async with first.cursor() as cur:
                await cur.execute("SET @partc_record_fail=0")
            assert first.get_autocommit()
            assert (await service.get_record(first, student, record.volunteer_id)).version == 2
            # 실제 학기 집계 SQL과 징계 제외 조건을 검증합니다.
            async with first.cursor() as cur:
                await cur.executemany(
                    """INSERT INTO volunteer_records
                    (student_id,year_id,semester,title,location_type,category,assistant_type,organization,
                     activity_date,applied_hours,approved_hours,status)
                    VALUES (%s,%s,1,'Assistant','INSCHOOL','ASSISTANT','LIBRARY','School',%s,2,2,'APPROVED')""",
                    [(students[0], year_id, date(2031, 3, 4) + timedelta(days=i)) for i in range(10)],
                )
            assistant_file = UploadFile(io.BytesIO(b"safe confirmation"), filename="assistant.txt")
            files.append(assistant_file)
            assistant = RecordCreate(
                title="Assistant",
                location_type="INSCHOOL",
                category="ASSISTANT",
                assistant_type="LIBRARY",
                organization="School",
                activity_date="2031-03-31",
                applied_hours="1",
                activity_content="Test",
                confirmation_number="test-confirmation",
                file=assistant_file,
            )
            with pytest.raises(AppException) as cap:
                await service.create_record(database, student, assistant, redis)
            assert cap.value.error_code == ErrorCode.VOLUNTEER_ASSISTANT_SEMESTER_LIMIT_EXCEEDED
            async with first.cursor() as cur:
                await cur.execute("UPDATE students SET is_deleted=TRUE WHERE student_id=%s", (students[1],))
            assert (await service.list_records(first, teacher, PaginationParams(), student_id=students[0])).total == 11
            deleted = await service.mutate_record(first, student, record.volunteer_id, version=2, delete=True)
            assert deleted.version == 3
            await assert_awards_flow(database, first, student, other, teacher, redis, files, year_id)
        finally:
            for file in files:
                await file.close()
            async with first.cursor() as cur:
                await cur.execute("DROP TRIGGER IF EXISTS partc_record_audit_failure")
    await raw.aclose()


async def assert_awards_flow(database, conn, student, other, teacher, redis, files, year_id):
    from decimal import Decimal

    from schemas.volunteer_actions import PenaltyCreate, RecordBatchGrant, RecordReview
    from services import volunteer_awards as awards
    from services.calculator import calculate_cumulative_certification

    upload = UploadFile(io.BytesIO(b"safe confirmation"), filename="review.txt")
    files.append(upload)
    payload = RecordCreate(
        title="Test approval",
        location_type="OUTSCHOOL",
        category="GENERAL",
        organization="Test Org",
        activity_date="2031-04-01",
        applied_hours=Decimal(8),
        is_holiday=True,
        activity_content="Test activity",
        confirmation_number="test-confirmation",
        file=upload,
    )
    pending = await service.create_record(database, student, payload, redis)
    with pytest.raises(AppException) as unverified:
        await awards.review_record(
            conn, teacher, pending.volunteer_id, RecordReview(status="APPROVED", version=1, approved_hours=Decimal(8))
        )
    assert unverified.value.error_code == ErrorCode.VOLUNTEER_DAILY_LIMIT_EXCEEDED
    async with conn.cursor() as cur:
        await cur.execute("SET @partc_record_fail=1")
    with pytest.raises(AppException):
        await awards.review_record(
            conn,
            teacher,
            pending.volunteer_id,
            RecordReview(status="APPROVED", version=1, approved_hours=Decimal(8), verified_is_holiday=True),
        )
    async with conn.cursor() as cur:
        await cur.execute("SET @partc_record_fail=0")
        await cur.execute(
            "SELECT COUNT(*) FROM notifications WHERE target_type='VOLUNTEER_RECORD' AND target_id=%s",
            (str(pending.volunteer_id),),
        )
        assert (await cur.fetchone())[0] == 0
    assert (await service.get_record(conn, student, pending.volunteer_id)).status == "SUBMITTED"
    approved = await awards.review_record(
        conn,
        teacher,
        pending.volunteer_id,
        RecordReview(status="APPROVED", version=1, approved_hours=Decimal(8), verified_is_holiday=True),
    )
    assert approved.student_cumulative_hours == Decimal(28)
    async with conn.cursor() as cur:
        await cur.execute("UPDATE students SET is_deleted=FALSE WHERE student_id=%s", (other.student_id,))
    from services import notifications

    own_notes = await notifications.list_notifications(conn, student, PaginationParams(), category="VOLUNTEER")
    assert own_notes.total == 1 and own_notes.items[0].target_id == str(pending.volunteer_id)
    assert (await notifications.list_notifications(conn, other, PaginationParams())).total == 0
    with pytest.raises(AppException) as other_recipient:
        await notifications.mark_notification(conn, other, own_notes.items[0].notification_id)
    assert other_recipient.value.error_code == ErrorCode.NOT_FOUND
    assert (await notifications.mark_notification(conn, student, own_notes.items[0].notification_id)).is_read
    batch = RecordBatchGrant(
        student_ids=[student.student_id, other.student_id],
        title="Test grant",
        category="GENERAL",
        organization="School",
        activity_date="2031-04-02",
        approved_hours=Decimal(1),
        activity_content="Test",
    )
    granted = await awards.grant_records(conn, teacher, batch.student_ids, batch)
    assert len(granted) == 2 and all(r.status == "APPROVED" for r in granted)
    penalty = await awards.register_disciplinary(
        conn,
        teacher,
        PenaltyCreate(
            student_id=student.student_id,
            volunteer_hours=Decimal(5),
            activity_date="2031-04-01",
            reason="Test disciplinary completion",
        ),
    )
    assert penalty.is_disciplinary and not penalty.is_counted_as_volunteer
    assert (await notifications.mark_all(conn, student)).updated_count == 2
    assert (await notifications.list_notifications(conn, other, PaginationParams(), unread_only=True)).total == 1
    total = calculate_cumulative_certification(
        [], [], [], [approved.model_dump(exclude={"student_cumulative_hours"}), penalty.model_dump()]
    )
    assert Decimal(str(total["cumulativeVolunteerHours"])) == Decimal(8)
    async with conn.cursor() as cur:
        await cur.execute("UPDATE academic_years SET status='CLOSED',is_activated=FALSE WHERE year_id=%s", (year_id,))
    try:
        assert (await service.get_record(conn, teacher, pending.volunteer_id)).volunteer_id == pending.volunteer_id
        assert (await service.list_records(conn, teacher, PaginationParams(), year=2031)).total > 0
        with pytest.raises(AppException) as closed:
            await awards.review_record(
                conn,
                teacher,
                pending.volunteer_id,
                RecordReview(status="APPROVED", version=2, approved_hours=Decimal(8), verified_is_holiday=True),
            )
        assert closed.value.error_code == ErrorCode.INACTIVE_YEAR
    finally:
        async with conn.cursor() as cur:
            await cur.execute(
                "UPDATE academic_years SET status='ACTIVE',is_activated=TRUE WHERE year_id=%s", (year_id,)
            )
