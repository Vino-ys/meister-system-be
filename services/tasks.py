import asyncio
from contextlib import asynccontextmanager
from uuid import uuid4

from asyncmy.cursors import DictCursor
from asyncmy.errors import MySQLError

from core.authorization import authenticate_bearer_token
from core.exceptions import AppException, ErrorCode
from core.storage import find_and_clean_orphan_files
from schemas.common import now_kst_iso
from schemas.tasks import ExcelTask, NeisTask, PromotionTask, ScoreTask, StorageTask
from schemas.volunteer_imports import ImportConfirm
from services import neis, promotions, school_stats, volunteer_imports
from services.account_imports import import_accounts
from services.accounts import as_kst
from services.operations import operation
from services.volunteer_db import plan_database

RELEASE = """if redis.call('get',KEYS[1]) == ARGV[1] then return redis.call('del',KEYS[1]) end return 0"""
LEASE_SECONDS = 60
RENEW = """if redis.call('get',KEYS[1]) == ARGV[1] then return redis.call('expire',KEYS[1],ARGV[2]) end return 0"""


async def _renew(redis, slot, task_id):
    while True:
        await asyncio.sleep(LEASE_SECONDS // 3)
        if not await redis.eval(RENEW, 1, slot, task_id, LEASE_SECONDS):
            raise AppException(ErrorCode.SERVICE_UNAVAILABLE)


class _StorageReferences:
    """Release the autocommit connection after core reads paths, before it walks the disk."""

    @asynccontextmanager
    async def cursor(self):
        async with plan_database() as conn, conn.cursor() as cur:
            yield cur


def authorize_task(actor, body):
    if actor.role == "admin":
        return
    if actor.role == "teacher" and isinstance(body, ExcelTask) and isinstance(body.payload, ImportConfirm):
        return
    raise AppException(ErrorCode.FORBIDDEN)


async def reserve(redis, task_id):
    for i in range(4):
        key = f"batch:slot:{i}"
        if await redis.set(key, task_id, nx=True, ex=LEASE_SECONDS):
            return key
    raise AppException(ErrorCode.SERVICE_UNAVAILABLE, "처리 중인 작업이 많습니다. 잠시 후 다시 시도하세요.")


async def enqueue(actor, redis, ip, body, background, *, request):
    authorize_task(actor, body)
    task_id = str(uuid4())
    slot = await reserve(redis, task_id)
    try:
        async with operation(actor, ip, "TASK_CREATE", "BATCH", task_id, {"type": body.task_type}) as (_, cur):
            await cur.execute(
                "INSERT INTO batch_tasks(task_id,task_type,created_by_uuid) VALUES(%s,%s,%s)",
                (task_id, body.task_type, actor.uuid),
            )
        background.add_task(run, actor, redis, ip, body, task_id, slot, request=request)
    except BaseException:
        await redis.eval(RELEASE, 1, slot, task_id)
        raise
    return {"task_id": task_id, "task_type": body.task_type, "status": "QUEUED", "created_at": now_kst_iso()}


async def execute(actor, redis, ip, body, progress, *, request):
    payload = body.payload
    if isinstance(body, ExcelTask):
        if isinstance(payload, ImportConfirm):
            async with plan_database() as conn:
                return (await volunteer_imports.confirm(conn, actor, payload, redis, request=request)).applied_count
        result = await import_accounts(
            actor,
            ip,
            neis.decode_xlsx(payload.file_base64),
            payload.target_year,
            progress=progress,
            redis=redis,
            request=request,
        )
        return result["created_count"]
    if isinstance(body, NeisTask):
        return (await neis.sync_students(actor, ip, payload, progress, redis=redis, request=request))["synced_count"]
    if isinstance(body, ScoreTask):
        return (await school_stats.recalculate(actor, ip, payload, progress))["recalculated_count"]
    if isinstance(body, PromotionTask):
        async with plan_database() as conn:
            result = await promotions.confirm(conn, actor, payload, ip, redis=redis)
        return result.promoted_count + result.graduated_count
    if isinstance(body, StorageTask):
        age = payload.grace_period_hours * 3600 if payload.grace_period_hours else payload.max_age_seconds
        async with operation(actor, ip, "STORAGE_GC", "STORAGE", details=payload.model_dump()):
            pass  # Commit authorization and audit before filesystem operations.
        result = await find_and_clean_orphan_files(_StorageReferences(), max_age_seconds=age, dry_run=payload.dry_run)
        return result["scanned"]
    raise AppException(ErrorCode.VALIDATION_ERROR)


async def run(actor, redis, ip, body, task_id, slot, *, request):
    async def progress(done, total):
        await redis.setex(f"batch:progress:{task_id}", 660, f"{done}:{total}")

    failed = True
    count = 0
    claimed = False
    try:
        async with asyncio.timeout(600), asyncio.TaskGroup() as workers:
            if not await redis.eval(RENEW, 1, slot, task_id, LEASE_SECONDS):
                raise AppException(ErrorCode.SERVICE_UNAVAILABLE)
            heartbeat = workers.create_task(_renew(redis, slot, task_id))
            async with operation(actor, ip, "TASK_START", "BATCH", task_id) as (conn, cur):
                current = await authenticate_bearer_token(token=actor.token, conn=conn, redis=redis, request=request)
                authorize_task(current, body)
                await cur.execute(
                    """UPDATE batch_tasks SET status='PROCESSING' WHERE task_id=%s
                    AND created_by_uuid=%s AND status='PENDING'""",
                    (task_id, current.uuid),
                )
                if cur.rowcount != 1:
                    raise AppException(ErrorCode.CONFLICT)
            claimed = True
            count = await execute(current, redis, ip, body, progress, request=request)
            heartbeat.cancel()
        failed = False
    except* (AppException, MySQLError, TimeoutError, OSError, ValueError):
        # Never publish exception text, uploaded data or credentials in job status.
        failed = True
    finally:
        try:
            async with operation(actor, ip, "TASK_FAILED" if failed else "TASK_SUCCESS", "BATCH", task_id) as (_, cur):
                await cur.execute(
                    """UPDATE batch_tasks SET status=%s,total_rows=%s,processed_rows=%s,
                    success_count=%s,error_count=%s,completed_at=NOW() WHERE task_id=%s AND created_by_uuid=%s AND status=%s""",
                    (
                        "FAILED" if failed else "SUCCESS",
                        count,
                        count,
                        count,
                        int(failed),
                        task_id,
                        actor.uuid,
                        "PROCESSING" if claimed else "PENDING",
                    ),
                )
        finally:
            await redis.eval(RELEASE, 1, slot, task_id)


async def status(actor, redis, task_id):
    try:
        async with plan_database() as conn, conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                """SELECT task_id,task_type,status,total_rows total_items,processed_rows processed_items,
                error_count,created_by_uuid,created_at<NOW()-INTERVAL 12 MINUTE stale,
                (SELECT MIN(created_at) FROM system_audit_logs WHERE action_type='TASK_START'
                AND target_type='BATCH' AND target_id=%s) started_at
                FROM batch_tasks t WHERE t.task_id=%s
                  AND EXISTS(SELECT 1 FROM users u WHERE u.uuid=%s AND u.role=%s
                    AND u.is_deleted=FALSE AND u.must_change_password=FALSE)""",
                (task_id, task_id, actor.uuid, actor.role_code),
            )
            row = await cur.fetchone()
    except MySQLError as exc:
        raise AppException(ErrorCode.SERVICE_UNAVAILABLE) from exc
    if not row:
        raise AppException(ErrorCode.NOT_FOUND)
    if row.pop("created_by_uuid") != actor.uuid and actor.role != "admin":
        raise AppException(ErrorCode.FORBIDDEN)
    if row.pop("stale") and row["status"] in ("PENDING", "PROCESSING"):
        row.update(status="FAILED", error_count=1)
    if row["status"] == "PROCESSING":
        progress = await redis.get(f"batch:progress:{row['task_id']}")
        if progress:
            row["processed_items"], row["total_items"] = map(int, progress.split(":"))
    row["started_at"] = as_kst(row["started_at"])
    row["progress_pct"] = (
        100 if row["status"] == "SUCCESS" else round(row["processed_items"] * 100 / max(1, row["total_items"]), 1)
    )
    row["status"] = {"PENDING": "QUEUED", "SUCCESS": "COMPLETED"}.get(row["status"], row["status"])
    return row
