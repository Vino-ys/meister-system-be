import logging
from contextlib import asynccontextmanager
from datetime import UTC, date, datetime
from time import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from starlette.requests import Request

from core.exceptions import AppException, ErrorCode
from core.security import consume_download_ticket, create_download_ticket, verify_password
from routers import accounts
from services import (
    account_imports,
    advice_provider,
    anomalies,
    operation_logs,
    partd_dates,
    partd_sessions,
    promotions,
    tasks,
)
from services import accounts as account_service

pytestmark = pytest.mark.security


@pytest.fixture
def actor():
    return SimpleNamespace(
        uuid="admin-test", role="admin", id="test", jti="session", iat=time() - 120, exp=int(time()) + 600
    )


@pytest.mark.parametrize("last", [None, "nan", "bad", "0"])
async def test_stream_idle_check_does_not_refresh_activity(redis_wrapper, actor, monkeypatch, last):
    cfg = SimpleNamespace(ADMIN_ALLOWED_IPS=[], SESSION_IDLE_TIMEOUT_MINUTES=1)
    monkeypatch.setattr(partd_sessions, "get_settings", lambda: cfg)
    key = "session_last_active:session"
    if last is not None:
        await redis_wrapper.setex(key, 300, last)
    assert not await partd_sessions.alive(actor, redis_wrapper, None)
    recent = str(time())
    await redis_wrapper.setex(key, 300, recent)
    assert await partd_sessions.alive(actor, redis_wrapper, None)
    assert await redis_wrapper.get(key) == recent


async def test_stream_rechecks_ip_policy(redis_wrapper, actor, monkeypatch):
    cfg = SimpleNamespace(ADMIN_ALLOWED_IPS=["127.0.0.1/32"], SESSION_IDLE_TIMEOUT_MINUTES=30)
    monkeypatch.setattr(partd_sessions, "get_settings", lambda: cfg)
    request = Request({"type": "http", "client": ("127.0.0.1", 1234), "headers": []})
    assert await partd_sessions.alive(actor, redis_wrapper, request)
    cfg.ADMIN_ALLOWED_IPS = ["192.0.2.1"]
    assert not await partd_sessions.alive(actor, redis_wrapper, request)
    actor.role = "teacher"
    assert await partd_sessions.alive(actor, redis_wrapper, request)


@pytest.mark.parametrize("revoked", [False, True])
async def test_export_requires_original_session_and_one_time_binding(redis_wrapper, actor, revoked):
    path = "exports/report.csv"
    ticket = await create_download_ticket(
        redis_wrapper, actor.uuid, actor.role, path, actor_id=actor.id, reason="STATS_EXPORT"
    )
    await partd_sessions.bind_export_session(redis_wrapper, ticket, actor)
    data = await consume_download_ticket(redis_wrapper, ticket, path)
    assert (data["actor_id"], data["reason"]) == (actor.id, "STATS_EXPORT")
    if revoked:
        await redis_wrapper.setex("user_token_revoked_at:admin-test", 60, str(time()))
    else:
        await partd_sessions.verify_export_session(redis_wrapper, ticket, data, None)
    with pytest.raises(AppException) as error:
        await partd_sessions.verify_export_session(redis_wrapper, ticket, data, None)
    assert error.value.error_code == ErrorCode.INVALID_DOWNLOAD_TICKET


@pytest.mark.parametrize("kind", ["TRANSFER_OUT", "DROP_OUT", "GRADUATE", "LEAVE", "PROMOTE"])
async def test_only_departures_are_queued_for_post_commit_revocation(kind, monkeypatch):
    cur = AsyncMock()
    monkeypatch.setattr(promotions, "save_graduation", AsyncMock())
    item = {
        "student_uid": "a",
        "change_type": kind,
        "next_grade": 2,
        "next_class": 1,
        "next_number": 1,
        "next_department": None,
    }
    _, pending = await promotions.apply_students(
        cur, {"a": {"uuid": "s", "student_id": 1, "record_id": 1}}, [item], 2, 2027, 3, "admin"
    )
    assert pending == (["s"] if kind in {"TRANSFER_OUT", "DROP_OUT"} else [])


@pytest.mark.parametrize(
    "route", ["graduates", "users", "deactivate", "restore", "list_invitations", "revoke_invitation"]
)
async def test_admin_limit_before_database(route, actor, monkeypatch):
    throttle = AsyncMock(side_effect=AppException(ErrorCode.RATE_LIMIT_EXCEEDED))
    monkeypatch.setattr(accounts, "throttle", throttle)
    kwargs = {
        "deactivate": {"user_uuid": None, "body": None},
        "restore": {"user_uuid": None},
        "revoke_invitation": {"code": "test"},
    }
    with pytest.raises(AppException) as error:
        await getattr(accounts, route)(request=None, actor=actor, redis=None, **kwargs.get(route, {}))
    assert error.value.error_code == ErrorCode.RATE_LIMIT_EXCEEDED
    throttle.assert_awaited_once()


async def test_anomaly_query_rejects_incomplete_report(monkeypatch):
    monkeypatch.setattr(anomalies, "MAX_ROWS", 1)
    cur = AsyncMock()
    cur.fetchall.return_value = [{}, {}]
    with pytest.raises(AppException) as error:
        await anomalies.audit(cur, 1, None)
    assert error.value.error_code == ErrorCode.VALIDATION_ERROR
    assert cur.execute.await_args.args[1][-1] == 2


def test_kst_midnight(monkeypatch):
    class Clock:
        @staticmethod
        def now(tz):
            return datetime(2026, 12, 31, 15, tzinfo=UTC).astimezone(tz)

    monkeypatch.setattr(partd_dates, "datetime", Clock)
    assert partd_dates.kst_today() == date(2027, 1, 1)


def test_log_protection_registered_once():
    operation_logs.protect_request_logs()
    operation_logs.protect_request_logs()
    for logger in ("httpx", "uvicorn.access", "meister.middleware"):
        assert sum(isinstance(f, operation_logs.OperationLogFilter) for f in logging.getLogger(logger).filters) == 1


async def test_batch_forwards_request_to_import_audit(monkeypatch, actor, redis_wrapper):
    from contextlib import nullcontext

    from schemas.tasks import ExcelTask
    from services import tasks

    request = Request({"type": "http", "client": ("192.0.2.9", 1234), "headers": []})
    body = ExcelTask(task_type="EXCEL_UPLOAD", payload={"preview_token": "a" * 64})
    confirm = AsyncMock(return_value=SimpleNamespace(applied_count=1))
    monkeypatch.setattr(tasks, "plan_database", lambda: nullcontext("db"))
    monkeypatch.setattr(tasks.volunteer_imports, "confirm", confirm)
    assert await tasks.execute(actor, redis_wrapper, "192.0.2.9", body, None, request=request) == 1
    confirm.assert_awaited_once_with("db", actor, body.payload, redis_wrapper, request=request)


async def test_import_placeholder_is_never_a_password():
    marker = account_imports.INVITE_ONLY_MARKER
    assert not await verify_password(marker, marker)


@pytest.mark.parametrize("role,expected", [(2, ErrorCode.FORBIDDEN), (0, ErrorCode.SERVICE_UNAVAILABLE)])
async def test_admin_protected_and_no_session_revocation_on_rollback(monkeypatch, actor, role, expected):
    cur = AsyncMock()
    cur.fetchone.return_value = {"uuid": "other", "role": role, "expired": False, "is_deleted": False}
    revoke = AsyncMock()

    @asynccontextmanager
    async def failing_transaction(*args):
        yield None, cur
        raise AppException(ErrorCode.SERVICE_UNAVAILABLE)

    monkeypatch.setattr(account_service, "operation", failing_transaction)
    monkeypatch.setattr(account_service, "revoke_committed_sessions", revoke)
    with pytest.raises(AppException) as err:
        await account_service.change_state(actor, None, AsyncMock(), "other", "deactivate")
    assert err.value.error_code == expected
    assert cur.execute.await_count == (1 if role == 2 else 2)
    revoke.assert_not_awaited()


async def test_stale_worker_cannot_use_reassigned_slot(monkeypatch, actor):
    redis = AsyncMock()
    redis.eval.return_value = 0
    execute = AsyncMock()
    cur = AsyncMock()

    @asynccontextmanager
    async def finish(*args):
        assert args[2] == "TASK_FAILED"
        yield None, cur

    monkeypatch.setattr(tasks, "execute", execute)
    monkeypatch.setattr(tasks, "operation", finish)
    await tasks.run(actor, redis, None, None, "old", "slot", request=None)
    execute.assert_not_awaited()
    assert redis.eval.await_args_list[0].args == (tasks.RENEW, 1, "slot", "old", tasks.LEASE_SECONDS)
    redis.eval.assert_awaited_with(tasks.RELEASE, 1, "slot", "old")


async def test_daily_ai_budget_per_user_and_global(monkeypatch, redis_wrapper):
    monkeypatch.setattr(advice_provider, "USER_DAILY_CALLS", 1)
    monkeypatch.setattr(advice_provider, "DAILY_CALLS", 2)
    monkeypatch.setattr(advice_provider, "kst_today", lambda: date(2026, 12, 31))
    reserve = advice_provider.reserve_call
    assert await reserve(redis_wrapper, "openai", "u1")
    assert not await reserve(redis_wrapper, "gemini", "u1")
    assert await reserve(redis_wrapper, "gemini", "u2")
    assert not await reserve(redis_wrapper, "openai", "u3")
    monkeypatch.setattr(advice_provider, "kst_today", lambda: date(2027, 1, 1))
    assert await reserve(redis_wrapper, "openai", "u1")


async def test_ai_breaker_shared_across_users(monkeypatch, redis_wrapper):
    cfg = SimpleNamespace(AI_PROVIDER="openai", AI_MODEL="test", OPENAI_API_KEY="test", AI_TIMEOUT_SECONDS=1)
    monkeypatch.setattr(advice_provider, "get_settings", lambda: cfg)
    monkeypatch.setattr(advice_provider, "FAILURES_PER_MINUTE", 2)
    request = AsyncMock(side_effect=TimeoutError)
    monkeypatch.setattr(advice_provider, "safe_http_request", request)
    for uid in ("a", "b", "c"):
        result = await advice_provider.advise({"reply": "내부"}, "reply", "상담", {}, redis=redis_wrapper, uid=uid)
        assert result["fallback_used"] and result["reply"] == "내부"
    assert request.await_count == 2
    assert await redis_wrapper.get("ai:open:openai")
    assert not await redis_wrapper.get("ai:open:gemini")


async def test_account_redis_failure_is_reported_after_commit(monkeypatch, actor):
    committed = False
    cur = AsyncMock()
    cur.fetchone.return_value = {"uuid": "other", "role": 0, "expired": False, "is_deleted": False}

    @asynccontextmanager
    async def transaction(*args):
        nonlocal committed
        yield None, cur
        committed = True

    async def fail(redis, uid):
        assert committed and uid == "other"
        raise AppException(ErrorCode.SERVICE_UNAVAILABLE)

    monkeypatch.setattr(account_service, "operation", transaction)
    monkeypatch.setattr(partd_sessions, "revoke_all_user_tokens", fail)
    with pytest.raises(AppException) as err:
        await account_service.change_state(actor, None, AsyncMock(), "other", "deactivate")
    assert committed and err.value.status_code == 503
