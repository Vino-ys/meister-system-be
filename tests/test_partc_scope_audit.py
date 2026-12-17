"""거부 감사가 조회 롤백 이후에도 보존되고 감사 장애는 fail-closed인지 재현."""

import pytest
from test_volunteer_plans import PlanConn

from core.authorization import Actor, resolve_teacher_scope
from core.exceptions import AppException, ErrorCode
from services.partc_scope import audit_scope_denials
from services.volunteer_db import plan_transaction

pytestmark = pytest.mark.security


@audit_scope_denials
async def restricted_read(conn, actor):
    async with plan_transaction(conn):
        await resolve_teacher_scope(actor, conn, requested_class=2)


@pytest.mark.parametrize("audit_fails", [False, True])
async def test_denied_class_read_persists_audit_after_rollback(db_state, audit_fails):
    conn = PlanConn(db_state)
    conn.fail_audit = audit_fails
    user = next(u for u in db_state.users if u["id"] == "homeroom21")
    actor = Actor(
        uuid=user["uuid"],
        id=user["id"],
        name="Test",
        role="teacher",
        role_code=1,
        teachers_id=11,
        position="정담임",
        grade=2,
        class_no=1,
    )
    before = len(db_state.system_audit_logs)
    with pytest.raises(AppException) as error:
        await restricted_read(conn, actor)
    if audit_fails:
        assert error.value.error_code == ErrorCode.INTERNAL_SERVER_ERROR
        assert len(db_state.system_audit_logs) == before
    else:
        assert error.value.error_code == ErrorCode.FORBIDDEN_CLASS_ACCESS
        assert len(db_state.system_audit_logs) == before + 1
        assert db_state.system_audit_logs[-1]["action_type"] == "CLASS_SCOPE_VIOLATION"
