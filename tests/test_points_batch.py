"""BE-4a: POST /api/v2/points/batch 계약·권한·원자성·임계 알림 테스트."""

from datetime import date
from decimal import Decimal

import pytest
from pydantic import ValidationError
from test_volunteer_awards import AwardConn, AwardCursor
from test_volunteer_plans import headers
from test_volunteer_records import client as record_client

from schemas.points import PointBatchCreate
from services import points as points_service

client = record_client
pytestmark = pytest.mark.security
BASE = "/api/v2/points/batch"


class PointsCursor(AwardCursor):
    async def execute(self, sql, params=()):
        norm = " ".join(sql.upper().split())
        state = self.conn.state
        self._results, self.rowcount = [], 0
        if "FROM MERIT_RULES" in norm and "RULE_CODE=%S" in norm:
            year_id, code = params
            self._results = [
                {
                    "rule_id": r["rule_id"],
                    "type": r["type"],
                    "default_points": Decimal(str(r["default_points"])),
                    "title": r["title"],
                    "related_area": r.get("related_area"),
                }
                for r in state.merit_rules
                if r["year_id"] == year_id and r["rule_code"] == code and r["is_active"]
            ][:1]
        elif "SELECT TEACHERS_ID FROM TEACHERS WHERE TEACHERS_ID=%S" in norm:
            self._results = [
                {"teachers_id": t["teachers_id"]}
                for t in state.teachers
                if t["teachers_id"] == params[0] and not t.get("is_deleted", False)
            ][:1]
        elif "SELECT GRADE FROM STUDENT_ACADEMIC_RECORDS" in norm:
            sid, yid = params
            self._results = [
                {"grade": ar["grade"]}
                for ar in state.student_academic_records
                if ar["student_id"] == sid and ar["year_id"] == yid
            ][:1]
        elif "INSERT INTO MERITS (" in norm:
            (
                sid,
                tid,
                yid,
                grade,
                rule_id,
                mtype,
                pts,
                reason,
                related_area,
                occurred_at,
            ) = params
            self.lastrowid = max((m["merits_point_id"] for m in state.merits), default=0) + 1
            state.merits.append(
                {
                    "merits_point_id": self.lastrowid,
                    "student_id": sid,
                    "teachers_id": tid,
                    "year_id": yid,
                    "grade": grade,
                    "rule_id": rule_id,
                    "type": mtype,
                    "points": Decimal(str(pts)),
                    "reason": reason,
                    "related_area": related_area,
                    "occurred_at": occurred_at,
                    "is_reflected": True,
                    "is_deleted": False,
                    "version": 1,
                }
            )
            self.rowcount = 1
        elif "FROM MERITS WHERE MERITS_POINT_ID=%S" in norm:
            pid = params[0]
            self._results = [
                m.copy()
                for m in state.merits
                if m["merits_point_id"] == pid and not m.get("is_deleted", False)
            ][:1]
        elif "SELECT TYPE,POINTS,IS_REFLECTED FROM MERITS" in norm:
            sid, yid = params
            self._results = [
                {"type": m["type"], "points": m["points"], "is_reflected": m["is_reflected"]}
                for m in state.merits
                if m["student_id"] == sid and m["year_id"] == yid and not m.get("is_deleted", False)
            ]
        elif "INSERT INTO MERIT_ALERT_THRESHOLDS" in norm:
            self.rowcount = 0
        elif "FROM MERIT_ALERT_THRESHOLDS" in norm:
            yid, net = params
            rows = []
            for th_id, pts in ((1, Decimal(10)), (2, Decimal(20))):
                if pts <= net:
                    rows.append({"threshold_id": th_id, "threshold_points": pts})
            self._results = rows
        elif "SELECT DISTINCT U.UUID FROM TEACHERS T" in norm:
            yid, sid = params
            recs = [
                ar
                for ar in state.student_academic_records
                if ar["year_id"] == yid and ar["student_id"] == sid
            ]
            uuids = set()
            for t in state.teachers:
                if t.get("is_deleted", False):
                    continue
                if any(
                    a["teacher_id"] == t["teachers_id"]
                    and a["year_id"] == yid
                    and a["is_active"]
                    and a["position"] in {"정담임", "부담임"}
                    and any(r["grade"] == a["grade"] and r["class"] == a["class"] for r in recs)
                    for a in state.teacher_yearly_assignments
                ):
                    uuids.add(t["uuid"])
            self._results = [{"uuid": u} for u in sorted(uuids)]
        elif "INSERT INTO NOTIFICATIONS" in norm and "MERIT_THRESHOLD" in norm:
            rec_uuid, target, chk_uuid, chk_target = params
            exists = any(
                n.get("recipient_uuid") == chk_uuid
                and n.get("target_type") == "MERIT_THRESHOLD"
                and n.get("target_id") == chk_target
                for n in state.notifications
            )
            if not exists:
                state.notifications.append(
                    {
                        "notification_id": len(state.notifications) + 1,
                        "recipient_uuid": rec_uuid,
                        "category": "DEMERIT_ALERT",
                        "title": "벌점 단계 안내",
                        "target_type": "MERIT_THRESHOLD",
                        "target_id": target,
                        "is_read": False,
                    }
                )
                self.rowcount = 1
        elif "INSERT INTO MERITS_LOG" in norm:
            pid, modifier_uuid, action_type, old_pts, new_pts, modify_reason = params
            state.merits_log.append(
                {
                    "merits_point_id": pid,
                    "modifier_uuid": modifier_uuid,
                    "action_type": action_type,
                    "old_points": old_pts,
                    "new_points": new_pts,
                    "modify_reason": modify_reason,
                }
            )
            self.rowcount = 1
        else:
            return await super().execute(sql, params)
        self.conn.queries.append(norm)


class PointsConn(AwardConn):
    def __init__(self, state):
        super().__init__(state)
        self._merits_log_snap = None

    def cursor(self, *args, **kwargs):
        return PointsCursor(self)

    async def autocommit(self, enabled: bool) -> None:
        import copy

        if not enabled and self._merits_log_snap is None:
            self._merits_log_snap = copy.deepcopy(self.state.merits_log)
        elif enabled:
            self._merits_log_snap = None
        return await super().autocommit(enabled)

    async def commit(self) -> None:
        self._merits_log_snap = None
        return await super().commit()

    async def rollback(self) -> None:
        if self._merits_log_snap is not None:
            self.state.merits_log = self._merits_log_snap
            self._merits_log_snap = None
        return await super().rollback()


@pytest.fixture
def plan_conn(db_state):
    db_state.merits.clear()
    db_state.merits_log.clear()
    db_state.notifications.clear()
    return PointsConn(db_state)


@pytest.fixture(autouse=True)
def fixed_today(monkeypatch):
    monkeypatch.setattr(points_service, "kst_today", lambda: date(2026, 12, 20))


def payload(**changes):
    return {
        "student_ids": [102, 101],
        "rule_code": "MR-01",
        "reason": "교내 환경정화 참여",
        "occurred_at": "2026-12-14",
        **changes,
    }


def test_point_batch_schema_validation():
    with pytest.raises(ValidationError):
        PointBatchCreate.model_validate(payload(student_ids=[]))
    with pytest.raises(ValidationError):
        PointBatchCreate.model_validate(payload(student_ids=[101, 101]))
    with pytest.raises(ValidationError):
        PointBatchCreate.model_validate(payload(student_ids=list(range(1, 102))))
    with pytest.raises(ValidationError):
        PointBatchCreate.model_validate(payload(points=5))


async def test_batch_create_points_success_and_sorted_order(client, db_state):
    r = await client.post(BASE, headers=headers(db_state, "normal_t"), json=payload())
    assert r.status_code == 201, r.text
    data = r.json()["data"]
    assert data["total_count"] == 2 and data["success_count"] == 2
    assert [item["student_id"] for item in data["items"]] == [101, 102]
    assert all(item["type"] == "MERIT" and item["points"] == 2 for item in data["items"])
    assert len(db_state.merits) == 2
    assert len(db_state.merits_log) == 2
    assert len(db_state.system_audit_logs) == 2


async def test_batch_create_points_rbac_blocks_admin_and_student(client, db_state):
    assert (await client.post(BASE, headers=headers(db_state, "admin01"), json=payload())).status_code == 201
    assert (await client.post(BASE, headers=headers(db_state, "student21"), json=payload())).status_code == 403
    assert len(db_state.merits) == 2
    assert all(m["teachers_id"] is None for m in db_state.merits)


async def test_batch_create_points_validation_errors(client, db_state):
    # duplicate student_ids
    assert (
        await client.post(BASE, headers=headers(db_state, "homeroom21"), json=payload(student_ids=[101, 101]))
    ).status_code in {400, 422}
    # future date
    assert (
        await client.post(BASE, headers=headers(db_state, "homeroom21"), json=payload(occurred_at="2026-12-21"))
    ).status_code == 400
    # missing student -> atomic failure
    assert (
        await client.post(BASE, headers=headers(db_state, "homeroom21"), json=payload(student_ids=[101, 999999]))
    ).status_code == 404
    # unknown rule code -> atomic failure
    assert (
        await client.post(BASE, headers=headers(db_state, "homeroom21"), json=payload(rule_code="NOPE-99"))
    ).status_code == 404
    assert not db_state.merits and not db_state.merits_log and not db_state.system_audit_logs


async def test_batch_create_points_triggers_demerit_threshold_alert(client, db_state):
    db_state.merits.append(
        {
            "merits_point_id": 1,
            "student_id": 101,
            "teachers_id": 11,
            "year_id": 1,
            "grade": 2,
            "rule_id": 2,
            "type": "-",
            "points": Decimal("8.00"),
            "reason": "이전 벌점",
            "related_area": None,
            "occurred_at": date(2026, 12, 10),
            "is_reflected": True,
            "is_deleted": False,
            "version": 1,
        }
    )
    r = await client.post(
        BASE,
        headers=headers(db_state, "homeroom21"),
        json=payload(student_ids=[101, 102], rule_code="DM-05", reason="실습실 안전 위반"),
    )
    assert r.status_code == 201, r.text
    items = {item["student_id"]: item for item in r.json()["data"]["items"]}
    assert items[101]["current_net_demerit"] == 11
    assert items[101]["threshold_alert_triggered"] is True
    assert items[101]["alert_level"] == 10
    assert items[102]["current_net_demerit"] == 3
    assert items[102]["threshold_alert_triggered"] is False
    assert len(db_state.notifications) == 1


async def test_batch_create_points_audit_failure_rolls_back_all(client, db_state, monkeypatch):
    from core.exceptions import AppException, ErrorCode

    original = points_service.log_change
    calls = 0

    async def fail_second(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise AppException(ErrorCode.INTERNAL_SERVER_ERROR)
        return await original(*args, **kwargs)

    monkeypatch.setattr(points_service, "log_change", fail_second)
    r = await client.post(BASE, headers=headers(db_state, "homeroom21"), json=payload())
    assert r.status_code == 500 and calls == 2
    assert not db_state.merits and not db_state.merits_log and not db_state.system_audit_logs


def test_points_batch_route_registered_before_point_id():
    from main import app
    from routers.points import points_router

    paths = list(app.openapi()["paths"].keys())
    assert "/api/v2/points/batch" in paths
    assert "post" in app.openapi()["paths"]["/api/v2/points/batch"]
    assert app.openapi()["paths"]["/api/v2/points/batch"]["post"]["security"]
    route_paths = [r.path for r in points_router.routes if hasattr(r, "path")]
    assert route_paths.index("/points/batch") < route_paths.index("/points/{point_id}")
