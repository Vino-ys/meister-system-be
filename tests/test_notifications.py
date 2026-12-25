"""알림은 관리자도 수신자 UUID 범위를 벗어나지 못합니다."""

from datetime import datetime

import pytest
from test_volunteer_awards import AwardConn, AwardCursor
from test_volunteer_plans import headers
from test_volunteer_records import client as record_client
from test_volunteer_records import submit

client = record_client
pytestmark = pytest.mark.security
BASE = "/api/v2/notifications"


class NotificationCursor(AwardCursor):
    async def execute(self, sql, params=()):
        norm = " ".join(sql.upper().split())
        notes = self.conn.state.notifications
        self._results, self.rowcount = [], 0
        if norm.startswith("WITH VISIBLE AS"):
            uuid, _, unread, category, _, nid, _, _, size, offset = params
            visible = [
                n
                for n in notes
                if n["recipient_uuid"] == uuid
                and (not unread or not n["is_read"])
                and (category is None or n["category"] == category)
                and (nid is None or n["notification_id"] == nid)
            ]
            page = sorted(visible, key=lambda n: -n["notification_id"])[offset : offset + size]
            self._results = [
                {**{key: val for key, val in n.items() if key != "recipient_uuid"}, "total": len(visible)} for n in page
            ] or [{"total": len(visible), "notification_id": None}]
        elif "FROM NOTIFICATIONS WHERE RECIPIENT_UUID" in norm:
            rows = [n.copy() for n in notes if n["recipient_uuid"] == params[0]]
            if len(params) == 1 and "IS_READ = FALSE" in norm:
                rows = [n for n in rows if not n["is_read"]]
            if len(params) > 1:
                rows = [
                    n
                    for n in rows
                    if (not params[1] or not n["is_read"]) and (params[2] is None or n["category"] == params[2])
                ]
            if "COUNT(*)" in norm:
                self._results = [{"cnt" if "AS CNT" in norm else "total": len(rows)}]
            else:
                self._results = sorted(rows, key=lambda n: -n["notification_id"])[params[5] : params[5] + params[4]]
        elif "FROM NOTIFICATIONS WHERE NOTIFICATION_ID" in norm:
            self._results = [
                n.copy() for n in notes if n["notification_id"] == params[0] and n["recipient_uuid"] == params[1]
            ]
        elif norm.startswith("UPDATE NOTIFICATIONS"):
            if "JOIN USERS" in norm:
                rows = [n for n in notes if n["recipient_uuid"] == params[0] and not n["is_read"]]
            else:
                rows = [n for n in notes if n["notification_id"] == params[0] and n["recipient_uuid"] == params[1]]
            for n in rows:
                n.update(is_read=True, read_at=n.get("read_at") or datetime(2026, 12, 17))
            self.rowcount = len(rows)
        else:
            return await super().execute(sql, params)
        if "COUNT(*)" not in norm:
            for row in self._results:
                row.pop("recipient_uuid", None)  # SELECT의 허용 컬럼만 반환하는 DictCursor 모사
        self.conn.queries.append(norm)


class NotificationConn(AwardConn):
    def cursor(self, *args, **kwargs):
        return NotificationCursor(self)


@pytest.fixture
def plan_conn(db_state):
    db_state.notifications.clear()
    users = {u["id"]: u["uuid"] for u in db_state.users}
    for i, login in enumerate(["student21", "student21", "student22", "admin01"], start=1):
        db_state.notifications.append(
            {
                "notification_id": i,
                "recipient_uuid": users[login],
                "category": "SYSTEM",
                "title": "테스트 알림",
                "message": "확인해 주세요",
                "target_type": None,
                "target_id": None,
                "is_read": False,
                "created_at": datetime(2026, 12, 17),
                "read_at": None,
            }
        )
    return NotificationConn(db_state)


async def test_list_unread_and_mark_are_recipient_scoped(client, db_state):
    s = headers(db_state)
    r = await client.get(BASE + "?recipient_uuid=foreign", headers=s)
    assert r.status_code == 200 and r.json()["data"]["total"] == 2, r.text
    assert "recipient_uuid" not in r.json()["data"]["items"][0]
    assert (await client.get(BASE + "/unread-count", headers=s)).json()["data"]["unread_count"] == 2
    assert (await client.patch(BASE + "/1/read", headers=s)).status_code == 200
    assert (await client.patch(BASE + "/1/read", headers=s)).status_code == 200
    assert (await client.get(BASE + "?unread_only=true", headers=s)).json()["data"]["total"] == 1
    assert (await client.patch(BASE + "/read-all", headers=s)).json()["data"]["updated_count"] == 1
    assert (await client.get(BASE + "/unread-count", headers=s)).json()["data"]["unread_count"] == 0
    assert not next(n for n in db_state.notifications if n["notification_id"] == 3)["is_read"]


@pytest.mark.parametrize("login", ["student21", "admin01"])
async def test_other_recipient_is_hidden_even_from_admin(client, db_state, login):
    foreign = await client.patch(BASE + "/3/read", headers=headers(db_state, login))
    missing = await client.patch(BASE + "/999999/read", headers=headers(db_state, login))
    assert foreign.status_code == missing.status_code == 404 and foreign.json() == missing.json()


async def test_mark_audit_failure_rolls_back_read_state(client, db_state, plan_conn):
    plan_conn.fail_audit = True
    r = await client.patch(BASE + "/read-all", headers=headers(db_state))
    assert r.status_code == 500
    assert all(not n["is_read"] for n in db_state.notifications)


async def test_review_notification_can_be_listed_and_consumed(client, db_state):
    rid = (await submit(client, db_state)).json()["data"]["volunteer_id"]
    r = await client.patch(
        f"/api/v2/volunteer/records/{rid}/review",
        headers=headers(db_state, "homeroom21"),
        json={"status": "APPROVED", "approved_hours": 1, "version": 1},
    )
    assert r.status_code == 200, r.text
    r = await client.get(BASE + "?category=VOLUNTEER", headers=headers(db_state))
    assert r.status_code == 200 and r.json()["data"]["total"] == 1, r.text
    note = r.json()["data"]["items"][0]
    assert note["target_id"] == str(rid)
    assert (await client.patch(f"{BASE}/{note['notification_id']}/read", headers=headers(db_state))).status_code == 200
