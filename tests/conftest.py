"""
tests/conftest.py - Part A & Frozen Core 결정론적 테스트 픽스처.
- Lua 스크립트(RTR, 다운로드 티켓, Rate Limit, OTP 시도, 일회용 토큰)를 정확히 모사하는 인메모리 Raw Redis 더블
- MySQL `autocommit(False)` / `commit()` / `rollback()` 원자적 트랜잭션을 재현하는 인메모리 DB 더블
"""

from __future__ import annotations

import copy
import fnmatch
import hmac
import json
import os
import time
from datetime import UTC, datetime, timedelta
from typing import Any, Self

import pytest

os.environ.setdefault("TESTING", "1")
os.environ.setdefault("ENVIRONMENT", "development")

from core.circuit_breaker import CircuitBreaker, StrictRedisWrapper
from core.security import hash_password_sync


class InMemoryRawRedis:
    """StrictRedisWrapper 하부에서 동작하는 인메모리 + Lua 시뮬레이션 Raw Redis."""

    def __init__(self) -> None:
        self._store: dict[str, tuple[str, float | None]] = {}
        self._sets: dict[str, tuple[set[str], float | None]] = {}
        self.fail_with: BaseException | None = None

    def _purge_if_expired(self, key: str) -> None:
        if key in self._store:
            _, exp = self._store[key]
            if exp is not None and time.time() >= exp:
                del self._store[key]
        if key in self._sets:
            _, exp = self._sets[key]
            if exp is not None and time.time() >= exp:
                del self._sets[key]

    def _maybe_fail(self) -> None:
        if self.fail_with is not None:
            raise self.fail_with

    async def get(self, key: str) -> str | None:
        self._maybe_fail()
        self._purge_if_expired(key)
        item = self._store.get(key)
        return item[0] if item else None

    async def mget(self, *keys: str) -> list[str | None]:
        self._maybe_fail()
        out: list[str | None] = []
        for k in keys:
            self._purge_if_expired(k)
            item = self._store.get(k)
            out.append(item[0] if item else None)
        return out

    async def set(
        self,
        key: str,
        value: Any,
        nx: bool = False,
        ex: int | None = None,
        px: int | None = None,
    ) -> bool:
        self._maybe_fail()
        self._purge_if_expired(key)
        if nx and key in self._store:
            return False
        exp: float | None = None
        if ex is not None:
            exp = time.time() + float(ex)
        elif px is not None:
            exp = time.time() + float(px) / 1000.0
        self._store[key] = (str(value), exp)
        return True

    async def setex(self, key: str, time_sec: int, value: Any) -> bool:
        self._maybe_fail()
        self._store[key] = (str(value), time.time() + float(time_sec))
        return True

    async def delete(self, *keys: str) -> int:
        self._maybe_fail()
        cnt = 0
        for k in keys:
            if k in self._store:
                del self._store[k]
                cnt += 1
            if k in self._sets:
                del self._sets[k]
                cnt += 1
        return cnt

    async def ttl(self, key: str) -> int:
        self._maybe_fail()
        self._purge_if_expired(key)
        if key not in self._store:
            return -2
        _, exp = self._store[key]
        if exp is None:
            return -1
        return max(0, int(exp - time.time()))

    async def incr(self, key: str) -> int:
        self._maybe_fail()
        self._purge_if_expired(key)
        cur_val, exp = self._store.get(key, ("0", None))
        new_val = int(cur_val) + 1
        self._store[key] = (str(new_val), exp)
        return new_val

    async def expire(self, key: str, time_sec: int) -> bool:
        self._maybe_fail()
        self._purge_if_expired(key)
        if key in self._store:
            val, _ = self._store[key]
            self._store[key] = (val, time.time() + float(time_sec))
            return True
        if key in self._sets:
            members, _ = self._sets[key]
            self._sets[key] = (members, time.time() + float(time_sec))
            return True
        return False

    async def sadd(self, key: str, *values: Any) -> int:
        self._maybe_fail()
        self._purge_if_expired(key)
        members, exp = self._sets.get(key, (set(), None))
        before = len(members)
        for v in values:
            members.add(str(v))
        self._sets[key] = (members, exp)
        return len(members) - before

    async def srem(self, key: str, *values: Any) -> int:
        self._maybe_fail()
        self._purge_if_expired(key)
        if key not in self._sets:
            return 0
        members, exp = self._sets[key]
        removed = 0
        for v in values:
            s = str(v)
            if s in members:
                members.remove(s)
                removed += 1
        self._sets[key] = (members, exp)
        return removed

    async def smembers(self, key: str) -> set[str]:
        self._maybe_fail()
        self._purge_if_expired(key)
        item = self._sets.get(key)
        return set(item[0]) if item else set()

    async def ping(self) -> bool:
        self._maybe_fail()
        return True

    async def getdel(self, key: str) -> str | None:
        self._maybe_fail()
        self._purge_if_expired(key)
        item = self._store.pop(key, None)
        return item[0] if item else None

    async def scan_iter(self, match: str | None = "*", count: int | None = None) -> Any:
        self._maybe_fail()
        pattern = match or "*"
        for k in list(self._store.keys()):
            self._purge_if_expired(k)
        for k in list(self._store.keys()):
            if fnmatch.fnmatch(k, pattern):
                yield k

    async def eval(self, script: str, numkeys: int, *keys_and_args: Any) -> Any:
        self._maybe_fail()
        keys = list(keys_and_args[:numkeys])
        args = [str(a) for a in keys_and_args[numkeys:]]

        # 1) RTR refresh token consume script
        if "refresh_token_used" in script or ("REUSED" in script and "REVOKED" in script):
            refresh_key, revoked_key, used_key = keys[0], keys[1], keys[2]
            now_ts, rev_ttl, iat_arg, used_ttl = args[0], int(args[1]), args[2], int(args[3])
            revoked_raw = await self.get(revoked_key)
            if revoked_raw is not None and iat_arg and float(iat_arg) <= float(revoked_raw):
                await self.delete(refresh_key)
                return "REVOKED"
            if await self.get(used_key):
                await self.setex(revoked_key, rev_ttl, now_ts)
                await self.delete(refresh_key)
                return "REUSED"
            val = await self.get(refresh_key)
            if not val:
                return "MISSING"
            await self.delete(refresh_key)
            await self.setex(used_key, used_ttl, "1")
            return "OK"

        # 2) Single-use download ticket consume script
        if "PATH_MISMATCH" in script:
            t_key = keys[0]
            req_path = args[0]
            raw = await self.get(t_key)
            if not raw:
                return None
            await self.delete(t_key)
            try:
                data = json.loads(raw)
            except (json.JSONDecodeError, TypeError, ValueError):
                return "INVALID"
            if not isinstance(data, dict):
                return "INVALID"
            expected = str(data.get("file_path") or "").replace("\\", "/").lstrip("/")
            expected = expected.removeprefix("uploads/")
            if expected == req_path:
                return raw
            return "PATH_MISMATCH"

        # 2b) Atomic upload byte quota script
        if "INCRBY" in script and "TTL" in script:
            q_key = keys[0]
            inc_val, lim_val, ttl_sec = int(args[0]), int(args[1]), int(args[2])
            self._purge_if_expired(q_key)
            cur_raw, exp = self._store.get(q_key, ("0", None))
            cur_val = int(cur_raw)
            if cur_val + inc_val > lim_val:
                return -1
            nxt_val = cur_val + inc_val
            if exp is None:
                exp = time.time() + float(ttl_sec)
            self._store[q_key] = (str(nxt_val), exp)
            return nxt_val

        # 3) OTP attempt tracker script (atomic compare + DEL inside Lua)
        if "MAX_ATTEMPTS" in script:
            otp_key, attempts_key = keys[0], keys[1]
            max_attempts = int(args[0])
            submitted = args[1] if len(args) > 1 else ""
            otp = await self.get(otp_key)
            if not otp:
                return ["MISSING", 0]
            otp_clean = otp.strip()
            attempts = await self.incr(attempts_key)
            otp_ttl = await self.ttl(otp_key)
            if otp_ttl > 0 and (attempts == 1 or await self.ttl(attempts_key) < 0):
                await self.expire(attempts_key, otp_ttl)
            if attempts > max_attempts:
                await self.delete(otp_key, attempts_key)
                return ["MAX_ATTEMPTS", attempts]
            if otp_clean and hmac.compare_digest(otp_clean.encode("utf-8"), submitted.encode("utf-8")):
                await self.delete(otp_key, attempts_key)
                return ["MATCH", attempts]
            if attempts >= max_attempts:
                await self.delete(otp_key, attempts_key)
                return ["MAX_ATTEMPTS", attempts]
            return ["MISMATCH", attempts]

        # 4) Rate limit script
        if "INCR" in script and "EXPIRE" in script:
            rl_key = keys[0]
            win_sec = int(args[0])
            cur = await self.incr(rl_key)
            if cur == 1 or await self.ttl(rl_key) < 0:
                await self.expire(rl_key, win_sec)
            return cur

        # 5) Generic GET+DEL once script
        if "GET" in script and "DEL" in script:
            return await self.getdel(keys[0])

        raise NotImplementedError("Unsupported Lua script in InMemoryRawRedis")


class InMemoryDBState:
    """MySQL 8.0 데이터베이스 스키마 상태를 모사하는 인메모리 저장소."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        now = datetime.now(UTC)
        self.academic_years: list[dict[str, Any]] = [
            {"year_id": 1, "year": 2026, "is_activated": True, "status": "ACTIVE"},
            {"year_id": 2, "year": 2025, "is_activated": False, "status": "CLOSED"},
        ]
        self.users: list[dict[str, Any]] = [
            {
                "uuid": "00000000-0000-0000-0000-000000000001",
                "id": "admin01",
                "password": hash_password_sync("AdminPass123!"),
                "email": "admin01@bssm.hs.kr",
                "role": 2,
                "must_change_password": False,
                "password_changed_at": None,
                "password_reset_by": None,
                "last_login_at": None,
                "is_deleted": False,
            },
            {
                "uuid": "11111111-1111-1111-1111-111111111111",
                "id": "homeroom21",
                "password": hash_password_sync("TeacherPass123!"),
                "email": "homeroom21@bssm.hs.kr",
                "role": 1,
                "must_change_password": False,
                "password_changed_at": None,
                "password_reset_by": None,
                "last_login_at": None,
                "is_deleted": False,
            },
            {
                "uuid": "22222222-2222-2222-2222-222222222222",
                "id": "normal_t",
                "password": hash_password_sync("TeacherPass123!"),
                "email": "normal_t@bssm.hs.kr",
                "role": 1,
                "must_change_password": False,
                "password_changed_at": None,
                "password_reset_by": None,
                "last_login_at": None,
                "is_deleted": False,
            },
            {
                "uuid": "33333333-3333-3333-3333-333333333333",
                "id": "student21",
                "password": hash_password_sync("StudentPass123!"),
                "email": "student21@bssm.hs.kr",
                "role": 0,
                "must_change_password": False,
                "password_changed_at": None,
                "password_reset_by": None,
                "last_login_at": None,
                "is_deleted": False,
            },
            {
                "uuid": "44444444-4444-4444-4444-444444444444",
                "id": "student22",
                "password": hash_password_sync("StudentPass123!"),
                "email": "student22@bssm.hs.kr",
                "role": 0,
                "must_change_password": False,
                "password_changed_at": None,
                "password_reset_by": None,
                "last_login_at": None,
                "is_deleted": False,
            },
            {
                "uuid": "55555555-5555-5555-5555-555555555555",
                "id": "deleted_t",
                "password": hash_password_sync("TeacherPass123!"),
                "email": "deleted_t@bssm.hs.kr",
                "role": 1,
                "must_change_password": False,
                "password_changed_at": None,
                "password_reset_by": None,
                "last_login_at": None,
                "is_deleted": True,
            },
        ]
        self.teachers: list[dict[str, Any]] = [
            {
                "teachers_id": 1,
                "uuid": "00000000-0000-0000-0000-000000000001",
                "name": "관리자",
                "position": "일반교사",
                "grade": None,
                "class": None,
                "email": "admin01@bssm.hs.kr",
                "is_deleted": False,
            },
            {
                "teachers_id": 11,
                "uuid": "11111111-1111-1111-1111-111111111111",
                "name": "김담임",
                "position": "정담임",
                "grade": 2,
                "class": 1,
                "email": "homeroom21@bssm.hs.kr",
                "is_deleted": False,
            },
            {
                "teachers_id": 12,
                "uuid": "22222222-2222-2222-2222-222222222222",
                "name": "이일반",
                "position": "일반교사",
                "grade": None,
                "class": None,
                "email": "normal_t@bssm.hs.kr",
                "is_deleted": False,
            },
            {
                "teachers_id": 13,
                "uuid": "55555555-5555-5555-5555-555555555555",
                "name": "박퇴직",
                "position": "일반교사",
                "grade": None,
                "class": None,
                "email": "deleted_t@bssm.hs.kr",
                "is_deleted": True,
            },
        ]
        self.teacher_yearly_assignments: list[dict[str, Any]] = [
            {
                "assignment_id": 1,
                "teacher_id": 11,
                "year_id": 1,
                "position": "정담임",
                "grade": 2,
                "class": 1,
                "is_active": True,
            }
        ]
        self.teacher_delegated_permissions: list[dict[str, Any]] = [
            {
                "delegation_id": 1,
                "teacher_id": 11,
                "permission_code": "BATCH_CONFIRM",
                "granted_by_uuid": "00000000-0000-0000-0000-000000000001",
            }
        ]
        self.students: list[dict[str, Any]] = [
            {
                "student_id": 101,
                "uuid": "33333333-3333-3333-3333-333333333333",
                "student_uid": "20250201",
                "admission_year": 2025,
                "name": "홍길동",
                "email": "student21@bssm.hs.kr",
                "enrollment_status": "ENROLLED",
                "retention_until": None,
                "is_deleted": False,
            },
            {
                "student_id": 102,
                "uuid": "44444444-4444-4444-4444-444444444444",
                "student_uid": "20250202",
                "admission_year": 2025,
                "name": "김타반",
                "email": "student22@bssm.hs.kr",
                "enrollment_status": "ENROLLED",
                "retention_until": None,
                "is_deleted": False,
            },
        ]
        self.student_academic_records: list[dict[str, Any]] = [
            {"record_id": 1, "student_id": 101, "year_id": 1, "grade": 2, "class": 1, "number": 5, "record_status": "ACTIVE"},
            {"record_id": 2, "student_id": 102, "year_id": 1, "grade": 2, "class": 2, "number": 3, "record_status": "ACTIVE"},
        ]
        self.invitations: list[dict[str, Any]] = [
            {
                "invitation_id": 1,
                "code": "STU-07EA-VALID1",
                "role": 0,
                "target_year": 2026,
                "max_uses": 1,
                "used_count": 0,
                "is_used": False,
                "expires_at": now + timedelta(days=7),
                "revoked_at": None,
            },
            {
                "invitation_id": 2,
                "code": "STU-07EA-EXPIRE",
                "role": 0,
                "target_year": 2026,
                "max_uses": 1,
                "used_count": 0,
                "is_used": False,
                "expires_at": now - timedelta(days=1),
                "revoked_at": None,
            },
        ]
        self.submissions: list[dict[str, Any]] = []
        self.submissions_logs: list[dict[str, Any]] = []
        self.volunteer_plans: list[dict[str, Any]] = []
        self.volunteer_records: list[dict[str, Any]] = []
        self.merit_rules: list[dict[str, Any]] = [
            {
                "rule_id": 1,
                "year_id": 1,
                "rule_code": "MR-01",
                "type": "MERIT",
                "title": "교내 환경정화 우수",
                "default_points": 2.0,
                "is_active": True,
                "display_order": 1,
            },
            {
                "rule_id": 2,
                "year_id": 1,
                "rule_code": "DM-05",
                "type": "DEMERIT",
                "title": "실습실 안전수칙 위반",
                "default_points": -3.0,
                "is_active": True,
                "display_order": 2,
            },
        ]
        self.merits: list[dict[str, Any]] = []
        self.merits_log: list[dict[str, Any]] = []
        self.notifications: list[dict[str, Any]] = [
            {"notification_id": 1, "recipient_uuid": "33333333-3333-3333-3333-333333333333", "is_read": False},
            {"notification_id": 2, "recipient_uuid": "33333333-3333-3333-3333-333333333333", "is_read": True},
        ]
        self.system_audit_logs: list[dict[str, Any]] = []
        self.user_policy_consents: list[dict[str, Any]] = []
        self.certification_awards: list[dict[str, Any]] = []
        self.fail_on_academic_record_insert: bool = False

    def snapshot(self) -> dict[str, Any]:
        return copy.deepcopy(
            {
                "users": self.users,
                "user_policy_consents": self.user_policy_consents,
                "teachers": self.teachers,
                "students": self.students,
                "student_academic_records": self.student_academic_records,
                "invitations": self.invitations,
                "submissions": self.submissions,
                "volunteer_plans": self.volunteer_plans,
                "volunteer_records": self.volunteer_records,
                "merits": self.merits,
                "notifications": self.notifications,
            }
        )

    def restore(self, snap: dict[str, Any]) -> None:
        for k, v in snap.items():
            setattr(self, k, v)


class FakeCursor:
    def __init__(self, conn: FakeConn) -> None:
        self.conn = conn
        self._results: list[dict[str, Any]] = []
        self.rowcount: int = 0
        self.lastrowid: int = 0

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *args: object) -> None:
        return None

    async def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        db = self.conn.state
        norm = " ".join(sql.split())
        norm_upper = norm.upper()
        self.rowcount = 0
        self._results = []

        if "FROM VOLUNTEER_CRITERIA" in norm_upper:
            return

        # notifications unread count (contains EXISTS subqueries referencing teachers/assignments, so match first)
        if (
            "FROM NOTIFICATIONS WHERE RECIPIENT_UUID = %S AND IS_READ = FALSE" in norm_upper
            or "FROM NOTIFICATIONS N WHERE N.RECIPIENT_UUID = %S AND N.IS_READ = FALSE" in norm_upper
        ):
            u_uuid = params[0]
            today_str = str(params[1])[:10] if len(params) > 1 else datetime.now(UTC).strftime("%Y-%m-%d")
            teacher_row = next(
                (t for t in db.teachers if t.get("uuid") == u_uuid and not t.get("is_deleted")),
                None,
            )
            has_demerit_perm = bool(
                teacher_row
                and any(
                    dp["teacher_id"] == teacher_row["teachers_id"]
                    and dp["permission_code"] == "DEMERIT_ALERT_RECEIVER"
                    for dp in db.teacher_delegated_permissions
                )
            )
            cnt = 0
            for n in db.notifications:
                if n.get("recipient_uuid") != u_uuid or n.get("is_read"):
                    continue
                if n.get("category") != "DEMERIT_ALERT":
                    cnt += 1
                    continue
                if n.get("target_type") != "MERIT_THRESHOLD" or not teacher_row:
                    continue
                parts = str(n.get("target_id") or "").split(":")
                if len(parts) != 3 or not all(p.isdigit() for p in parts):
                    continue
                sid_n, yid_n = int(parts[0]), int(parts[1])
                stu_row = next(
                    (
                        s
                        for s in db.students
                        if s["student_id"] == sid_n
                        and not s.get("is_deleted")
                        and (not s.get("retention_until") or str(s["retention_until"])[:10] >= today_str)
                    ),
                    None,
                )
                if not stu_row:
                    continue
                sar_row = next(
                    (
                        r
                        for r in db.student_academic_records
                        if r["student_id"] == sid_n and r["year_id"] == yid_n
                    ),
                    None,
                )
                if not sar_row:
                    continue
                is_homeroom = any(
                    a["teacher_id"] == teacher_row["teachers_id"]
                    and a.get("is_active")
                    and a["year_id"] == yid_n
                    and a.get("position") in ("정담임", "부담임")
                    and a.get("grade") == sar_row.get("grade")
                    and a.get("class") == sar_row.get("class")
                    for a in db.teacher_yearly_assignments
                )
                if is_homeroom or has_demerit_perm:
                    cnt += 1
            self._results = [{"cnt": cnt}]
            return

        # system_audit_logs INSERT
        if "INSERT INTO SYSTEM_AUDIT_LOGS" in norm_upper:
            next_id = len(db.system_audit_logs) + 1
            db.system_audit_logs.append(
                {
                    "log_id": next_id,
                    "actor_uuid": params[0],
                    "actor_id": params[1],
                    "actor_name": params[2],
                    "actor_role": params[3],
                    "action_type": params[4],
                    "target_type": params[5],
                    "target_id": params[6],
                    "target_name": params[7],
                    "ip_address": params[8],
                    "details": params[9],
                    "created_at": params[10] if len(params) > 10 else datetime.now(UTC).isoformat(),
                }
            )
            self.rowcount = 1
            return

        # users queries
        if "FROM USERS WHERE (ID = %S OR EMAIL = %S)" in norm_upper:
            ident = params[0]
            self._results = [dict(u) for u in db.users if u["id"] == ident or (u.get("email") or "").lower() == str(ident).lower()][:1]
            return

        if "FROM USERS WHERE ROLE = 2 AND IS_DELETED = FALSE" in norm_upper:
            self._results = [{"uuid": u["uuid"]} for u in db.users if u["role"] == 2 and not u["is_deleted"]][:1]
            return

        if "SELECT UUID, ID, EMAIL, ROLE, MUST_CHANGE_PASSWORD, IS_DELETED FROM USERS WHERE UUID = %S" in norm_upper:
            u_uuid = params[0]
            self._results = [dict(u) for u in db.users if u["uuid"] == u_uuid and not u["is_deleted"]][:1]
            return

        if "SELECT UUID, ID, ROLE, IS_DELETED FROM USERS WHERE UUID = %S" in norm_upper:
            u_uuid = params[0]
            self._results = [dict(u) for u in db.users if u["uuid"] == u_uuid and not u["is_deleted"]][:1]
            return

        if "SELECT UUID, ID, EMAIL, ROLE FROM USERS WHERE UUID = %S AND IS_DELETED = FALSE" in norm_upper:
            u_uuid = params[0]
            self._results = [
                {"uuid": u["uuid"], "id": u["id"], "email": u.get("email"), "role": u["role"]}
                for u in db.users
                if u["uuid"] == u_uuid and not u["is_deleted"]
            ][:1]
            return

        if "SELECT UUID, ID, EMAIL FROM USERS WHERE UUID = %S AND IS_DELETED = FALSE" in norm_upper:
            u_uuid = params[0]
            self._results = [
                {"uuid": u["uuid"], "id": u["id"], "email": u.get("email")}
                for u in db.users
                if u["uuid"] == u_uuid and not u["is_deleted"]
            ][:1]
            return

        if "SELECT UUID, ID, ROLE FROM USERS WHERE UUID = %S AND IS_DELETED = FALSE" in norm_upper:
            u_uuid = params[0]
            self._results = [
                {"uuid": u["uuid"], "id": u["id"], "role": u["role"]}
                for u in db.users
                if u["uuid"] == u_uuid and not u["is_deleted"]
            ][:1]
            return

        if "SELECT UUID, ID FROM USERS WHERE UUID = %S AND IS_DELETED = FALSE" in norm_upper:
            u_uuid = params[0]
            self._results = [{"uuid": u["uuid"], "id": u["id"]} for u in db.users if u["uuid"] == u_uuid and not u["is_deleted"]][:1]
            return

        if "SELECT PASSWORD FROM USERS WHERE UUID = %S" in norm_upper:
            u_uuid = params[0]
            self._results = [{"password": u["password"]} for u in db.users if u["uuid"] == u_uuid and not u["is_deleted"]][:1]
            return

        if "SELECT UUID, ID FROM USERS WHERE EMAIL = %S" in norm_upper:
            em = params[0]
            self._results = [{"uuid": u["uuid"], "id": u["id"]} for u in db.users if (u.get("email") or "").lower() == em and not u["is_deleted"]][:1]
            return

        if "SELECT UUID FROM USERS WHERE EMAIL = %S AND UUID != %S" in norm_upper:
            em, u_uuid = params[0], params[1]
            self._results = [{"uuid": u["uuid"]} for u in db.users if (u.get("email") or "").lower() == em and u["uuid"] != u_uuid][:1]
            return

        if "SELECT UUID FROM STUDENTS WHERE EMAIL = %S AND UUID != %S" in norm_upper:
            em, u_uuid = params[0], params[1]
            self._results = [{"uuid": s["uuid"]} for s in db.students if (s.get("email") or "").lower() == em and s["uuid"] != u_uuid][:1]
            return

        if "SELECT UUID FROM TEACHERS WHERE EMAIL = %S AND UUID != %S" in norm_upper:
            em, u_uuid = params[0], params[1]
            self._results = [{"uuid": t["uuid"]} for t in db.teachers if (t.get("email") or "").lower() == em and t["uuid"] != u_uuid][:1]
            return

        if "SELECT UUID FROM USERS WHERE EMAIL = %S AND IS_DELETED = FALSE" in norm_upper:
            em = params[0]
            self._results = [{"uuid": u["uuid"]} for u in db.users if (u.get("email") or "").lower() == em and not u["is_deleted"]][:1]
            return

        if "SELECT UUID FROM USERS WHERE ID = %S OR EMAIL = %S" in norm_upper:
            uid, em = params[0], params[1]
            self._results = [{"uuid": u["uuid"]} for u in db.users if u["id"] == uid or (u.get("email") or "").lower() == em][:1]
            return

        if norm_upper.startswith("UPDATE USERS SET LAST_LOGIN_AT = NOW()"):
            u_uuid = params[0]
            for u in db.users:
                if u["uuid"] == u_uuid:
                    u["last_login_at"] = datetime.now(UTC)
                    self.rowcount = 1
            return

        if norm_upper.startswith("UPDATE USERS SET PASSWORD = %S, MUST_CHANGE_PASSWORD = TRUE"):
            pw_hash, reset_by, u_uuid = params[0], params[1], params[2]
            for u in db.users:
                if u["uuid"] == u_uuid and not u["is_deleted"]:
                    u["password"] = pw_hash
                    u["must_change_password"] = True
                    u["password_reset_by"] = reset_by
                    self.rowcount = 1
            return

        if norm_upper.startswith("UPDATE USERS SET PASSWORD = %S, MUST_CHANGE_PASSWORD = FALSE"):
            pw_hash, u_uuid = params[0], params[1]
            extra_email = params[2] if len(params) > 2 else None
            for u in db.users:
                if u["uuid"] == u_uuid and not u["is_deleted"] and (extra_email is None or (u.get("email") or "").lower() == extra_email):
                    u["password"] = pw_hash
                    u["must_change_password"] = False
                    u["password_changed_at"] = datetime.now(UTC)
                    self.rowcount = 1
            return

        if norm_upper.startswith("UPDATE USERS SET PASSWORD = %S, PASSWORD_CHANGED_AT = NOW()"):
            pw_hash, u_uuid = params[0], params[1]
            for u in db.users:
                if u["uuid"] == u_uuid and not u["is_deleted"]:
                    u["password"] = pw_hash
                    u["password_changed_at"] = datetime.now(UTC)
                    self.rowcount = 1
            return

        if norm_upper.startswith("UPDATE USERS SET EMAIL = %S"):
            new_em, u_uuid = params[0], params[1]
            for u in db.users:
                if u["uuid"] == u_uuid and not u["is_deleted"]:
                    u["email"] = new_em
                    self.rowcount = 1
            return

        if norm_upper.startswith("UPDATE STUDENTS SET EMAIL = %S"):
            new_em, u_uuid = params[0], params[1]
            for s in db.students:
                if s["uuid"] == u_uuid:
                    s["email"] = new_em
                    self.rowcount = 1
            return

        if norm_upper.startswith("UPDATE TEACHERS SET EMAIL = %S"):
            new_em, u_uuid = params[0], params[1]
            for t in db.teachers:
                if t["uuid"] == u_uuid:
                    t["email"] = new_em
                    self.rowcount = 1
            return

        # invitations & register
        if "FROM INVITATIONS WHERE CODE = %S" in norm_upper:
            code = params[0]
            now = datetime.now(UTC)
            out = []
            for inv in db.invitations:
                if inv["code"] == code:
                    row = dict(inv)
                    row["is_expired"] = row["expires_at"] <= now
                    out.append(row)
                    break
            self._results = out
            return

        if norm_upper.startswith("UPDATE INVITATIONS SET USED_COUNT"):
            next_used, is_used, inv_id = params[0], params[1], params[2]
            for inv in db.invitations:
                if inv["invitation_id"] == inv_id:
                    inv["used_count"] = next_used
                    inv["is_used"] = bool(is_used)
                    self.rowcount = 1
            return

        if norm_upper.startswith("INSERT INTO USERS"):
            u_uuid, uid, pw, em, role_c = params[0], params[1], params[2], params[3], params[4]
            must_change = (", TRUE)" in norm_upper)
            db.users.append(
                {
                    "uuid": u_uuid,
                    "id": uid,
                    "password": pw,
                    "email": em,
                    "role": role_c,
                    "must_change_password": must_change,
                    "password_changed_at": None,
                    "password_reset_by": None,
                    "last_login_at": None,
                    "is_deleted": False,
                }
            )
            self.rowcount = 1
            return

        if norm_upper.startswith("INSERT INTO USER_POLICY_CONSENTS"):
            next_id = max([c["consent_id"] for c in db.user_policy_consents], default=0) + 1
            db.user_policy_consents.append(
                {
                    "consent_id": next_id,
                    "user_uuid": params[0],
                    "policy_type": "TERMS",
                    "policy_version": params[1],
                    "agreed": True,
                }
            )
            db.user_policy_consents.append(
                {
                    "consent_id": next_id + 1,
                    "user_uuid": params[2],
                    "policy_type": "PRIVACY",
                    "policy_version": params[3],
                    "agreed": True,
                }
            )
            self.rowcount = 2
            return

        if norm_upper.startswith("INSERT INTO STUDENTS"):
            new_id = max([s["student_id"] for s in db.students], default=100) + 1
            db.students.append(
                {
                    "student_id": new_id,
                    "uuid": params[0],
                    "student_uid": params[1],
                    "admission_year": params[2],
                    "name": params[3],
                    "email": params[4],
                    "enrollment_status": "ENROLLED",
                    "retention_until": None,
                    "is_deleted": False,
                }
            )
            self.lastrowid = new_id
            self.rowcount = 1
            return

        if norm_upper.startswith("INSERT INTO STUDENT_ACADEMIC_RECORDS"):
            if db.fail_on_academic_record_insert:
                raise RuntimeError("Simulated DB failure inserting student_academic_records")
            new_rec = max([r["record_id"] for r in db.student_academic_records], default=0) + 1
            db.student_academic_records.append(
                {
                    "record_id": new_rec,
                    "student_id": params[0],
                    "year_id": params[1],
                    "grade": params[2] if len(params) > 2 else 0,
                    "class": params[3] if len(params) > 3 else 0,
                    "number": params[4] if len(params) > 4 else 0,
                    "record_status": "ACTIVE",
                }
            )
            self.rowcount = 1
            return

        if norm_upper.startswith("INSERT INTO TEACHERS"):
            new_tid = max([t["teachers_id"] for t in db.teachers], default=0) + 1
            db.teachers.append(
                {
                    "teachers_id": new_tid,
                    "uuid": params[0],
                    "name": params[1],
                    "position": "일반교사",
                    "grade": None,
                    "class": None,
                    "email": params[2],
                    "is_deleted": False,
                }
            )
            self.lastrowid = new_tid
            self.rowcount = 1
            return

        # students / academic_records / teachers
        if "FROM STUDENTS S LEFT JOIN STUDENT_ACADEMIC_RECORDS SAR" in norm_upper:
            u_uuid = params[0]
            yr_map = {y["year_id"]: y for y in db.academic_years}
            out = []
            for s in db.students:
                if s["uuid"] == u_uuid and not s["is_deleted"]:
                    recs = [r for r in db.student_academic_records if r["student_id"] == s["student_id"]]
                    recs.sort(
                        key=lambda r: (
                            bool(yr_map.get(r["year_id"], {}).get("is_activated")),
                            int(yr_map.get(r["year_id"], {}).get("year", 0)),
                        ),
                        reverse=True,
                    )
                    rec = recs[0] if recs else None
                    row = dict(s)
                    if rec:
                        row.update(
                            {
                                "grade": rec.get("grade"),
                                "class_no": rec.get("class"),
                                "number": rec.get("number"),
                                "year_id": rec.get("year_id"),
                            }
                        )
                    else:
                        row.update({"grade": None, "class_no": None, "number": None, "year_id": None})
                    out.append(row)
                    break
            self._results = out[:1]
            return

        if "FROM STUDENTS WHERE UUID = %S" in norm_upper:
            u_uuid = params[0]
            self._results = [dict(s) for s in db.students if s["uuid"] == u_uuid and not s["is_deleted"]][:1]
            return

        if "FROM STUDENTS WHERE STUDENT_ID = %S" in norm_upper:
            sid = int(params[0])
            self._results = [{"student_id": s["student_id"]} for s in db.students if s["student_id"] == sid and not s["is_deleted"]][:1]
            return

        if "FROM STUDENT_ACADEMIC_RECORDS SAR JOIN ACADEMIC_YEARS AY" in norm_upper:
            sid = int(params[0])
            yr_map = {y["year_id"]: y for y in db.academic_years}
            matches = []
            for r in db.student_academic_records:
                if r["student_id"] != sid:
                    continue
                ay = yr_map.get(r["year_id"], {"year": 2026, "is_activated": True, "year_id": 1})
                if "SAR.YEAR_ID = %S" in norm_upper and r["year_id"] != int(params[1]):
                    continue
                if "AY.YEAR = %S" in norm_upper and ay["year"] != int(params[1]):
                    continue
                matches.append(
                    {
                        "grade": r["grade"],
                        "class_no": r["class"],
                        "number": r["number"],
                        "year": ay["year"],
                        "year_id": r["year_id"],
                    }
                )
            self._results = matches[:1]
            return

        if "FROM TEACHERS T LEFT JOIN ACADEMIC_YEARS AY" in norm_upper:
            u_uuid = params[0]
            yr_map = {y["year_id"]: y for y in db.academic_years}
            out = []
            for t in db.teachers:
                if t["uuid"] == u_uuid and not t["is_deleted"]:
                    tya_match = None
                    for a in db.teacher_yearly_assignments:
                        ay = yr_map.get(a["year_id"], {})
                        if a["teacher_id"] == t["teachers_id"] and a.get("is_active") and ay.get("status") == "ACTIVE":
                            tya_match = a
                            break
                    out.append(
                        {
                            "teachers_id": t["teachers_id"],
                            "name": t["name"],
                            "position": t["position"],
                            "grade": t["grade"],
                            "class_no": t["class"],
                            "email": t["email"],
                            "is_deleted": t["is_deleted"],
                            "tya_position": tya_match.get("position") if tya_match else None,
                            "tya_grade": tya_match.get("grade") if tya_match else None,
                            "tya_class_no": tya_match.get("class") if tya_match else None,
                            "tya_year_id": tya_match.get("year_id") if tya_match else None,
                        }
                    )
                    break
            self._results = out[:1]
            return

        if "FROM TEACHERS WHERE UUID = %S" in norm_upper:
            u_uuid = params[0]
            self._results = [
                {
                    "teachers_id": t["teachers_id"],
                    "name": t["name"],
                    "position": t["position"],
                    "grade": t["grade"],
                    "class_no": t["class"],
                    "email": t["email"],
                    "is_deleted": t["is_deleted"],
                }
                for t in db.teachers
                if t["uuid"] == u_uuid and not t["is_deleted"]
            ][:1]
            return

        if "FROM TEACHER_YEARLY_ASSIGNMENTS TYA" in norm_upper:
            tid = int(params[0])
            yr_map = {y["year_id"]: y for y in db.academic_years}
            out = []
            for a in db.teacher_yearly_assignments:
                if a["teacher_id"] != tid or not a.get("is_active"):
                    continue
                ay = yr_map.get(a["year_id"], {})
                if "TYA.YEAR_ID = %S" in norm_upper:
                    if int(a["year_id"]) != int(params[1]):
                        continue
                elif "AY.YEAR = %S" in norm_upper:
                    if int(ay.get("year", -1)) != int(params[1]):
                        continue
                elif ay.get("status") != "ACTIVE":
                    continue
                out.append(
                    {
                        "position": a["position"],
                        "grade": a.get("grade"),
                        "class_no": a.get("class"),
                        "year_id": a["year_id"],
                    }
                )
            self._results = out[:1]
            return

        if "FROM TEACHER_DELEGATED_PERMISSIONS WHERE TEACHER_ID = %S" in norm_upper:
            tid = int(params[0])
            self._results = [
                {"permission_code": p["permission_code"]}
                for p in db.teacher_delegated_permissions
                if p["teacher_id"] == tid
            ]
            return

        if "FROM TEACHERS T LEFT JOIN USERS U ON T.UUID = U.UUID WHERE T.TEACHERS_ID = %S" in norm_upper:
            tid = int(params[0])
            u_map = {u["uuid"]: u for u in db.users}
            for t in db.teachers:
                if t["teachers_id"] == tid:
                    u = u_map.get(t.get("uuid") or "", {})
                    self._results = [
                        {
                            "teacher_deleted": bool(t.get("is_deleted")),
                            "user_deleted": bool(u.get("is_deleted")) if u else False,
                        }
                    ]
                    return
            self._results = []
            return

        if "SELECT YEAR_ID, YEAR FROM ACADEMIC_YEARS" in norm_upper:
            active = sorted(
                [y for y in db.academic_years if y.get("is_activated") or y.get("status") == "ACTIVE"],
                key=lambda y: (bool(y.get("is_activated")), int(y.get("year", 0))),
                reverse=True,
            )
            self._results = [{"year_id": y["year_id"], "year": y["year"]} for y in active][:1]
            return

        if "SELECT YEAR_ID FROM ACADEMIC_YEARS" in norm_upper:
            self._results = [{"year_id": y["year_id"]} for y in db.academic_years if y["is_activated"] or y["year"] == params[0]][:1]
            return

        if "SELECT YEAR FROM ACADEMIC_YEARS ORDER BY YEAR DESC" in norm_upper:
            self._results = [{"year": y["year"]} for y in sorted(db.academic_years, key=lambda x: x["year"], reverse=True)]
            return

        if "FROM MERIT_RULES MR JOIN ACADEMIC_YEARS AY" in norm_upper:
            active_yids = {y["year_id"] for y in db.academic_years if y.get("status") == "ACTIVE"}
            self._results = [dict(r) for r in db.merit_rules if r["is_active"] and r.get("year_id") in active_yids]
            return

        if "FROM MERIT_RULES WHERE IS_ACTIVE = TRUE" in norm_upper:
            self._results = [dict(r) for r in db.merit_rules if r["is_active"]]
            return

        # submissions / volunteer / merits lookups
        if "SELECT VERSION, COALESCE(IS_DELETED, FALSE) AS IS_DELETED FROM SUBMISSIONS WHERE SUBMISSION_ID = %S" in norm_upper:
            sub_id = int(params[0])
            self._results = [
                {"version": s.get("version", 1), "is_deleted": bool(s.get("is_deleted"))}
                for s in db.submissions
                if s["submission_id"] == sub_id
            ][:1]
            return

        if "FROM SUBMISSIONS S JOIN STUDENTS ST ON S.STUDENT_ID = ST.STUDENT_ID" in norm_upper:
            sub_id = int(params[0])
            cutoff = str(params[1]) if len(params) > 1 else None
            st_map = {s["student_id"]: s for s in db.students}
            u_map = {u["uuid"]: u for u in db.users}
            for sub in db.submissions:
                if sub["submission_id"] == sub_id and not sub.get("is_deleted"):
                    st = st_map.get(sub["student_id"], {})
                    if st.get("is_deleted"):
                        continue
                    u = u_map.get(st.get("uuid") or "", {})
                    if u and u.get("is_deleted"):
                        continue
                    ret = st.get("retention_until")
                    if cutoff and ret is not None and str(ret) < cutoff:
                        continue
                    row = dict(sub)
                    row["student_uuid"] = st.get("uuid")
                    row["student_name"] = st.get("name")
                    self._results = [row]
                    return
            self._results = []
            return

        if "SELECT SUBMISSION_ID FROM SUBMISSIONS" in norm_upper:
            p1, p2 = params[0], params[1]
            self._results = [
                {"submission_id": s["submission_id"]}
                for s in db.submissions
                if s.get("file_path") in (p1, p2) and not s.get("is_deleted")
            ][:1]
            return

        if "SELECT STUDENT_ID, YEAR_ID FROM VOLUNTEER_PLANS" in norm_upper or "SELECT STUDENT_ID FROM VOLUNTEER_PLANS" in norm_upper:
            p1, p2 = params[0], params[1]
            self._results = [
                {"student_id": vp["student_id"], "year_id": vp.get("year_id")}
                for vp in db.volunteer_plans
                if vp.get("file_path") in (p1, p2) and not vp.get("is_deleted")
            ][:1]
            return

        if "SELECT STUDENT_ID, YEAR_ID FROM VOLUNTEER_RECORDS" in norm_upper or "SELECT STUDENT_ID FROM VOLUNTEER_RECORDS" in norm_upper:
            p1, p2 = params[0], params[1]
            self._results = [
                {"student_id": vr["student_id"], "year_id": vr.get("year_id")}
                for vr in db.volunteer_records
                if vr.get("file_path") in (p1, p2) and not vr.get("is_deleted")
            ][:1]
            return

        if "SELECT FILE_PATH FROM SUBMISSIONS" in norm_upper:
            only_active = "IS_DELETED" in norm_upper
            self._results = [
                {"file_path": s["file_path"]}
                for s in db.submissions
                if s.get("file_path") and (not only_active or not s.get("is_deleted"))
            ]
            return

        if "SELECT FILE_PATH FROM VOLUNTEER_PLANS" in norm_upper:
            only_active = "IS_DELETED" in norm_upper
            self._results = [
                {"file_path": vp["file_path"]}
                for vp in db.volunteer_plans
                if vp.get("file_path") and (not only_active or not vp.get("is_deleted"))
            ]
            return

        if "SELECT FILE_PATH FROM VOLUNTEER_RECORDS" in norm_upper:
            only_active = "IS_DELETED" in norm_upper
            self._results = [
                {"file_path": vr["file_path"]}
                for vr in db.volunteer_records
                if vr.get("file_path") and (not only_active or not vr.get("is_deleted"))
            ]
            return

        if norm_upper == "SELECT 1":
            self._results = [{"1": 1}]
            return

        # audit logs query
        if "FROM SYSTEM_AUDIT_LOGS" in norm_upper:
            p_idx = 0
            act_f = role_f = kw_f = start_f = end_f = None
            if "ACTION_TYPE = %S" in norm_upper:
                act_f = params[p_idx]
                p_idx += 1
            if "ACTOR_ROLE = %S" in norm_upper:
                role_f = params[p_idx]
                p_idx += 1
            if "ACTOR_ID LIKE %S" in norm_upper:
                kw_f = params[p_idx]
                p_idx += 2
            if "CREATED_AT >= %S" in norm_upper:
                start_f = str(params[p_idx])[:19].replace("T", " ")
                p_idx += 1
            if "CREATED_AT < %S" in norm_upper:
                end_f = str(params[p_idx])[:19].replace("T", " ")
                p_idx += 1
            elif "CREATED_AT < DATE_ADD(%S, INTERVAL 1 DAY)" in norm_upper:
                end_f = str(params[p_idx])[:10]
                p_idx += 1

            filtered = []
            for row in db.system_audit_logs:
                if act_f and row["action_type"] != act_f:
                    continue
                if role_f and row["actor_role"] != role_f:
                    continue
                if kw_f:
                    raw_kw = kw_f[1:-1] if kw_f.startswith("%") and kw_f.endswith("%") else kw_f
                    kw = raw_kw.replace("\\%", "%").replace("\\_", "_").replace("\\\\", "\\").lower()
                    if kw not in str(row.get("actor_id") or "").lower() and kw not in str(row.get("actor_name") or "").lower():
                        continue
                raw_ts = row["created_at"]
                if isinstance(raw_ts, datetime):
                    created_ts = (raw_ts.astimezone(UTC) if raw_ts.tzinfo else raw_ts).strftime("%Y-%m-%d %H:%M:%S")
                else:
                    created_ts = str(raw_ts)[:19].replace("T", " ")
                if start_f and created_ts < start_f:
                    continue
                if end_f and created_ts >= end_f:
                    continue
                filtered.append(dict(row))

            if "SELECT COUNT(*) AS TOTAL" in norm_upper:
                self._results = [{"total": len(filtered)}]
            else:
                size, offset = int(params[-2]), int(params[-1])
                self._results = filtered[::-1][offset : offset + size]
            return

        # purge counts / expired students / deletes
        if "SELECT STUDENT_ID, UUID FROM STUDENTS WHERE RETENTION_UNTIL IS NOT NULL" in norm_upper:
            cutoff_str = str(params[0])[:10] if params else datetime.now(UTC).strftime("%Y-%m-%d")
            self._results = [
                {"student_id": s["student_id"], "uuid": s["uuid"]}
                for s in db.students
                if s.get("retention_until") and str(s["retention_until"])[:10] < cutoff_str
            ]
            return
        if "RETENTION_UNTIL IS NOT NULL" in norm_upper:
            today_str = datetime.now(UTC).strftime("%Y-%m-%d")
            cnt = sum(
                1 for s in db.students
                if s.get("retention_until") and str(s["retention_until"])[:10] < today_str
            )
            self._results = [{"cnt": cnt}]
            return
        if "SELECT COUNT(*) AS CNT FROM SUBMISSIONS WHERE IS_DELETED = TRUE" in norm_upper:
            self._results = [{"cnt": sum(1 for s in db.submissions if s.get("is_deleted"))}]
            return
        if "SELECT COUNT(*) AS CNT FROM VOLUNTEER_PLANS WHERE IS_DELETED = TRUE" in norm_upper:
            self._results = [{"cnt": sum(1 for x in db.volunteer_plans if x.get("is_deleted"))}]
            return
        if "SELECT COUNT(*) AS CNT FROM VOLUNTEER_RECORDS WHERE IS_DELETED = TRUE" in norm_upper:
            self._results = [{"cnt": sum(1 for x in db.volunteer_records if x.get("is_deleted"))}]
            return
        if "SELECT COUNT(*) AS CNT FROM MERITS WHERE IS_DELETED = TRUE" in norm_upper:
            self._results = [{"cnt": sum(1 for x in db.merits if x.get("is_deleted"))}]
            return
        if "UPDATE USERS SET" in norm_upper and "EMAIL = NULL, IS_DELETED = TRUE WHERE UUID = %S" in norm_upper:
            target_uuid = params[0]
            for u in db.users:
                if u["uuid"] == target_uuid:
                    if "SET ID = CONCAT" in norm_upper:
                        u["id"] = f"purged_{target_uuid}"
                        u["password"] = "!PURGED!"
                    u["email"] = None
                    u["is_deleted"] = True
                    self.rowcount = 1
            return
        if "UPDATE STUDENTS SET" in norm_upper and "NAME = CONCAT" in norm_upper:
            sid = int(params[0])
            for s in db.students:
                if s["student_id"] == sid:
                    if "STUDENT_UID = CONCAT" in norm_upper:
                        s["student_uid"] = f"PURGED-{sid}"
                    s["name"] = f"파기완료_{sid}"
                    s["email"] = f"purged_{sid}@deleted.invalid"
                    s["is_deleted"] = True
                    s["retention_until"] = None
                    self.rowcount = 1
            return
        if "UPDATE PROMOTION_BATCH_ITEMS" in norm_upper:
            self.rowcount = 0
            return
        if norm_upper.startswith("DELETE "):
            if "FROM STUDENT_ACADEMIC_RECORDS WHERE STUDENT_ID = %S" in norm_upper:
                sid = int(params[0])
                db.student_academic_records = [
                    r for r in db.student_academic_records if r.get("student_id") != sid
                ]
            elif "FROM SUBMISSIONS WHERE STUDENT_ID = %S" in norm_upper:
                sid = int(params[0])
                db.submissions = [s for s in db.submissions if s.get("student_id") != sid]
            elif "FROM VOLUNTEER_RECORDS WHERE STUDENT_ID = %S" in norm_upper:
                sid = int(params[0])
                db.volunteer_records = [x for x in db.volunteer_records if x.get("student_id") != sid]
            elif "FROM VOLUNTEER_PLANS WHERE STUDENT_ID = %S" in norm_upper:
                sid = int(params[0])
                db.volunteer_plans = [x for x in db.volunteer_plans if x.get("student_id") != sid]
            elif "FROM MERITS WHERE STUDENT_ID = %S" in norm_upper:
                sid = int(params[0])
                db.merits = [x for x in db.merits if x.get("student_id") != sid]
            elif "FROM NOTIFICATIONS WHERE RECIPIENT_UUID = %S" in norm_upper:
                suuid = params[0]
                db.notifications = [n for n in db.notifications if n.get("recipient_uuid") != suuid]
            elif "FROM NOTIFICATIONS WHERE TARGET_TYPE = 'MERIT_THRESHOLD' AND TARGET_ID LIKE %S" in norm_upper:
                prefix = str(params[0]).rstrip("%")
                db.notifications = [
                    n
                    for n in db.notifications
                    if not (
                        n.get("target_type") == "MERIT_THRESHOLD"
                        and str(n.get("target_id") or "").startswith(prefix)
                    )
                ]
            elif "FROM CERTIFICATION_AWARDS WHERE STUDENT_ID = %S" in norm_upper:
                sid = int(params[0])
                before = len(db.certification_awards)
                db.certification_awards = [x for x in db.certification_awards if x.get("student_id") != sid]
                self.rowcount = before - len(db.certification_awards)
                return
            elif "FROM SUBMISSIONS WHERE" in norm_upper:
                before = len(db.submissions)
                db.submissions = [s for s in db.submissions if not s.get("is_deleted")]
                self.rowcount = before - len(db.submissions)
                return
            elif "FROM VOLUNTEER_RECORDS WHERE" in norm_upper:
                before = len(db.volunteer_records)
                db.volunteer_records = [x for x in db.volunteer_records if not x.get("is_deleted")]
                self.rowcount = before - len(db.volunteer_records)
                return
            elif "FROM VOLUNTEER_PLANS WHERE" in norm_upper:
                before = len(db.volunteer_plans)
                db.volunteer_plans = [x for x in db.volunteer_plans if not x.get("is_deleted")]
                self.rowcount = before - len(db.volunteer_plans)
                return
            elif "FROM MERITS WHERE" in norm_upper:
                before = len(db.merits)
                db.merits = [x for x in db.merits if not x.get("is_deleted")]
                self.rowcount = before - len(db.merits)
                return
            self.rowcount = 1
            return

        raise NotImplementedError(f"Unhandled SQL in FakeCursor: {norm}")

    async def fetchone(self) -> dict[str, Any] | None:
        return self._results[0] if self._results else None

    async def fetchall(self) -> list[dict[str, Any]]:
        return list(self._results)


class FakeConn:
    def __init__(self, state: InMemoryDBState) -> None:
        self.state = state
        self._autocommit = True
        self._snapshot: dict[str, Any] | None = None

    def cursor(self, *_args: Any, **_kwargs: Any) -> FakeCursor:
        return FakeCursor(self)

    async def autocommit(self, enabled: bool) -> None:
        self._autocommit = enabled
        if not enabled and self._snapshot is None:
            self._snapshot = self.state.snapshot()
        elif enabled:
            self._snapshot = None

    async def commit(self) -> None:
        self._snapshot = None

    async def rollback(self) -> None:
        if self._snapshot is not None:
            self.state.restore(self._snapshot)
            self._snapshot = None


@pytest.fixture()
def db_state() -> InMemoryDBState:
    return InMemoryDBState()


@pytest.fixture()
def db_conn(db_state: InMemoryDBState) -> FakeConn:
    return FakeConn(db_state)


@pytest.fixture()
def raw_redis() -> InMemoryRawRedis:
    return InMemoryRawRedis()


@pytest.fixture()
def redis_wrapper(raw_redis: InMemoryRawRedis) -> StrictRedisWrapper:
    breaker = CircuitBreaker("test_breaker", failure_threshold=5, window_seconds=5.0, recovery_timeout_sec=30.0)
    return StrictRedisWrapper(raw_redis, breaker=breaker, timeout_seconds=1.0)
