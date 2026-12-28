from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel

from core.audit import record_audit_log
from core.authorization import Actor, require_roles, resolve_teacher_scope
from core.circuit_breaker import StrictRedisWrapper
from core.database import get_db, get_redis
from core.security import check_rate_limit, get_client_ip
from schemas.common import SrFormat
from services.partc_scope import academic_year, teacher_for_year
from services.teacher_class_students import list_class_students

router = APIRouter(tags=["Part B - Teachers"])


class ClassStudent(BaseModel):
    student_id: int
    name: str
    grade: int
    class_no: int
    number: int
    total_score: float
    cert_status: str
    pending_submissions: int
    net_demerit: float
    volunteer_hours: float


@router.get("/teachers/students")
async def class_students(
    request: Request,
    year: int | None = Query(default=None, ge=1000, le=9998),
    grade: int | None = Query(default=None, ge=1, le=3),
    class_no: int | None = Query(default=None, ge=1, le=127),
    scope: Literal["mine", "all"] = Query(default="mine"),
    cert_status: Literal["달성", "미달성", "미달", "심사진행중", "검토중"] | None = None,
    search: str | None = Query(default=None, max_length=100),
    page: int = Query(default=1, ge=1, le=10000),
    size: int = Query(default=20, ge=1, le=100),
    actor: Actor = Depends(require_roles("teacher", "admin")),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> SrFormat[list[ClassStudent]]:
    await check_rate_limit(redis, f"rl:teacher-class-students:{actor.uuid}", limit=60, window_seconds=60)
    ay = await academic_year(conn, year)
    if actor.role == "admin" or scope == "all":
        resolved_scope = {
            "role": actor.role,
            "grade": grade,
            "class_no": class_no,
            "is_unrestricted": True,
        }
    else:
        teacher = await teacher_for_year(conn, actor, ay["year_id"])
        resolved_scope = await resolve_teacher_scope(
            teacher, conn, requested_grade=grade, requested_class=class_no, request=request,
        )
    data, metadata = await list_class_students(conn, ay, resolved_scope, cert_status, search, page, size)
    await record_audit_log(
        conn, actor=actor, action_type="CLASS_STUDENTS_READ", target_type="academic_years",
        target_id=ay["year_id"], ip_address=get_client_ip(request),
        details={
            "scope": "all" if (actor.role == "admin" or scope == "all") else "mine",
            "grade": resolved_scope["grade"],
            "class_no": resolved_scope["class_no"],
            "count": len(data),
        },
        raise_on_error=True,
    )
    return SrFormat.ok(data=[ClassStudent(**row) for row in data], metadata=metadata,
                       message="담당 학급 학생 목록을 조회했습니다.")
