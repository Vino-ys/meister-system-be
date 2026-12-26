import json
from datetime import date
from typing import Any, Literal

from asyncmy.cursors import DictCursor
from fastapi import APIRouter, Depends, Path, Query, Request
from pydantic import BaseModel

from core.audit import record_audit_log
from core.authorization import Actor, authorize_student_access, require_roles
from core.circuit_breaker import StrictRedisWrapper
from core.database import get_db, get_redis
from core.exceptions import AppException, ErrorCode
from core.security import check_rate_limit, get_client_ip
from schemas.common import SrFormat
from services.student_annual_status import load_annual_status, resolve_annual_year

router = APIRouter(tags=["Part B - Students"])


class CertificateScores(BaseModel):
    job_basic: float
    major_tech: float
    personality: float
    humanities: float
    language: float
    total: float


class CertificateView(BaseModel):
    certificate_no: str | None
    student_name: str
    birth_date: date | None = None
    grade: int
    class_no: int
    number: int
    awarded_date: date | None
    principal_name: str = "부산소프트웨어마이스터고등학교장"
    scores: CertificateScores


def certificate_scores(areas, total):
    names = {
        "직업기초능력": "job_basic",
        "전문기술역량": "major_tech",
        "인성/직업의식": "personality",
        "인문학적 소양": "humanities",
        "외국어 능력": "language",
    }
    scores = {}
    for area in areas:
        if not isinstance(area, dict):
            raise AppException(ErrorCode.CONFLICT, "인증 영역 기록을 확인하세요.")
        name = area.get("area_name", area.get("name"))
        if name in names:
            key = names[name]
            if key in scores:
                raise AppException(ErrorCode.CONFLICT, "인증 영역이 중복되었습니다.")
            scores[key] = area.get("total_score", area.get("score"))
    if len(scores) != len(names) or any(value is None for value in scores.values()):
        raise AppException(ErrorCode.CONFLICT, "공식 5개 인증 영역을 확인하세요.")
    return CertificateScores(**scores, total=total)


async def student_year_record(conn, student_id, year):
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT s.name,r.grade,r.class AS class_no,r.number FROM students s
            JOIN users u ON u.uuid=s.uuid JOIN student_academic_records r ON r.student_id=s.student_id
            JOIN academic_years y ON y.year_id=r.year_id
            WHERE s.student_id=%s AND y.year=%s AND COALESCE(s.is_deleted,FALSE)=FALSE
            AND u.is_deleted=FALSE AND (s.retention_until IS NULL OR s.retention_until>=CURDATE())
            AND r.record_status NOT IN ('TRANSFERRED_OUT','DROPPED_OUT','LEAVE')""",
            (student_id, year),
        )
        record = await cur.fetchone()
    if not record:
        raise AppException(ErrorCode.NOT_FOUND)
    return record


@router.get("/students/{student_id}/certificate")
async def student_certificate(
    request: Request,
    student_id: int = Path(ge=1, le=2147483647),
    certificate_type: Literal["yearly", "graduation"] = Query(default="yearly", alias="type"),
    actor: Actor = Depends(require_roles("student", "teacher", "admin")),
    conn: Any = Depends(get_db),
    redis: StrictRedisWrapper = Depends(get_redis),
) -> SrFormat[CertificateView]:
    await check_rate_limit(redis, f"rl:certificate-read:{actor.uuid}", limit=60, window_seconds=60)
    if actor.role == "student":
        await authorize_student_access(actor, student_id, conn, request=request)
    if certificate_type == "yearly":
        year = await resolve_annual_year(conn, None)
        if actor.role != "student":
            await authorize_student_access(actor, student_id, conn, year=year, request=request)
        record = await student_year_record(conn, student_id, year)
        annual = await load_annual_status(conn, student_id, year)
        if not annual["can_print_evaluation"]:
            raise AppException(ErrorCode.FORBIDDEN, "인증 기준을 충족한 경우에만 출력할 수 있습니다.")
        result = CertificateView(
            certificate_no=None, student_name=record["name"], grade=record["grade"],
            class_no=record["class_no"], number=record["number"], awarded_date=None,
            scores=certificate_scores(annual["areas"], annual["total_score"]),
        )
    else:
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute(
                """SELECT a.serial_no,a.award_date,a.assessment_json,y.year
                FROM certification_awards a JOIN academic_years y ON y.year_id=a.year_id
                WHERE a.student_id=%s""", (student_id,),
            )
            award = await cur.fetchone()
        if not award:
            raise AppException(ErrorCode.NOT_FOUND, "수여된 인증서가 없습니다.")
        year = award["year"]
        if actor.role != "student":
            await authorize_student_access(actor, student_id, conn, year=year, request=request)
        record = await student_year_record(conn, student_id, year)
        snapshot = award["assessment_json"]
        if isinstance(snapshot, (str, bytes)):
            try:
                snapshot = json.loads(snapshot)
            except (ValueError, TypeError) as exc:
                raise AppException(ErrorCode.CONFLICT, "인증서 사정 기록을 확인하세요.") from exc
        if (
            not isinstance(snapshot, dict)
            or not snapshot.get("graduation_cert_eligible")
            or not isinstance(snapshot.get("name"), str)
            or not isinstance(snapshot.get("area_cumulative"), list)
            or not isinstance(snapshot.get("cumulative_score"), (int, float))
            or not award["serial_no"]
        ):
            raise AppException(ErrorCode.CONFLICT, "인증서 사정 기록을 확인하세요.")
        result = CertificateView(
            certificate_no=award["serial_no"], student_name=snapshot["name"], grade=record["grade"],
            class_no=record["class_no"], number=record["number"], awarded_date=award["award_date"],
            scores=certificate_scores(snapshot["area_cumulative"], snapshot["cumulative_score"]),
        )
    await record_audit_log(
        conn, actor=actor, action_type="CERTIFICATE_READ", target_type="students", target_id=student_id,
        ip_address=get_client_ip(request), details={"year": year, "type": certificate_type}, raise_on_error=True,
    )
    return SrFormat.ok(data=result, message="인증서 인쇄 정형 데이터를 조회했습니다.")
