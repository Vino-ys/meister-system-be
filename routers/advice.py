from typing import Any

from fastapi import APIRouter, Depends, Request

from core.authorization import Actor, authorize_student_access, authorize_submission_review, resolve_teacher_scope
from core.database import get_redis
from core.exceptions import AppException, ErrorCode
from core.security import get_client_ip
from schemas import advice as views
from schemas.advice import AnomalyAudit, Chat, ClassChat, Classification, Recommendation, ReviewDraft
from schemas.common import SrFormat
from schemas.school import YearGrade
from services import advice, anomalies, school_stats
from services.advice_provider import advise, topics
from services.operations import (
    get_current_operator,
    operation,
    require_educator,
    require_manager,
    require_pupil,
    school_year,
    throttle,
)
from services.student_annual_status import load_annual_status

router = APIRouter(prefix="/ai", tags=["Part D - Admin Ops & AI"])


@router.post("/classify-submission")
async def classify(
    request: Request,
    body: Classification,
    actor: Actor = Depends(get_current_operator),
    redis: Any = Depends(get_redis),
) -> SrFormat[views.Classified]:
    await throttle(request, actor, redis)
    async with operation(actor, get_client_ip(request), "AI_CLASSIFY", "ITEM") as (_, cur):
        year = await school_year(cur)
        grade = None
        if actor.role == "student":
            grade = await advice.eligible_student(cur, actor.student_id, year["year_id"])
        rows = await advice.candidates(cur, year["year_id"], grade)
    text = body.detail + " " + body.description
    data = advice.classify(rows, text)
    await advise(
        data,
        "reason",
        "증빙 분류 검토",
        {"주제": topics(text), "일치도": data["confidence"]},
        redis=redis,
        uid=actor.uuid,
    )
    return SrFormat.ok(data=data, message="증빙 분류 결과입니다.")


@router.post("/student/recommendations")
async def recommendations(
    request: Request,
    body: Recommendation,
    actor: Actor = Depends(get_current_operator),
    redis: Any = Depends(get_redis),
) -> SrFormat[views.Suggestions]:
    await throttle(request, actor, redis)
    async with operation(actor, get_client_ip(request), "AI_RECOMMEND", "STUDENT", body.student_id) as (conn, cur):
        year = await school_year(cur)
        sid = await authorize_student_access(actor, body.student_id, conn, year_id=year["year_id"], request=request)
        await advice.eligible_student(cur, sid, year["year_id"])
        status = await load_annual_status(conn, sid, year["year"])
        items = await advice.candidates(cur, year["year_id"], status["grade"])
    data = advice.recommendations(sid, status, items)
    data.update(analysis_source="RULE_FALLBACK", fallback_used=True)
    if data["recommendations"]:
        first = data["recommendations"][0]
        await advise(
            first,
            "guide",
            "미달성 영역 활동 추천",
            {"주제": topics(first["area_name"] + first["item_name"])},
            redis=redis,
            uid=actor.uuid,
        )
        data.update(analysis_source=first.pop("analysis_source"), fallback_used=first.pop("fallback_used"))
    return SrFormat.ok(data=data, message="활동 추천 결과입니다.")


@router.post("/student/chat")
async def student_chat(
    request: Request, body: Chat, actor: Actor = Depends(require_pupil), redis: Any = Depends(get_redis)
) -> SrFormat[views.Reply]:
    await throttle(request, actor, redis)
    ip = get_client_ip(request)
    async with operation(actor, ip, "AI_STUDENT_CHAT", "STUDENT", actor.student_id) as (conn, cur):
        previous = await advice.prior_topic(cur, actor, body)
        year = await school_year(cur)
        sid = await authorize_student_access(actor, actor.student_id, conn, year_id=year["year_id"], request=request)
        await advice.eligible_student(cur, sid, year["year_id"])
        status = await load_annual_status(conn, sid, year["year"])
        totals = await advice.volunteer_totals(cur, year["year_id"], sid)
        goal_hours = await advice.volunteer_goal(cur, year["year_id"])
        if not totals:
            raise AppException(ErrorCode.NOT_FOUND)
    focus = topics(body.message) or previous
    hours = totals[0]["hours"]
    data = await advise(
        {"reply": advice.student_reply(status, hours, focus, goal_hours=goal_hours)},
        "reply",
        "학생 인증 상담",
        {"주제": focus, "목표 봉사시간": goal_hours, "남은 봉사시간": max(0, goal_hours - hours), "미달 영역 수": len(status["unmet_areas"])},
        redis=redis,
        uid=actor.uuid,
    )
    await advice.save_chat(actor, ip, body, data)
    return SrFormat.ok(data=data, message="학생 상담 답변을 생성했습니다.")


@router.post("/teacher/review-draft")
async def review_draft(
    request: Request, body: ReviewDraft, actor: Actor = Depends(require_educator), redis: Any = Depends(get_redis)
) -> SrFormat[views.Draft]:
    await throttle(request, actor, redis)
    async with operation(actor, get_client_ip(request), "AI_REVIEW", "SUBMISSION", body.submission_id) as (conn, cur):
        await authorize_submission_review(actor, body.submission_id, conn, request=request)
        data = await advice.draft(cur, body.submission_id, actor)
    await advise(
        data,
        "teacher_comment_draft",
        "증빙 심사 시 확인할 사항",
        {"주제": topics(data["guideline_summary"])},
        redis=redis,
        uid=actor.uuid,
    )
    return SrFormat.ok(data=data, message="심사의견 초안을 생성했습니다.")


@router.post("/teacher/chat")
async def teacher_chat(
    request: Request, body: ClassChat, actor: Actor = Depends(require_educator), redis: Any = Depends(get_redis)
) -> SrFormat[views.ClassReply]:
    await throttle(request, actor, redis)
    ip = get_client_ip(request)
    async with operation(
        actor, ip, "AI_TEACHER_CHAT", "CLASS", details={"grade": body.grade, "class": body.class_no}
    ) as (conn, cur):
        scope = await resolve_teacher_scope(
            actor, conn, requested_grade=body.grade, requested_class=body.class_no, request=request
        )
        year = await school_year(cur)
        if actor.year_id != year["year_id"]:
            raise AppException(ErrorCode.FORBIDDEN_CLASS_ACCESS)
        previous = await advice.prior_topic(cur, actor, body)
        rows = await advice.volunteer_totals(cur, year["year_id"], grade=scope["grade"], class_no=scope["class_no"])
        goal_hours = await advice.volunteer_goal(cur, year["year_id"])
        focus = topics(body.message) or previous
        risks = [r for r in rows if r["hours"] < goal_hours * 0.3]
        summary = ""
        if "봉사" not in focus:
            cohort = await school_stats.cohort(conn, cur, year, scope["grade"], scope["class_no"])
            summary = (
                advice.report(
                    school_stats.overview(year["year"], cohort),
                    scope["grade"],
                    goal_hours=goal_hours,
                    at_risk_count=len(risks),
                )
                + "\n\n"
            )
    reply = (
        summary
        + f"담당 학급 {len(rows)}명 중 봉사 {goal_hours:g}시간의 30% 미만은 {len(risks)}명입니다. 미인정 기록과 다음 활동 계획을 개별 확인하세요."
    )
    data = await advise(
        {"reply": reply, "at_risk_students": risks},
        "reply",
        "학급 지도 방안",
        {"주제": focus, "인원": len(rows), "목표 봉사시간": goal_hours, "봉사 지원 대상": len(risks)},
        redis=redis,
        uid=actor.uuid,
    )
    await advice.save_chat(actor, ip, body, data)
    return SrFormat.ok(data=data, message="학급 지도 답변을 생성했습니다.")


@router.post("/admin/summary-report")
async def summary_report(
    request: Request, body: YearGrade, actor: Actor = Depends(require_manager), redis: Any = Depends(get_redis)
) -> SrFormat[views.Report]:
    await throttle(request, actor, redis, 5)
    async with operation(actor, get_client_ip(request), "AI_REPORT", "ACADEMIC_YEAR", body.year) as (conn, cur):
        year = await school_year(cur, body.year)
        rows = await school_stats.cohort(conn, cur, year, body.grade)
        goal_hours = await advice.volunteer_goal(cur, year["year_id"])
    info = school_stats.overview(body.year, rows)
    data = {
        "year": body.year,
        "grade": body.grade,
        "status": "COMPLETED",
        "report_markdown": advice.report(info, body.grade, goal_hours=goal_hours),
    }
    await advise(
        data,
        "report_markdown",
        "학교 인증 개선 제안",
        {
            **{k: v for k, v in info.items() if k != "area_stats"},
            "목표 봉사시간": goal_hours,
            "영역별 달성률": info["area_stats"],
        },
        redis=redis,
        uid=actor.uuid,
    )
    return SrFormat.ok(data=data, message="학년도 총괄 보고서를 생성했습니다.")


@router.post("/admin/audit-anomalies")
async def audit_anomalies(
    request: Request, body: AnomalyAudit, actor: Actor = Depends(require_manager), redis: Any = Depends(get_redis)
) -> SrFormat[views.AuditResult]:
    await throttle(request, actor, redis, 5)
    async with operation(actor, get_client_ip(request), "AI_ANOMALIES", "ACADEMIC_YEAR", body.year) as (_, cur):
        year = await school_year(cur, body.year)
        data = await anomalies.audit(cur, year["year_id"], body)
    await advise(
        data,
        "audit_analysis",
        "이상 징후 확인 절차",
        {"신호 수": data["anomaly_count"], "위험도": data["risk_score"]},
        redis=redis,
        uid=actor.uuid,
    )
    return SrFormat.ok(data=data, message="이상 징후 검토를 완료했습니다.")
