import re
from uuid import uuid4

from core.exceptions import AppException, ErrorCode
from services.advice_provider import topics
from services.calculator import calculate_recommended_score
from services.operations import operation
from services.partd_dates import kst_today


async def candidates(cur, year_id, grade):
    await cur.execute(
        """SELECT i.item_id,i.name item_name,i.max_score,a.area_id,a.name area_name
        FROM evaluation_items i JOIN certification_areas a ON i.area_id=a.area_id
        WHERE a.year_id=%s AND i.is_active=TRUE AND i.is_temporary=FALSE AND i.name IS NOT NULL
        AND (%s IS NULL OR (a.grade IN (0,%s) AND COALESCE(i.target_grade,0) IN (0,%s)))
        ORDER BY a.display_order,i.display_order,i.item_id""",
        (year_id, grade, grade, grade),
    )
    return await cur.fetchall()


def classify(rows, message):
    terms = set(re.findall(r"[a-z0-9가-힣]{2,}", message.lower()))

    def relevance(row):
        name = row["item_name"].lower()
        words = set(re.findall(r"[a-z0-9가-힣]{2,}", name))
        matches = sum(word in message.lower() for word in words)
        overlap = len(set(topics(message)) & set(topics(name + row["area_name"])))
        return min(0.99, 0.8 * matches / max(1, len(words)) + 0.15 * overlap + 0.04 * len(words & terms))

    best = max(rows, key=relevance, default=None)
    confidence = round(relevance(best), 2) if best else 0
    if not confidence:
        best = {}
    return {
        "recommended_area_id": best.get("area_id"),
        "recommended_area_name": best.get("area_name"),
        "recommended_item_id": best.get("item_id"),
        "recommended_item_name": best.get("item_name"),
        "confidence": confidence,
        "reason": "활동 설명과 활성 평가 항목의 키워드를 대조했습니다."
        if confidence
        else "일치하는 활성 항목이 없습니다. 활동명과 취득 내용을 보완하세요.",
    }


def recommendations(sid, status, items):
    unmet = status["unmet_areas"]
    selected = []
    for area in status["areas"]:
        if area["name"] not in unmet:
            continue
        options = [i for i in items if i["area_id"] == area["area_id"]]
        if options:
            item = max(options, key=lambda i: i["max_score"] or 0)
            selected.append(
                {
                    "area_name": area["name"],
                    "item_name": item["item_name"],
                    "estimated_score": float(item["max_score"] or 0),
                    "guide": f"{item['item_name']} 활동의 인정 조건과 제출 서류를 확인하세요. 예상 점수는 항목 상한입니다.",
                }
            )
    return {"student_id": sid, "unmet_areas": unmet, "recommendations": selected}


async def eligible_student(cur, student_id, year_id):
    await cur.execute(
        """SELECT r.grade FROM student_academic_records r
        JOIN students s ON s.student_id=r.student_id
        LEFT JOIN users u ON u.uuid=s.uuid
        WHERE r.student_id=%s AND r.year_id=%s AND COALESCE(s.is_deleted,0)=0
          AND COALESCE(u.is_deleted,0)=0 AND s.enrollment_status IN ('ENROLLED','RETAINED')
          AND r.record_status IN ('ACTIVE','RETAINED','TRANSFERRED_IN')
          AND (s.retention_until IS NULL OR s.retention_until>=%s) FOR SHARE""",
        (student_id, year_id, kst_today()),
    )
    row = await cur.fetchone()
    if not row:
        raise AppException(ErrorCode.NOT_FOUND)
    return row["grade"]


async def draft(cur, sid, actor):
    await cur.execute(
        """SELECT b.detail,b.numeric_value,b.achieved_value,COALESCE(b.activity_grade,r.grade) AS activity_grade,b.activity_semester,
        i.item_id,i.name,i.rule_config,i.scoring_type,COALESCE(i.max_score,a.max_score) AS max_score,a.name area_name,
        (NULLIF(TRIM(b.file_path),'') IS NOT NULL OR NULLIF(TRIM(b.link_url),'') IS NOT NULL OR NOT i.requires_evidence) evidence
        FROM submissions b JOIN evaluation_items i ON i.item_id=b.item_id
        JOIN certification_areas a ON a.area_id=i.area_id
        JOIN students s ON s.student_id=b.student_id AND COALESCE(s.is_deleted,0)=0
        LEFT JOIN users su ON su.uuid=s.uuid
        JOIN student_academic_records r ON r.student_id=b.student_id
            AND r.year_id=COALESCE(b.activity_year_id,a.year_id)
        JOIN teacher_yearly_assignments t ON t.year_id=r.year_id AND t.grade=r.grade AND t.class=r.class
            AND t.is_active=TRUE AND t.position IN ('정담임','부담임')
        WHERE COALESCE(su.is_deleted,0)=0 AND b.submission_id=%s AND t.teacher_id=%s AND (s.retention_until IS NULL OR s.retention_until>=%s)
        AND COALESCE(b.is_deleted,0)=0 FOR SHARE""",
        (sid, actor.teachers_id, kst_today()),
    )
    sub = await cur.fetchone()
    if not sub:
        raise AppException(ErrorCode.NOT_FOUND)
    await cur.execute(
        """SELECT rule_type,condition_value,min_value,max_value,grade_label,score,extra_tag
        FROM scoring_rules WHERE item_id=%s AND target_grade IN (0,%s) AND target_semester IN (0,%s)
        ORDER BY sort_order,rule_id""",
        (sub["item_id"], sub["activity_grade"], sub["activity_semester"]),
    )
    rules = await cur.fetchall()
    score = calculate_recommended_score(
        sub["scoring_type"],
        sub["max_score"],
        sub["detail"],
        rules,
        sub["rule_config"],
        numeric_value=sub["numeric_value"],
        achieved_value=sub["achieved_value"],
    )
    approve = bool(sub["evidence"] and 0 < score <= (sub["max_score"] or 0))
    return {
        "submission_id": sid,
        "recommended_status": "APPROVED" if approve else "RESUBMIT",
        "recommended_score": score if approve else 0,
        "teacher_comment_draft": "증빙 원본과 기준을 대조한 뒤 승인 여부를 결정해 주세요."
        if approve
        else "증빙 자료와 배점 근거를 보완해 주세요.",
        "guideline_summary": f"{sub['area_name']} · {sub['name']} (최대 {sub['max_score']}점)",
    }


async def prior_topic(cur, actor, body):
    if not body.conversation_id:
        return []
    await cur.execute("""SELECT user_uuid FROM chat_conversations WHERE conversation_id=%s""", (body.conversation_id,))
    row = await cur.fetchone()
    if not row or row["user_uuid"] != actor.uuid:
        raise AppException(ErrorCode.FORBIDDEN)
    await cur.execute(
        """SELECT content FROM chat_messages WHERE conversation_id=%s AND sender_role='USER'
        ORDER BY message_id DESC LIMIT 1""",
        (body.conversation_id,),
    )
    previous = await cur.fetchone()
    return topics(previous["content"]) if previous else []


CHAT_MESSAGE_LIMIT = 1000


async def save_chat(actor, ip, body, data):
    key = body.conversation_id or str(uuid4())
    async with operation(actor, ip, "AI_CHAT_SAVE", "CONVERSATION", key) as (_, cur):
        if not body.conversation_id:
            await cur.execute(
                "INSERT INTO chat_conversations(conversation_id,user_uuid,title) VALUES(%s,%s,%s)",
                (key, actor.uuid, "인증 상담"),
            )
        else:
            await cur.execute("SELECT user_uuid FROM chat_conversations WHERE conversation_id=%s FOR UPDATE", (key,))
            row = await cur.fetchone()
            if not row or row["user_uuid"] != actor.uuid:
                raise AppException(ErrorCode.FORBIDDEN)
            await cur.execute("UPDATE chat_conversations SET updated_at=NOW() WHERE conversation_id=%s", (key,))
        await cur.execute(
            """INSERT INTO chat_messages(conversation_id,sender_role,content)
            VALUES(%s,'USER',%s),(%s,'ASSISTANT',%s)""",
            (key, body.message, key, data["reply"]),
        )
        await cur.execute(
            """SELECT m.message_id FROM chat_conversations c JOIN chat_messages m ON m.conversation_id=c.conversation_id
            WHERE c.user_uuid=%s ORDER BY m.message_id DESC LIMIT 1 OFFSET %s""",
            (actor.uuid, CHAT_MESSAGE_LIMIT),
        )
        cutoff = await cur.fetchone()
        if cutoff:
            await cur.execute(
                """DELETE m FROM chat_messages m JOIN chat_conversations c ON c.conversation_id=m.conversation_id
                WHERE c.user_uuid=%s AND m.message_id<=%s""",
                (actor.uuid, cutoff["message_id"]),
            )
            await cur.execute(
                """DELETE c FROM chat_conversations c LEFT JOIN chat_messages m ON m.conversation_id=c.conversation_id
                WHERE c.user_uuid=%s AND m.message_id IS NULL""",
                (actor.uuid,),
            )
    data["conversation_id"] = key
    return data


async def volunteer_totals(cur, year_id, sid=None, grade=None, class_no=None):
    await cur.execute(
        """SELECT s.student_id,s.name,COALESCE(SUM(v.approved_hours),0) hours
        FROM student_academic_records r JOIN students s ON s.student_id=r.student_id
        JOIN academic_years a ON a.year_id=r.year_id
        JOIN users u ON u.uuid=s.uuid AND u.is_deleted=FALSE
        LEFT JOIN volunteer_records v ON v.student_id=r.student_id AND v.status='APPROVED'
          AND v.is_counted_as_volunteer=TRUE AND v.is_disciplinary=FALSE AND COALESCE(v.is_deleted,0)=0
          AND v.year_id IN (SELECT year_id FROM academic_years WHERE year BETWEEN s.admission_year AND a.year)
        WHERE r.year_id=%s AND (%s IS NULL OR r.grade=%s) AND (%s IS NULL OR r.class=%s)
        AND (%s IS NULL OR r.student_id=%s) AND COALESCE(s.is_deleted,0)=0
        AND r.record_status IN ('ACTIVE','RETAINED','TRANSFERRED_IN')
        AND (s.retention_until IS NULL OR s.retention_until>=%s)
        AND s.enrollment_status IN ('ENROLLED','RETAINED') GROUP BY s.student_id,s.name ORDER BY s.student_id""",
        (year_id, grade, grade, class_no, class_no, sid, sid, kst_today()),
    )
    rows = await cur.fetchall()
    for row in rows:
        row["hours"] = float(row["hours"])
    return rows


DEFAULT_VOLUNTEER_GOAL_HOURS = 85.0


async def volunteer_goal(cur, year_id: int) -> float:
    await cur.execute("SELECT graduation_goal_hours FROM volunteer_criteria WHERE year_id=%s LIMIT 1", (year_id,))
    row = await cur.fetchone()
    if row and row.get("graduation_goal_hours") is not None:
        return float(row["graduation_goal_hours"])
    return DEFAULT_VOLUNTEER_GOAL_HOURS


def student_reply(status, hours, focus, goal_hours: float = DEFAULT_VOLUNTEER_GOAL_HOURS):
    parts = []
    if not focus or "봉사" in focus or "졸업" in focus:
        remaining = max(0, goal_hours - hours)
        parts.append(f"누적 인정 봉사시간은 {hours:g}시간입니다. 목표 {goal_hours:g}시간까지 {remaining:g}시간 남았습니다.")
    if "벌점" in focus:
        parts.append(f"올해 반영된 벌점은 {status['demerit_total']}점입니다.")
    areas = [a for a in status["areas"] if any(t in a["name"] for t in focus)] or status["areas"]
    parts.extend(f"{a['name']} {a['score']}점({a['grade']})" for a in areas)
    if status["pending_count"]:
        parts.append(f"아직 심사 중인 증빙이 {status['pending_count']}건 있습니다.")
    return " ".join(parts) or "현재 조회할 수 있는 인증 영역이 없습니다."


def report(info, grade, *, goal_hours: float = DEFAULT_VOLUNTEER_GOAL_HOURS, at_risk_count: int | None = None):
    label = f"{grade}학년" if grade else "전교"
    total = int(info.get("total_students") or 0)
    certified = int(info.get("certifiable_count") or 0)
    reviewing = int(info.get("reviewing_count") or 0)
    unmet = int(info.get("unmet_count") or 0)
    overall_rate = round((certified / total) * 100, 1) if total else 0.0
    sorted_areas = sorted(info.get("area_stats") or [], key=lambda r: r["pass_rate"])
    weak_areas = [a for a in sorted_areas if a["pass_rate"] < 100][:3]

    lines = [
        f"# {info['year']}학년도 {label} 인증 현황",
        "",
        "| 전체 학생 | 인증 달성 | 심사 중 | 미달성 | 달성률 |",
        "| ---: | ---: | ---: | ---: | ---: |",
        f"| {total}명 | {certified}명 | {reviewing}명 | {unmet}명 | {overall_rate}% |",
        "",
        "## 영역별 달성률",
    ]
    if sorted_areas:
        lines.extend(["| 인증 영역 | 달성률 | 상태 |", "| :--- | ---: | :--- |"])
        for area in sorted_areas:
            rate = area["pass_rate"]
            state = "양호" if rate >= 80 else ("주의" if rate >= 50 else "집중 지도")
            lines.append(f"| {area['area_name']} | {rate}% | {state} |")
    else:
        lines.append("- 등록된 인증 영역 통계가 없습니다.")

    lines.extend(["", "## 미달 영역 Top"])
    if weak_areas:
        for idx, area in enumerate(weak_areas, 1):
            lines.append(f"{idx}. **{area['area_name']}** — 달성률 {area['pass_rate']}% (보완 필요)")
    else:
        lines.append("- 모든 영역이 목표 달성률에 도달했습니다.")

    lines.extend(["", "## 위험군 및 지도 포인트"])
    if at_risk_count is not None:
        risk_threshold = goal_hours * 0.3
        lines.append(
            f"- 봉사 위험군(목표 {goal_hours:g}시간의 30%={risk_threshold:g}시간 미만): **{at_risk_count}명**"
        )
    if unmet:
        unmet_ratio = round((unmet / total) * 100, 1) if total else 0.0
        lines.append(f"- 미달성 학생 비중: **{unmet}명 ({unmet_ratio}%)** — 개별 미달 영역 우선 점검 필요")
    if reviewing:
        lines.append(f"- 심사 대기 건수 포함 학생: **{reviewing}명** — 증빙 적체 해소 시 달성률 상승 가능")
    if not unmet and not reviewing and not at_risk_count:
        lines.append("- 현재 즉시 개입이 필요한 위험군 지표가 없습니다.")

    lines.extend(["", "## 실행 제안"])
    if weak_areas:
        lines.append(f"- **{weak_areas[0]['area_name']}** 영역 중심의 집중 안내 및 추가 실적 기회를 우선 공지하세요.")
    if reviewing:
        lines.append("- 심사 중인 증빙 자료를 우선 처리해 확정 달성률 기준의 지도 대상을 좁히세요.")
    if unmet:
        lines.append(f"- 미달성 학생 대상으로 봉사 목표({goal_hours:g}시간) 및 미달 영역별 체크리스트 상담을 진행하세요.")
    if not weak_areas and not reviewing and not unmet:
        lines.append("- 현재 달성 수준을 유지하며 학년도 마감 전 최종 서류 무결성을 점검하세요.")
    return "\n".join(lines)
