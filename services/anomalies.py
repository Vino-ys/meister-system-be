"""Deterministic flags for manual review. No automatic sanctions or grade changes."""

from core.exceptions import AppException, ErrorCode
from core.security_utils import mask_name
from services.partd_dates import kst_today

MAX_ROWS = 10000


async def audit(cur, year_id, body):
    today = kst_today()
    await cur.execute(
        """SELECT b.submission_id,s.name student_name,i.name item_name,IF(t.is_deleted OR tu.is_deleted,NULL,t.name) reviewer_name,
        i.max_score,b.granted_score,i.is_active,b.status_code,
        TIMESTAMPDIFF(MICROSECOND,b.created_at,b.reviewed_at) elapsed,
        CASE WHEN NULLIF(TRIM(b.file_path),'') IS NOT NULL
            THEN COUNT(*) OVER (PARTITION BY CAST(TRIM(b.file_path) AS BINARY)) ELSE 0 END file_copies,
        CASE WHEN NULLIF(TRIM(b.link_url),'') IS NOT NULL
            THEN COUNT(*) OVER (PARTITION BY CAST(TRIM(b.link_url) AS BINARY)) ELSE 0 END link_copies
        FROM submissions b JOIN evaluation_items i ON i.item_id=b.item_id
        JOIN certification_areas a ON a.area_id=i.area_id JOIN students s ON s.student_id=b.student_id LEFT JOIN users su ON su.uuid=s.uuid
        LEFT JOIN teachers t ON t.teachers_id=b.reviewer_id LEFT JOIN users tu ON tu.uuid=t.uuid
        WHERE COALESCE(b.activity_year_id,a.year_id)=%s AND COALESCE(b.is_deleted,0)=0
        AND COALESCE(s.is_deleted,0)=0 AND COALESCE(su.is_deleted,0)=0 AND (s.retention_until IS NULL OR s.retention_until>=%s)
        ORDER BY b.submission_id LIMIT %s""",
        (year_id, today, MAX_ROWS + 1),
    )
    rows = await cur.fetchall()
    if len(rows) > MAX_ROWS:
        raise AppException(ErrorCode.VALIDATION_ERROR, "분석 가능 건수를 초과했습니다.")
    flags = []

    def flag(row, kind, confidence, reason):
        if confidence >= body.threshold:
            flags.append(
                {
                    "type": kind,
                    "submission_id": row["submission_id"],
                    "student_name": mask_name(row["student_name"]),
                    "item_name": row["item_name"],
                    "reason": reason,
                    "reviewer_name": mask_name(row["reviewer_name"]) if row["reviewer_name"] else None,
                    "confidence": confidence,
                }
            )

    for row in rows:
        if row["file_copies"] > 1 or row["link_copies"] > 1:
            flag(row, "DUPLICATE_EVIDENCE", 0.85, "같은 파일 경로나 링크가 반복됐습니다.")
        if row["status_code"] not in (3, 7, 8):
            continue
        if row["max_score"] is not None and (row["granted_score"] or 0) > row["max_score"]:
            flag(row, "EXCEEDED_MAX_SCORE", 1.0, "부여 점수가 항목 만점을 초과했습니다.")
        if not row["is_active"]:
            flag(row, "INACTIVE_ITEM", 0.9, "현재 비활성인 항목의 승인 기록입니다.")
        if row["elapsed"] is not None and 0 <= row["elapsed"] <= 3000000:
            flag(row, "RAPID_APPROVAL", 0.92, "제출 후 3초 이내 승인됐습니다.")
    await cur.execute(
        """SELECT NULL submission_id,s.name student_name,'상벌점' item_name,IF(t.is_deleted OR tu.is_deleted,NULL,t.name) reviewer_name
        FROM merits m JOIN students s ON m.student_id=s.student_id LEFT JOIN users su ON su.uuid=s.uuid JOIN teachers t ON t.teachers_id=m.teachers_id LEFT JOIN users tu ON tu.uuid=t.uuid
        WHERE m.year_id=%s AND COALESCE(m.is_deleted,0)=0 AND COALESCE(s.is_deleted,0)=0 AND COALESCE(su.is_deleted,0)=0
        AND (s.retention_until IS NULL OR s.retention_until>=%s)
        GROUP BY m.student_id,s.name,m.teachers_id,t.name,t.is_deleted,tu.is_deleted,m.type,m.occurred_at
        HAVING COUNT(*)>=2 AND SUM(ABS(m.points))>=20 ORDER BY m.student_id,m.teachers_id,m.occurred_at,m.type LIMIT %s""",
        (year_id, today, MAX_ROWS + 1),
    )
    groups = await cur.fetchall()
    if len(groups) > MAX_ROWS:
        raise AppException(ErrorCode.VALIDATION_ERROR, "분석 가능 건수를 초과했습니다.")
    for group in groups:
        flag(
            group,
            "EXCESSIVE_POINTS",
            0.8,
            "동일 교사가 하루에 같은 학생에게 같은 유형의 상벌점을 여러 건, 합계 20점 이상 부여했습니다.",
        )
    flags.sort(key=lambda f: -f["confidence"])
    total = len(rows) + len(groups)
    distinct = len({f["submission_id"] for f in flags if f["submission_id"] is not None}) + sum(
        f["submission_id"] is None for f in flags
    )
    return {
        "year": body.year,
        "risk_score": round(distinct * 100 / max(total, 1), 2),
        "anomaly_count": len(flags),
        "anomalies": flags[: body.limit],
        "audit_analysis": f"증빙 {len(rows)}건 및 상벌점을 점검했습니다. 검토 대상 징후는 {len(flags)}건입니다. 원자료를 대조해 주세요.",
    }
