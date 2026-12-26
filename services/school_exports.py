import csv
from io import BytesIO, StringIO
from itertools import batched

from openpyxl import Workbook
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile

from core.audit import AuditAction
from core.exceptions import AppException, ErrorCode
from core.security import create_download_ticket
from core.security_utils import sanitize_excel_row
from core.storage import delete_upload_files_safely, save_upload_file, validate_file_path_under_root
from services.operations import operation
from services.partd_sessions import bind_export_session
from services.school_stats import overview


def stats_rows(year, students):
    yield ["학년도", "학년", "전체", "달성", "검토중", "미달성", "영역", "달성률(%)"]
    for grade in sorted({row["grade"] for row in students}):
        info = overview(year, [row for row in students if row["grade"] == grade])
        for area in info["area_stats"] or [{"area_name": "-", "pass_rate": 0}]:
            yield [
                year,
                grade,
                info["total_students"],
                info["certifiable_count"],
                info["reviewing_count"],
                info["unmet_count"],
                area["area_name"],
                area["pass_rate"],
            ]


def school_records(year, students):
    yield [
        "학년도",
        "학년",
        "반",
        "번호",
        "성명",
        "인증 상태",
        "영역별 성취도",
        "봉사시간",
        "세부능력 및 특기사항 검토용",
    ]
    for row in students:
        scores = ", ".join(f"{a['name']} {a['score']}점({a['grade']})" for a in row["areas"])
        yield [
            year,
            row["grade"],
            row["class_no"],
            row["number"],
            row["name"],
            row["cert_status"],
            scores,
            row["volunteer_hours"],
            row.get("comments", ""),
        ]


async def add_comments(cur, year_id, grade, class_no, students):
    await cur.execute(
        """SELECT b.student_id,b.teacher_comment FROM submissions b
        JOIN evaluation_items i ON i.item_id=b.item_id JOIN certification_areas a ON a.area_id=i.area_id
        JOIN student_academic_records r ON r.student_id=b.student_id AND r.year_id=COALESCE(b.activity_year_id,a.year_id)
        JOIN students s ON s.student_id=b.student_id LEFT JOIN users su ON su.uuid=s.uuid
        WHERE COALESCE(su.is_deleted,0)=0 AND COALESCE(s.is_deleted,0)=0 AND r.year_id=%s AND (%s IS NULL OR r.grade=%s) AND (%s IS NULL OR r.class=%s)
        AND b.status_code IN (3,7,8) AND COALESCE(b.is_deleted,0)=0 AND b.teacher_comment IS NOT NULL
        ORDER BY b.submission_id""",
        (year_id, grade, grade, class_no, class_no),
    )
    by_id = {row["student_id"]: row for row in students}
    for comment in await cur.fetchall():
        student = by_id.get(comment["student_id"])
        if student:
            student["comments"] = (student.get("comments", "") + " " + comment["teacher_comment"]).strip()[:32767]


# Predefined Korean CID font and Unicode CMap used by the statistics report.
_PDF_RESOURCES = b"""<< /Font << /F1 <<
    /Type /Font /Subtype /Type0 /BaseFont /HYSMyeongJo-Medium /Encoding /UniKS-UCS2-H
    /DescendantFonts [<< /Type /Font /Subtype /CIDFontType2 /BaseFont /HYSMyeongJo-Medium
        /CIDSystemInfo << /Registry (Adobe) /Ordering (Korea1) /Supplement 1 >>
        /FontDescriptor << /Type /FontDescriptor /FontName /HYSMyeongJo-Medium /Flags 6
            /FontBBox [0 -148 1001 880] /ItalicAngle 0 /Ascent 752 /Descent -271 /CapHeight 737 /StemV 58 >>
        /DW 1000 /W [1 5 500 6 [1000] 7 14 500 15 [300 500] 17 26 625 27 95 500]
    >>]
>> >> >>"""


def _write_stats_pdf(rows, buf):
    writer = PdfWriter()
    resources = DictionaryObject.read_from_stream(BytesIO(_PDF_RESOURCES), None)
    columns = (30, 90, 145, 205, 270, 340, 420, 740)
    for batch in batched(rows, 24):
        page = writer.add_blank_page(width=842, height=595)
        page[NameObject("/Resources")] = resources
        commands = ["BT /F1 11 Tf"]
        for index, row in enumerate(batch):
            for x, value in zip(columns, row, strict=True):
                # Only hex digits from each cell enter the content stream, never PDF operators.
                text = str(value).encode("utf-16-be").hex()
                commands.append(f"1 0 0 1 {x} {550 - 21 * index} Tm <{text}> Tj")
        commands.append("ET")
        content = DecodedStreamObject()
        content.set_data("\n".join(commands).encode("ascii"))
        page.replace_contents(content.flate_encode())
    writer.write(buf)


def render(rows, fmt):
    buf = BytesIO()
    if fmt == "csv":
        text = StringIO(newline="")
        csv.writer(text).writerows(sanitize_excel_row(r) for r in rows)
        return text.getvalue().encode("utf-8-sig")
    if fmt == "pdf":
        _write_stats_pdf(rows, buf)
    else:
        book = Workbook(write_only=True)
        sheet = book.create_sheet("인증 현황")
        for row in rows:
            sheet.append(sanitize_excel_row(row))
        book.save(buf)
    return buf.getvalue()


async def export(actor, redis, year, grade, students, fmt="xlsx", neis=False, *, ip):
    rows = school_records(year, students) if neis else stats_rows(year, students)
    content = await run_in_threadpool(render, rows, fmt)
    # The upload allowlist accepts UTF-8 text only as .txt. CSV is generated server-side.
    file = UploadFile(file=BytesIO(content), filename="report.txt" if fmt == "csv" else f"report.{fmt}")
    path = None
    issued = False
    try:
        saved = await save_upload_file(file, category="exports")
        path = saved["relative_path"]
        if fmt == "csv":
            # Only the CSV generated above receives a CSV filename, never a user-supplied file.
            csv_path = path.removesuffix(".txt") + ".csv"
            await run_in_threadpool(validate_file_path_under_root(path).rename, validate_file_path_under_root(csv_path))
            path = csv_path
        reason = "NEIS_EXPORT" if neis else "STATS_EXPORT"
        async with operation(actor, ip, AuditAction.FILE_DOWNLOAD_TICKET.value, "uploads", path, {"reason": reason}):
            ticket = await create_download_ticket(
                redis, actor.uuid, actor.role, path, ttl_seconds=60, actor_id=actor.id, reason=reason
            )
            await bind_export_session(redis, ticket, actor)
        issued = True
    except OSError as exc:
        raise AppException(ErrorCode.SERVICE_UNAVAILABLE) from exc
    finally:
        if path and not issued:
            await delete_upload_files_safely([path])
        await file.close()
    result = {"download_url": f"/api/v2/uploads/{path}?ticket={ticket}", "expires_in": 60}
    if neis:
        result["ticket"] = ticket
    else:
        label = f"{grade}학년" if grade else "전체"
        result.update(download_ticket=ticket, file_name=f"{year}학년도_{label}_마이스터역량인증통계.{fmt}")
    return result
