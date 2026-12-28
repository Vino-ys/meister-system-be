from decimal import Decimal

from asyncmy.cursors import DictCursor
from asyncmy.errors import IntegrityError

from core.audit import record_audit_log
from core.database import restore_autocommit_or_close, rollback_or_close
from core.exceptions import AppException, ErrorCode
from schemas.criteria_area_updates import AreaDeleteView, AreaUpdateView, AreaWeightBatchView
from services.criteria_seed import OFFICIAL


async def create_area(conn, actor, year, body, ip_address):
    await conn.autocommit(False)
    try:
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute("SELECT year_id,status FROM academic_years WHERE year=%s FOR UPDATE", (year,))
            ay = await cur.fetchone()
            if not ay:
                raise AppException(ErrorCode.NOT_FOUND)
            if ay["status"] == "CLOSED":
                raise AppException(ErrorCode.INACTIVE_YEAR)
            await cur.execute(
                """SELECT COALESCE(MAX(display_order), 0) AS max_order
                FROM certification_areas WHERE year_id=%s AND grade=%s FOR UPDATE""",
                (ay["year_id"], body.grade),
            )
            order_row = await cur.fetchone()
            display_order = (
                body.display_order if body.display_order is not None else min(99, int(order_row["max_order"]) + 1)
            )
            ratio_pct = body.weight if body.weight is not None else Decimal(0)
            await cur.execute(
                """SELECT area_id FROM certification_areas
                WHERE year_id=%s AND grade=%s AND name=%s FOR UPDATE""",
                (ay["year_id"], body.grade, body.name),
            )
            if await cur.fetchone() is not None:
                raise AppException(ErrorCode.CONFLICT, "같은 학년도와 학년에 동일한 영역명이 있습니다.")
            await cur.execute(
                """INSERT INTO certification_areas (year_id,grade,name,ratio_pct,max_score,display_order,description)
                VALUES (%s,%s,%s,%s,%s,%s,%s)""",
                (ay["year_id"], body.grade, body.name, ratio_pct, body.max_score, display_order, body.description),
            )
            area_id = int(cur.lastrowid)
            result = AreaUpdateView(
                area_id=area_id,
                year=year,
                name=body.name,
                weight=ratio_pct,
                ratio=ratio_pct,
                max_score=body.max_score,
                display_order=display_order,
                description=body.description,
            )
        await record_audit_log(
            conn,
            actor=actor,
            action_type="CREATE_CERTIFICATION_AREA",
            target_type="certification_areas",
            target_id=area_id,
            ip_address=ip_address,
            details={"year": year, "grade": body.grade, "created": result.model_dump(mode="json")},
            raise_on_error=True,
        )
        await conn.commit()
        return result
    except IntegrityError as exc:
        await rollback_or_close(conn)
        if exc.args and exc.args[0] == 1062:
            raise AppException(ErrorCode.CONFLICT, "같은 학년도와 학년에 동일한 영역명이 있습니다.") from exc
        raise
    except BaseException:
        await rollback_or_close(conn)
        raise
    finally:
        await restore_autocommit_or_close(conn)


async def delete_area(conn, actor, area_id, ip_address):
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute("SELECT year_id,grade,name FROM certification_areas WHERE area_id=%s", (area_id,))
        reference = await cur.fetchone()
    if not reference:
        raise AppException(ErrorCode.NOT_FOUND)
    await conn.autocommit(False)
    try:
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute("SELECT year,status FROM academic_years WHERE year_id=%s FOR UPDATE", (reference["year_id"],))
            year = await cur.fetchone()
            if not year:
                raise AppException(ErrorCode.NOT_FOUND)
            if year["status"] == "CLOSED":
                raise AppException(ErrorCode.INACTIVE_YEAR)
            await cur.execute(
                """SELECT area_id,name,grade,ratio_pct,max_score,display_order,description
                FROM certification_areas WHERE area_id=%s FOR UPDATE""",
                (area_id,),
            )
            previous = await cur.fetchone()
            if previous is None:
                raise AppException(ErrorCode.NOT_FOUND)
            await cur.execute(
                """SELECT COUNT(*) AS total FROM submissions s
                JOIN evaluation_items i ON i.item_id=s.item_id
                WHERE i.area_id=%s AND COALESCE(s.is_deleted,FALSE)=FALSE""",
                (area_id,),
            )
            if int((await cur.fetchone())["total"]) > 0:
                raise AppException(ErrorCode.CONFLICT, "해당 영역에 제출된 실적이 있어 삭제할 수 없습니다.")
            await cur.execute(
                """SELECT COUNT(*) AS total FROM merits
                WHERE year_id=%s AND related_area=%s AND COALESCE(is_deleted,FALSE)=FALSE""",
                (reference["year_id"], previous["name"]),
            )
            if int((await cur.fetchone())["total"]) > 0:
                raise AppException(ErrorCode.CONFLICT, "해당 영역을 참조하는 상벌점이 있어 삭제할 수 없습니다.")
            await cur.execute(
                "SELECT item_id FROM evaluation_items WHERE area_id=%s FOR UPDATE", (area_id,)
            )
            item_ids = [int(row["item_id"]) for row in await cur.fetchall()]
            if item_ids:
                placeholders = ",".join(["%s"] * len(item_ids))
                await cur.execute(
                    f"DELETE FROM scoring_rules WHERE item_id IN ({placeholders})", tuple(item_ids)
                )
                await cur.execute(
                    f"DELETE FROM evaluation_items WHERE item_id IN ({placeholders})", tuple(item_ids)
                )
            await cur.execute(
                "DELETE FROM area_grade_thresholds WHERE year_id=%s AND area_id=%s",
                (reference["year_id"], area_id),
            )
            await cur.execute("DELETE FROM certification_areas WHERE area_id=%s", (area_id,))
            result = AreaDeleteView(area_id=area_id, year=year["year"], name=previous["name"], deleted=True)
        await record_audit_log(
            conn,
            actor=actor,
            action_type="DELETE_CERTIFICATION_AREA",
            target_type="certification_areas",
            target_id=area_id,
            ip_address=ip_address,
            details={"previous": previous, "deleted_item_count": len(item_ids)},
            raise_on_error=True,
        )
        await conn.commit()
        return result
    except BaseException:
        await rollback_or_close(conn)
        raise
    finally:
        await restore_autocommit_or_close(conn)


async def update_area(conn, actor, area_id, body, ip_address):
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute("SELECT year_id,grade FROM certification_areas WHERE area_id=%s", (area_id,))
        reference = await cur.fetchone()
    if not reference:
        raise AppException(ErrorCode.NOT_FOUND)
    await conn.autocommit(False)
    try:
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute("SELECT year,status FROM academic_years WHERE year_id=%s FOR UPDATE", (reference["year_id"],))
            year = await cur.fetchone()
            if not year:
                raise AppException(ErrorCode.NOT_FOUND)
            if year["status"] == "CLOSED":
                raise AppException(ErrorCode.INACTIVE_YEAR)
            await cur.execute(
                """SELECT area_id,name,ratio_pct,max_score,display_order,description
                FROM certification_areas WHERE year_id=%s AND grade=%s ORDER BY area_id FOR UPDATE""",
                (reference["year_id"], reference["grade"]),
            )
            areas = await cur.fetchall()
            previous = next((row for row in areas if row["area_id"] == area_id), None)
            if previous is None:
                raise AppException(ErrorCode.NOT_FOUND)
            updated = dict(previous)
            for field in ("name", "max_score", "description"):
                if field in body.model_fields_set:
                    updated[field] = getattr(body, field)
            if body.weight is not None or body.ratio is not None:
                updated["ratio_pct"] = body.weight if body.weight is not None else body.ratio
            official = {name: Decimal(score) for name, _, score in OFFICIAL}
            if (
                body.model_fields_set & {"weight", "ratio", "max_score"}
                and len(areas) == 5
                and any(row["ratio_pct"] is not None for row in areas)
            ):
                candidate = [updated if row["area_id"] == area_id else row for row in areas]
                if (
                    any(row["ratio_pct"] is None for row in candidate)
                    or sum((row["ratio_pct"] for row in candidate), Decimal(0)) != 100
                    or sum((row["max_score"] for row in candidate), Decimal(0)) != 900
                ):
                    raise AppException(ErrorCode.VALIDATION_ERROR, "5개 영역 비율 100%·만점 900점이 필요합니다.")
            if previous["name"] in official and (
                updated["name"] != previous["name"] or updated["max_score"] != official[previous["name"]]
            ):
                raise AppException(ErrorCode.CONFLICT, "공식 영역 이름과 만점은 변경할 수 없습니다.")
            if updated["name"] != previous["name"]:
                await cur.execute(
                    """SELECT COUNT(*) AS total FROM merits WHERE year_id=%s AND related_area=%s
                    AND COALESCE(is_deleted,FALSE)=FALSE""", (reference["year_id"], previous["name"]),
                )
                if (await cur.fetchone())["total"]:
                    raise AppException(ErrorCode.CONFLICT, "기존 상벌점의 영역 연결을 먼저 검토해야 합니다.")
            await cur.execute(
                """UPDATE certification_areas SET name=%s,ratio_pct=%s,max_score=%s,description=%s
                WHERE area_id=%s""", (updated["name"], updated["ratio_pct"], updated["max_score"], updated["description"], area_id),
            )
            result = AreaUpdateView(area_id=area_id,year=year["year"],name=updated["name"],
                weight=updated["ratio_pct"],ratio=updated["ratio_pct"],max_score=updated["max_score"],
                display_order=updated["display_order"],description=updated["description"])
        await record_audit_log(
            conn,actor=actor,action_type="UPDATE_CERTIFICATION_AREA",target_type="certification_areas",target_id=area_id,
            ip_address=ip_address,details={"previous":previous,"updated":result.model_dump(mode="json")},raise_on_error=True,
        )
        await conn.commit()
        return result
    except IntegrityError as exc:
        await rollback_or_close(conn)
        if exc.args and exc.args[0] == 1062:
            raise AppException(ErrorCode.CONFLICT, "같은 학년도와 학년에 동일한 영역명이 있습니다.") from exc
        raise
    except BaseException:
        await rollback_or_close(conn)
        raise
    finally:
        await restore_autocommit_or_close(conn)


async def update_area_weights(conn, actor, year, grade, body, ip_address):
    await conn.autocommit(False)
    try:
        async with conn.cursor(cursor=DictCursor) as cur:
            await cur.execute("SELECT year_id,status FROM academic_years WHERE year=%s FOR UPDATE", (year,))
            academic_year = await cur.fetchone()
            if not academic_year:
                raise AppException(ErrorCode.NOT_FOUND)
            if academic_year["status"] == "CLOSED":
                raise AppException(ErrorCode.INACTIVE_YEAR)
            await cur.execute(
                """SELECT area_id,ratio_pct FROM certification_areas
                WHERE year_id=%s AND grade=%s ORDER BY area_id FOR UPDATE""",
                (academic_year["year_id"], grade),
            )
            previous = await cur.fetchall()
            weights = {entry.area_id: entry.weight for entry in body.areas}
            if len(previous) != 5 or {area["area_id"] for area in previous} != set(weights):
                raise AppException(ErrorCode.VALIDATION_ERROR, "해당 학년의 5개 영역을 모두 지정해야 합니다.")
            for area in previous:
                await cur.execute(
                    "UPDATE certification_areas SET ratio_pct=%s WHERE area_id=%s",
                    (weights[area["area_id"]], area["area_id"]),
                )
            await record_audit_log(
                conn, actor=actor, action_type="UPDATE_CERTIFICATION_AREA", target_type="academic_years",
                target_id=academic_year["year_id"], ip_address=ip_address,
                details={"grade": grade, "previous": [
                    {"area_id": row["area_id"], "weight": str(row["ratio_pct"])} for row in previous
                ], "updated": body.model_dump(mode="json")}, raise_on_error=True,
            )
        await conn.commit()
        return AreaWeightBatchView(year=year, grade=grade, areas=body.areas)
    except BaseException:
        await rollback_or_close(conn)
        raise
    finally:
        await restore_autocommit_or_close(conn)
