"""학생 독점 잠금 아래 누적 원액과 수신자별 임계 알림을 처리합니다."""

from asyncmy.cursors import DictCursor

from services.calculator import calculate_merit_totals


async def net_demerit(conn, sid, year_id):
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT type,points,is_reflected FROM merits WHERE student_id=%s AND year_id=%s
            AND COALESCE(is_deleted,FALSE)=FALSE""",
            (sid, year_id),
        )
        return calculate_merit_totals(list(await cur.fetchall()))["net"]


async def send_thresholds(conn, sid, year_id):
    async with conn.cursor(cursor=DictCursor) as cur:
        await cur.execute(
            """SELECT threshold_id,threshold_points,is_active FROM merit_alert_thresholds
            WHERE year_id=%s AND threshold_points IN (10,20) ORDER BY threshold_points""",
            (year_id,),
        )
        rules = await cur.fetchall()
        existing = {rule["threshold_points"] for rule in rules}
        for value, severity in ((10, "WARNING"), (20, "CRITICAL")):
            if value not in existing:
                await cur.execute(
                    """INSERT INTO merit_alert_thresholds
                    (year_id,threshold_points,alert_level,target_roles_json,message_template)
                    VALUES (%s,%s,%s,JSON_ARRAY('HOMEROOM'),'담당 학생의 벌점 단계를 확인해 주세요.')
                    ON DUPLICATE KEY UPDATE threshold_id=threshold_id""",
                    (year_id, value, severity),
                )
        if len(existing) < 2:
            await cur.execute(
                """SELECT threshold_id,threshold_points,is_active FROM merit_alert_thresholds
                WHERE year_id=%s AND threshold_points IN (10,20) ORDER BY threshold_points FOR SHARE""",
                (year_id,),
            )
            rules = await cur.fetchall()
    net = await net_demerit(conn, sid, year_id)
    level = None
    async with conn.cursor(cursor=DictCursor) as cur:
        thresholds = [rule for rule in rules if rule["is_active"] and rule["threshold_points"] <= net]
        if not thresholds:
            return net, False, None
        await cur.execute(
            """SELECT DISTINCT u.uuid FROM teachers t JOIN users u ON u.uuid=t.uuid
            WHERE COALESCE(t.is_deleted,FALSE)=FALSE AND u.is_deleted=FALSE AND u.role=1
            AND (EXISTS (SELECT 1 FROM teacher_yearly_assignments tya
                JOIN student_academic_records sar ON sar.year_id=tya.year_id AND sar.grade=tya.grade AND sar.`class`=tya.`class`
                WHERE tya.teacher_id=t.teachers_id AND tya.year_id=%s AND sar.student_id=%s
                AND tya.is_active=TRUE AND tya.position IN ('정담임','부담임'))
            OR EXISTS (SELECT 1 FROM teacher_delegated_permissions dp
                WHERE dp.teacher_id=t.teachers_id AND dp.permission_code='DEMERIT_ALERT_RECEIVER'))""",
            (year_id, sid),
        )
        recipients = await cur.fetchall()
        sent = False
        for threshold in thresholds:
            target = f"{sid}:{year_id}:{threshold['threshold_id']}"
            for recipient in recipients:
                await cur.execute(
                    """INSERT INTO notifications
                    (recipient_uuid,category,title,message,target_type,target_id)
                    SELECT %s,'DEMERIT_ALERT','벌점 단계 안내','알림 센터에서 벌점 단계 안내를 확인해 주세요.',
                        'MERIT_THRESHOLD',%s WHERE NOT EXISTS (
                        SELECT 1 FROM notifications WHERE recipient_uuid=%s
                        AND target_type='MERIT_THRESHOLD' AND target_id=%s)""",
                    (recipient["uuid"], target, recipient["uuid"], target),
                )
                if cur.rowcount:
                    sent = True
                    level = int(threshold["threshold_points"])
    return net, sent, level
