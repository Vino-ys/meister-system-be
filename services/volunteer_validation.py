"""봉사 계획의 Decimal 시간 검증. 실적의 일별·학기 합산은 별도 검증 대상입니다."""

from datetime import date, timedelta
from decimal import Decimal

from core.exceptions import AppException, ErrorCode


def validate_plan_hours(
    *,
    start_date: date,
    end_date: date,
    hours: Decimal,
    is_holiday: bool,
    has_no_classes: bool,
    special_reason: str | None,
    category: str,
    limits: dict | None = None,
) -> None:
    limits = limits or {
        "holiday_daily_cap_hours": Decimal(8),
        "weekday_max_special_cap_hours": Decimal(8),
        "weekday_daily_cap_hours": Decimal(2),
        "assistant_semester_cap_hours": Decimal(20),
    }
    if not hours.is_finite() or hours <= 0 or hours % Decimal("0.5") != 0:
        raise AppException(ErrorCode.VALIDATION_ERROR)
    days = (end_date - start_date).days + 1
    if not 1 <= days <= 366:
        raise AppException(ErrorCode.VALIDATION_ERROR)
    # 날짜별 신청 시간이 없는 계획 단계에서는 기간 전체의 가능한 최대 예산만 확인합니다.
    # 실제 일일 합산 및 ASSISTANT 학기 합산은 실적 승인 단계에서 확인해야 합니다.
    capacity = Decimal(0)
    for offset in range(days):
        day = start_date + timedelta(days=offset)
        exception = is_holiday or has_no_classes or bool(special_reason and special_reason.strip())
        capacity += (
            limits["holiday_daily_cap_hours"]
            if day.weekday() >= 5 or is_holiday
            else (limits["weekday_max_special_cap_hours"] if exception else limits["weekday_daily_cap_hours"])
        )
    if hours > capacity:
        raise AppException(ErrorCode.VOLUNTEER_DAILY_LIMIT_EXCEEDED)
    if category == "ASSISTANT" and hours > limits["assistant_semester_cap_hours"]:
        raise AppException(ErrorCode.VOLUNTEER_ASSISTANT_SEMESTER_LIMIT_EXCEEDED)
