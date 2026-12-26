"""봉사 통계·연도별 상한의 공개 계약."""

from decimal import Decimal
from typing import Annotated

from pydantic import Field, computed_field, model_validator

from schemas.common import StrictBaseModel
from schemas.partc_common import JsonDecimal

GRADUATION_HOURS = Decimal(85)
Limit = Annotated[Decimal, Field(gt=0, max_digits=5, decimal_places=2, multiple_of=Decimal("0.5"))]


class CriteriaUpdate(StrictBaseModel):
    year: int = Field(ge=2000, le=2199)
    total_target_hours: Limit = GRADUATION_HOURS
    weekday_max_hours: Limit = Field(default=Decimal(2), le=2)
    weekday_reason_max_hours: Limit = Field(default=Decimal(8), le=8)
    holiday_max_hours: Limit = Field(default=Decimal(8), le=8)
    semester_assistant_max_hours: Limit = Field(default=Decimal(20), le=20)

    @model_validator(mode="after")
    def invariant(self):
        if self.total_target_hours != GRADUATION_HOURS:
            raise ValueError(f"졸업 누적 기준은 {GRADUATION_HOURS}시간입니다.")
        if self.weekday_max_hours > min(self.weekday_reason_max_hours, self.holiday_max_hours):
            raise ValueError("예외 상한은 기본 상한 이상이어야 합니다.")
        return self


class CriteriaView(StrictBaseModel):
    year: int
    graduation_goal_hours: JsonDecimal
    weekday_daily_cap_hours: JsonDecimal
    weekday_max_special_cap_hours: JsonDecimal
    holiday_daily_cap_hours: JsonDecimal
    assistant_semester_cap_hours: JsonDecimal


class SemesterHours(StrictBaseModel):
    year: int
    semester: int | None
    hours: JsonDecimal


class VolunteerStats(StrictBaseModel):
    student_id: int
    goal_hours: JsonDecimal
    cumulative_hours: JsonDecimal
    achievement_percentage: JsonDecimal
    is_satisfied: bool
    hours_needed: JsonDecimal
    by_source: dict[str, JsonDecimal]
    by_semester: list[SemesterHours]
    hours_by_year: dict[str, JsonDecimal]
    semester_assistant_hours: JsonDecimal
    disciplinary_hours: JsonDecimal

    @computed_field
    @property
    def target_hours(self) -> JsonDecimal:
        return self.goal_hours

    @computed_field
    @property
    def fulfillment_rate(self) -> JsonDecimal:
        return self.achievement_percentage

    @computed_field
    @property
    def is_85h_fulfilled(self) -> bool:
        return self.is_satisfied


class SummaryRow(StrictBaseModel):
    student_id: int
    name: str
    student_number: int
    cumulative_hours: JsonDecimal
    is_satisfied: bool
    hours_needed: JsonDecimal


class SummaryPage(StrictBaseModel):
    total: int
    items: list[SummaryRow]
