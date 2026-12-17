"""교사 전용 실적 심사/부여 DTO. 신청자의 예외 주장을 자동으로 승계하지 않습니다."""

from datetime import date
from decimal import Decimal
from typing import Annotated, Literal

from pydantic import Field, StringConstraints, field_serializer, model_validator

from schemas.common import StrictBaseModel
from schemas.volunteer_plans import Content, Hours, Organization, Title
from schemas.volunteer_records import Identifier, RecordView

Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255)]


class VerifiedExceptions(StrictBaseModel):
    verified_is_holiday: bool = False
    verified_has_no_classes: bool = False
    verified_special_reason: Reason | None = None


class RecordReview(VerifiedExceptions):
    status: Literal["APPROVED", "REJECTED"]
    version: Identifier
    approved_hours: Hours | None = None
    review_comment: Content | None = None

    @model_validator(mode="after")
    def decision_fields(self):
        if self.status == "APPROVED" and self.approved_hours is None:
            raise ValueError("승인 시 인정 시간이 필요합니다.")
        if self.status == "REJECTED" and (self.approved_hours is not None or self.review_comment is None):
            raise ValueError("반려 시 의견이 필요하며 인정 시간을 지정할 수 없습니다.")
        return self


class GrantActivity(VerifiedExceptions):
    title: Title
    location_type: Literal["INSCHOOL"] = "INSCHOOL"
    category: Literal["GENERAL", "ASSISTANT"]
    assistant_type: Literal["MEAL", "BROADCAST", "LIBRARY", "ENV"] | None = None
    organization: Organization
    activity_date: date
    approved_hours: Hours
    activity_content: Content

    @model_validator(mode="after")
    def assistant_fields(self):
        if (self.category == "ASSISTANT") != (self.assistant_type is not None):
            raise ValueError("도우미 활동에만 도우미 구분이 필요합니다.")
        return self


class RecordGrant(GrantActivity):
    student_id: Identifier


class RecordBatchGrant(GrantActivity):
    student_ids: list[Identifier] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def unique_students(self):
        if len(self.student_ids) != len(set(self.student_ids)):
            raise ValueError("중복 학생은 지정할 수 없습니다.")
        return self


class PenaltyCreate(StrictBaseModel):
    student_id: Identifier
    volunteer_hours: Hours
    activity_date: date
    reason: Content

    @model_validator(mode="after")
    def maximum_hours(self):
        if self.volunteer_hours > 8:
            raise ValueError("징계 이수 시간은 일일 8시간 이하여야 합니다.")
        return self


class BatchGrantView(StrictBaseModel):
    total_count: int
    success_count: int
    failure_count: int = 0
    records: list[RecordView]


class RecordReviewView(RecordView):
    student_cumulative_hours: Decimal

    @field_serializer("student_cumulative_hours", when_used="json", return_type=float)
    def json_cumulative(self, value: Decimal) -> float:
        return float(value)
