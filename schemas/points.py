"""생활규정 및 상벌점. 부여 점수/교사/학년도는 서버가 결정합니다."""

from datetime import date
from decimal import Decimal
from typing import Annotated, Literal

from pydantic import Field, StringConstraints, computed_field, field_validator, model_validator
from pydantic.json_schema import SkipJsonSchema

from schemas.common import StrictBaseModel
from schemas.partc_common import JsonDecimal

RelatedArea = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
PointType = Literal["MERIT", "DEMERIT"]
Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=150)]
Code = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[A-Z0-9][A-Z0-9_-]{0,19}$")]
Points = Annotated[
    Decimal, Field(ge=Decimal("-999.99"), le=Decimal("999.99"), max_digits=5, decimal_places=2, allow_inf_nan=False)
]


class RuleCreate(StrictBaseModel):
    code: Code
    name: Name
    type: PointType
    points: Points
    description: Text | None = None
    related_area: RelatedArea | None = None
    is_active: bool = True


class RuleUpdate(StrictBaseModel):
    name: Name | None = None
    type: PointType | None = None
    points: Points | None = None
    description: Text | None = None
    related_area: RelatedArea | None = None
    is_active: bool | None = None

    @field_validator("name", "type", "points", "is_active", mode="before")
    @classmethod
    def nonnull(cls, value):
        if value is None:
            raise ValueError("수정 필드는 null을 허용하지 않습니다.")
        return value

    @model_validator(mode="after")
    def nonempty(self):
        if not self.model_fields_set:
            raise ValueError("수정할 필드를 지정하십시오.")
        return self


class RuleView(RuleCreate):
    points: JsonDecimal
    id: int
    year: int


class PointCreate(StrictBaseModel):
    student_id: int = Field(gt=0, le=2147483647)
    rule_code: Code
    reason: Text
    occurred_at: date
    related_area: RelatedArea | None = None


class PointUpdate(StrictBaseModel):
    version: int = Field(strict=True, ge=1, le=2147483647)
    points: Points | SkipJsonSchema[None] = None
    reason: Text | SkipJsonSchema[None] = None
    occurred_at: date | SkipJsonSchema[None] = None

    @field_validator("points", "reason", "occurred_at", mode="before")
    @classmethod
    def nonnull(cls, value):
        if value is None:
            raise ValueError("수정 필드는 null을 허용하지 않습니다.")
        return value

    @model_validator(mode="after")
    def nonempty(self):
        if not self.model_fields_set - {"version"}:
            raise ValueError("수정할 필드를 지정하십시오.")
        return self


class PointView(StrictBaseModel):
    version: int
    point_id: int
    student_id: int
    rule_name: str | None
    type: PointType
    points: JsonDecimal
    occurred_at: date
    assigned_by_name: str | None
    reason: str
    current_net_demerit: JsonDecimal = Decimal(0)
    threshold_alert_triggered: bool = False
    alert_level: int | None = None

    @computed_field
    @property
    def merits_point_id(self) -> int:
        return self.point_id


class PointPage(StrictBaseModel):
    total: int
    items: list[PointView]


class PointDeleted(StrictBaseModel):
    point_id: int
    deleted: bool = True


class ThresholdStudent(StrictBaseModel):
    student_id: int
    name: str
    student_number: int
    grade: int
    class_no: int
    net_demerit: JsonDecimal
    threshold_level: int
    last_demerit_date: date | None
    homeroom_notified: bool
