"""표준 1365/NEIS 교환 템플릿. 이름/학번 추측 매칭은 하지 않습니다."""

from datetime import date
from decimal import Decimal
from typing import Annotated, Literal

from pydantic import Field, StringConstraints

from schemas.common import StrictBaseModel
from schemas.volunteer_actions import VerifiedExceptions
from schemas.volunteer_plans import Organization, Title

SourceType = Literal["1365", "NEIS"]


class ImportRow(VerifiedExceptions):
    student_uid: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=30)]
    confirmation_number: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
    title: Title
    organization: Organization
    activity_date: date
    approved_hours: Annotated[Decimal, Field(gt=0, le=8, multiple_of=Decimal("0.5"), allow_inf_nan=False)]


class ImportErrorRow(StrictBaseModel):
    row: int
    reason: str


class ImportPreview(StrictBaseModel):
    preview_token: str
    total_rows: int
    valid_rows_count: int
    error_rows_count: int
    errors: list[ImportErrorRow]
    expires_in: int = 600


class ImportConfirm(StrictBaseModel):
    preview_token: Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]
    skip_errors: bool = False


class ImportResult(StrictBaseModel):
    applied_count: int
