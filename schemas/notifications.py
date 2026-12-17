"""수신자 전용 알림 DTO. 다른 사용자의 UUID를 응답/입력에 노출하지 않습니다."""

from datetime import datetime
from typing import Literal

from pydantic import field_validator

from schemas.common import StrictBaseModel
from schemas.volunteer_plans import PlanView

Category = Literal["DEMERIT_ALERT", "SUBMISSION_REVIEW", "APPEAL", "VOLUNTEER", "PROMOTION", "SYSTEM"]


class NotificationView(StrictBaseModel):
    notification_id: int
    category: Category
    title: str
    message: str
    target_type: str | None
    target_id: str | None
    is_read: bool
    created_at: datetime
    read_at: datetime | None

    @field_validator("created_at", "read_at")
    @classmethod
    def kst(cls, value):
        return PlanView.normalize_kst(value)


class NotificationPage(StrictBaseModel):
    total: int
    items: list[NotificationView]


class NotificationsRead(StrictBaseModel):
    updated_count: int
