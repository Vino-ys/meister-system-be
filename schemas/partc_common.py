"""Decimal 계산과 JSON 숫자 표현을 분리합니다."""

from decimal import Decimal
from typing import Annotated

from pydantic import PlainSerializer

JsonDecimal = Annotated[Decimal, PlainSerializer(float, return_type=float, when_used="json")]
