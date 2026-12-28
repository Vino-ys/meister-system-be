from decimal import Decimal

from pydantic import Field, field_serializer, model_validator

from schemas.common import StrictBaseModel


class AreaCreate(StrictBaseModel):
    name: str = Field(min_length=1, max_length=60, pattern=r"\S")
    grade: int = Field(default=0, ge=0, le=3)
    max_score: Decimal = Field(gt=0, le=999.99, max_digits=5, decimal_places=2)
    weight: Decimal | None = Field(default=None, ge=0, le=100, decimal_places=2)
    ratio: Decimal | None = Field(default=None, ge=0, le=100, decimal_places=2)
    display_order: int | None = Field(default=None, ge=0, le=99)
    description: str | None = Field(default=None, max_length=5000)

    @model_validator(mode="after")
    def validate_weight_alias(self):
        if self.weight is not None and self.ratio is not None and self.weight != self.ratio:
            raise ValueError("weight와 ratio가 함께 있으면 같은 백분율이어야 합니다.")
        if self.weight is None and self.ratio is None:
            self.weight = Decimal(0)
            self.ratio = Decimal(0)
        elif self.weight is None:
            self.weight = self.ratio
        else:
            self.ratio = self.weight
        self.name = self.name.strip()
        return self


class AreaDeleteView(StrictBaseModel):
    area_id: int
    year: int
    name: str
    deleted: bool = True


class AreaUpdate(StrictBaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=60, pattern=r"\S")
    weight: Decimal | None = Field(default=None, ge=0, le=100, decimal_places=2)
    ratio: Decimal | None = Field(default=None, ge=0, le=100, decimal_places=2)
    max_score: Decimal | None = Field(default=None, ge=0, le=9999.99, max_digits=6, decimal_places=2)
    description: str | None = Field(default=None, max_length=5000)

    @model_validator(mode="after")
    def compatible_fields(self):
        if not self.model_fields_set:
            raise ValueError("수정할 필드가 필요합니다.")
        for field in self.model_fields_set - {"description"}:
            if getattr(self, field) is None:
                raise ValueError("이름·비율·만점은 NULL로 변경할 수 없습니다.")
        if self.weight is not None and self.ratio is not None and self.weight != self.ratio:
            raise ValueError("weight와 ratio가 함께 있으면 같은 백분율이어야 합니다.")
        return self


class AreaUpdateView(StrictBaseModel):
    area_id: int
    year: int
    name: str
    weight: Decimal | None
    ratio: Decimal | None
    max_score: Decimal
    display_order: int
    description: str | None

    @field_serializer("weight", "ratio", "max_score", when_used="json")
    def number(self, value):
        return float(value) if value is not None else None


class AreaWeightEntry(StrictBaseModel):
    area_id: int = Field(ge=1, le=2147483647)
    weight: Decimal = Field(ge=0, le=100, decimal_places=2)


class AreaWeightBatch(StrictBaseModel):
    areas: list[AreaWeightEntry] = Field(min_length=5, max_length=5)

    @model_validator(mode="after")
    def validate_areas(self):
        if len({area.area_id for area in self.areas}) != 5:
            raise ValueError("영역 ID가 중복되었습니다.")
        if sum((area.weight for area in self.areas), Decimal(0)) != 100:
            raise ValueError("영역 비율 합계는 100%여야 합니다.")
        return self


class AreaWeightBatchView(StrictBaseModel):
    year: int
    grade: int
    areas: list[AreaWeightEntry]
