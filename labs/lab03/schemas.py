from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from labs.lab03.config import VALUE_MAX, VALUE_MIN

StatusType = Literal["new", "in_progress", "done"]


class PingResponse(BaseModel):
    status: str


class StudentResponse(BaseModel):
    student_name: str
    group_name: str
    variant_number: int


class ErrorResponse(BaseModel):
    detail: str


class CategoryCreate(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )
    name: str = Field(
        min_length=2,
        max_length=40,
        description="Унікальна назва категорії (2..40 символів).",
    )


class CategoryRead(CategoryCreate):
    id: int = Field(gt=0, description="Ідентифікатор категорії.")


class RecordCreate(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )
    code: str = Field(
        min_length=3,
        max_length=40,
        description="Унікальний код знахідки (3..40 символів).",
    )
    title: str = Field(
        min_length=3,
        max_length=120,
        description="Назва знахідки (3..120 символів).",
    )
    category_id: int = Field(
        gt=0,
        description="Ідентифікатор наявної категорії.",
    )
    value: float = Field(
        ge=VALUE_MIN,
        le=VALUE_MAX,
        allow_inf_nan=False,
        description="Оцінка небезпеки вразливості (score, 0..10).",
    )
    status: StatusType = Field(
        description="Стан опрацювання: new, in_progress або done.",
    )


class RecordReplace(RecordCreate):
    pass


class RecordRead(RecordCreate):
    id: int = Field(gt=0, description="Ідентифікатор запису.")
    category_name: str = Field(description="Назва пов'язаної категорії.")


class SeedCategory(CategoryCreate):
    id: int = Field(gt=0)


class SeedData(BaseModel):
    model_config = ConfigDict(extra="forbid")
    categories: list[SeedCategory] = Field(min_length=1)
    records: list[RecordCreate] = Field(min_length=1)
