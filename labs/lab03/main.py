import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from labs.lab03.config import APP_DESCRIPTION, APP_TITLE
from labs.lab03.database import initialize_database
from labs.lab03.routers.categories import router as categories_router
from labs.lab03.routers.records import router as records_router
from labs.lab03.schemas import PingResponse, StudentResponse
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Ініціалізувати таблиці SQLite під час старту застосунку."""
    initialize_database()
    yield


app = FastAPI(
    title=APP_TITLE,
    description=APP_DESCRIPTION,
    version="1.0.0",
    lifespan=lifespan,
)


@app.get(
    "/ping",
    response_model=PingResponse,
    tags=["System"],
    summary="Перевірка доступності API",
)
def ping() -> PingResponse:
    """Повернути статус доступності сервісу."""
    return PingResponse(status="ok")


@app.get(
    "/student",
    response_model=StudentResponse,
    tags=["System"],
    summary="Інформація про студента",
)
def get_student() -> StudentResponse:
    """Повернути дані студента з модуля shared/student.py."""
    return StudentResponse(
        student_name=STUDENT_NAME,
        group_name=GROUP_NAME,
        variant_number=VARIANT_NUMBER,
    )


app.include_router(categories_router)
app.include_router(records_router)
