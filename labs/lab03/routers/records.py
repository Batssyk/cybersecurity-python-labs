import logging
import sqlite3
from typing import Annotated

from fastapi import APIRouter, Body, HTTPException, Path, Query, Response
from fastapi import status as http_status

from labs.lab03 import repository
from labs.lab03.config import (
    BULK_MAX_ITEMS,
    BULK_MIN_ITEMS,
    DEFAULT_LIMIT,
    MAX_LIMIT,
    VALUE_MAX,
    VALUE_MIN,
)
from labs.lab03.repository import ConflictError, NotFoundError
from labs.lab03.schemas import (
    ErrorResponse,
    RecordCreate,
    RecordRead,
    RecordReplace,
    StatusType,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/records", tags=["Records"])


@router.get(
    "",
    response_model=list[RecordRead],
    summary="Отримати список знахідок із фільтрами",
)
def get_records(
    category_id: int | None = Query(
        default=None,
        gt=0,
        description="Фільтр за id категорії.",
    ),
    status: Annotated[
        StatusType | None,
        Query(description="Фільтр за статусом опрацювання."),
    ] = None,
    min_value: float | None = Query(
        default=None,
        ge=VALUE_MIN,
        le=VALUE_MAX,
        allow_inf_nan=False,
        description="Мінімальна оцінка небезпеки (score, 0..10).",
    ),
    q: str | None = Query(
        default=None,
        min_length=1,
        max_length=120,
        description="Буквальний пошук підрядка в title (чутливий до регістру).",
    ),
    limit: int = Query(
        default=DEFAULT_LIMIT,
        ge=1,
        le=MAX_LIMIT,
        description="Максимальна кількість записів (1..100).",
    ),
    offset: int = Query(
        default=0,
        ge=0,
        description="Кількість пропущених записів (>=0).",
    ),
) -> list[RecordRead]:
    """Повернути записи з фільтрацією, об'єднаною через AND, та пагінацією."""
    try:
        return repository.list_records(
            category_id=category_id,
            status=status,
            min_value=min_value,
            q=q,
            limit=limit,
            offset=offset,
        )
    except sqlite3.Error as error:
        logger.exception("Помилка отримання списку записів")
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка сервера.",
        ) from error


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=http_status.HTTP_201_CREATED,
    summary="Пакетне атомарне створення записів",
    responses={
        404: {"model": ErrorResponse, "description": "Категорію не знайдено"},
        409: {"model": ErrorResponse, "description": "Дублікат коду запису"},
    },
)
def create_records_bulk(
    records: Annotated[
        list[RecordCreate],
        Body(
            min_length=BULK_MIN_ITEMS,
            max_length=BULK_MAX_ITEMS,
            description="JSON-масив від 1 до 100 записів.",
        ),
    ],
) -> list[RecordRead]:
    """Зберегти весь пакет записів в одній транзакції або скасувати все."""
    try:
        payload = [item.model_dump() for item in records]
        return repository.create_records_bulk(payload)
    except NotFoundError as error:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(error),
        ) from error
    except ConflictError as error:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=str(error),
        ) from error
    except sqlite3.Error as error:
        logger.exception("Помилка пакетного додавання записів")
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка сервера.",
        ) from error


@router.get(
    "/{record_id}",
    response_model=RecordRead,
    summary="Отримати один запис за id",
    responses={
        404: {"model": ErrorResponse, "description": "Запис не знайдено"},
    },
)
def get_record(
    record_id: int = Path(gt=0, description="Додатний ідентифікатор запису."),
) -> RecordRead:
    """Повернути конкретну знахідку за її id."""
    try:
        return repository.get_record(record_id)
    except NotFoundError as error:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(error),
        ) from error
    except sqlite3.Error as error:
        logger.exception("Помилка читання запису")
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка сервера.",
        ) from error


@router.post(
    "",
    response_model=RecordRead,
    status_code=http_status.HTTP_201_CREATED,
    summary="Створити новий запис",
    responses={
        404: {"model": ErrorResponse, "description": "Категорію не знайдено"},
        409: {"model": ErrorResponse, "description": "Код уже існує"},
    },
)
def create_record(payload: RecordCreate) -> RecordRead:
    """Додати нову знахідку перевірки вебзастосунку."""
    try:
        return repository.create_record(payload.model_dump())
    except NotFoundError as error:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(error),
        ) from error
    except ConflictError as error:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=str(error),
        ) from error
    except sqlite3.Error as error:
        logger.exception("Помилка створення запису")
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка сервера.",
        ) from error


@router.put(
    "/{record_id}",
    response_model=RecordRead,
    summary="Повністю замінити запис",
    responses={
        404: {
            "model": ErrorResponse,
            "description": "Запис або категорію не знайдено",
        },
        409: {"model": ErrorResponse, "description": "Конфлікт коду запису"},
    },
)
def replace_record(
    payload: RecordReplace,
    record_id: int = Path(gt=0, description="Додатний ідентифікатор запису."),
) -> RecordRead:
    """Замінити всі п'ять змінюваних полів наявного запису."""
    try:
        return repository.replace_record(record_id, payload.model_dump())
    except NotFoundError as error:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(error),
        ) from error
    except ConflictError as error:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=str(error),
        ) from error
    except sqlite3.Error as error:
        logger.exception("Помилка оновлення запису")
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка сервера.",
        ) from error


@router.delete(
    "/{record_id}",
    status_code=http_status.HTTP_204_NO_CONTENT,
    summary="Видалити запис",
    responses={
        404: {"model": ErrorResponse, "description": "Запис не знайдено"},
    },
)
def delete_record(
    record_id: int = Path(gt=0, description="Додатний ідентифікатор запису."),
) -> Response:
    """Видалити знахідку за id."""
    try:
        repository.delete_record(record_id)
    except NotFoundError as error:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(error),
        ) from error
    except sqlite3.Error as error:
        logger.exception("Помилка видалення запису")
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка сервера.",
        ) from error
    return Response(status_code=http_status.HTTP_204_NO_CONTENT)
