import logging
import sqlite3

from fastapi import APIRouter, HTTPException, Path, Response, status

from labs.lab03 import repository
from labs.lab03.repository import ConflictError, NotFoundError
from labs.lab03.schemas import CategoryCreate, CategoryRead, ErrorResponse

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/categories", tags=["Categories"])


@router.get(
    "",
    response_model=list[CategoryRead],
    summary="Отримати список категорій",
)
def get_categories() -> list[CategoryRead]:
    """Повернути всі категорії, відсортовані за зростанням id."""
    try:
        return repository.list_categories()
    except sqlite3.Error as error:
        logger.exception("Помилка отримання категорій")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка сервера.",
        ) from error


@router.post(
    "",
    response_model=CategoryRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створити категорію",
    responses={409: {"model": ErrorResponse, "description": "Назва існує"}},
)
def create_category(payload: CategoryCreate) -> CategoryRead:
    """Створити нову категорію компонентів вебзастосунку."""
    try:
        return repository.create_category(payload.name)
    except ConflictError as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(error),
        ) from error
    except sqlite3.Error as error:
        logger.exception("Помилка створення категорії")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка сервера.",
        ) from error


@router.delete(
    "/{category_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Видалити порожню категорію",
    responses={
        404: {"model": ErrorResponse, "description": "Категорію не знайдено"},
        409: {"model": ErrorResponse, "description": "Категорія має записи"},
    },
)
def delete_category(
    category_id: int = Path(
        gt=0,
        description="Додатний ідентифікатор категорії.",
    ),
) -> Response:
    """Видалити категорію, якщо до неї не прив'язано жодного запису."""
    try:
        repository.delete_category(category_id)
    except NotFoundError as error:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(error),
        ) from error
    except ConflictError as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(error),
        ) from error
    except sqlite3.Error as error:
        logger.exception("Помилка видалення категорії")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка сервера.",
        ) from error
    return Response(status_code=status.HTTP_204_NO_CONTENT)
