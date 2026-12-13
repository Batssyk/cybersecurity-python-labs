import sqlite3
from contextlib import closing
from typing import Any

from labs.lab03.database import get_connection


class RepositoryError(Exception):
    """Базова помилка шару доступу до даних."""


class NotFoundError(RepositoryError):
    """Сутність не знайдено в базі даних."""


class ConflictError(RepositoryError):
    """Порушення унікальності або обмеження цілісності."""


def _row_to_category(row: sqlite3.Row) -> dict[str, Any]:
    return {"id": row["id"], "name": row["name"]}


def _row_to_record(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "code": row["code"],
        "title": row["title"],
        "category_id": row["category_id"],
        "category_name": row["category_name"],
        "value": row["value"],
        "status": row["status"],
    }


def _fetch_record_by_id(
    connection: sqlite3.Connection,
    record_id: int,
) -> dict[str, Any] | None:
    row = connection.execute(
        "SELECT r.id, r.code, r.title, r.category_id, "
        "c.name AS category_name, r.value, r.status "
        "FROM records AS r "
        "JOIN categories AS c ON r.category_id = c.id "
        "WHERE r.id = ?",
        (record_id,),
    ).fetchone()
    return _row_to_record(row) if row is not None else None


def _category_exists(
    connection: sqlite3.Connection,
    category_id: int,
) -> bool:
    row = connection.execute(
        "SELECT 1 FROM categories WHERE id = ?",
        (category_id,),
    ).fetchone()
    return row is not None


def list_categories() -> list[dict[str, Any]]:
    """Повернути всі категорії за зростанням id."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT id, name FROM categories ORDER BY id ASC"
        ).fetchall()
        return [_row_to_category(row) for row in rows]


def create_category(name: str) -> dict[str, Any]:
    """Створити нову категорію."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                cursor = connection.execute(
                    "INSERT INTO categories (name) VALUES (?)",
                    (name,),
                )
                category_id = cursor.lastrowid
        except sqlite3.IntegrityError as error:
            raise ConflictError(f"Категорія з назвою '{name}' уже існує.") from error
        row = connection.execute(
            "SELECT id, name FROM categories WHERE id = ?",
            (category_id,),
        ).fetchone()
        return _row_to_category(row)


def delete_category(category_id: int) -> None:
    """Видалити порожню категорію за id."""
    with closing(get_connection()) as connection:
        try:
            with connection:
                if not _category_exists(connection, category_id):
                    raise NotFoundError(f"Категорію з id={category_id} не знайдено.")
                connection.execute(
                    "DELETE FROM categories WHERE id = ?",
                    (category_id,),
                )
        except sqlite3.IntegrityError as error:
            raise ConflictError(
                "Неможливо видалити категорію, яка містить записи."
            ) from error


def get_record(record_id: int) -> dict[str, Any]:
    """Отримати один запис за id разом із назвою категорії."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        record = _fetch_record_by_id(connection, record_id)
        if record is None:
            raise NotFoundError(f"Запис з id={record_id} не знайдено.")
        return record


def list_records(
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Повернути список записів із фільтрацією та пагінацією."""
    conditions: list[str] = []
    params: list[Any] = []

    if category_id is not None:
        conditions.append("r.category_id = ?")
        params.append(category_id)
    if status is not None:
        conditions.append("r.status = ?")
        params.append(status)
    if min_value is not None:
        conditions.append("r.value >= ?")
        params.append(min_value)
    if q is not None:
        conditions.append("instr(r.title, ?) > 0")
        params.append(q)

    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    query = (
        "SELECT r.id, r.code, r.title, r.category_id, "
        "c.name AS category_name, r.value, r.status "
        "FROM records AS r "
        "JOIN categories AS c ON r.category_id = c.id "
        f"{where_clause} "
        "ORDER BY r.id ASC "
        "LIMIT ? OFFSET ?"
    )
    params.extend([limit, offset])

    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(query, params).fetchall()
        return [_row_to_record(row) for row in rows]


def create_record(data: dict[str, Any]) -> dict[str, Any]:
    """Створити новий запис у таблиці records."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                if not _category_exists(connection, data["category_id"]):
                    raise NotFoundError(
                        f"Категорію з id={data['category_id']} не знайдено."
                    )
                cursor = connection.execute(
                    "INSERT INTO records "
                    "(code, title, category_id, value, status) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        data["code"],
                        data["title"],
                        data["category_id"],
                        data["value"],
                        data["status"],
                    ),
                )
                record_id = cursor.lastrowid
        except sqlite3.IntegrityError as error:
            raise ConflictError(
                f"Запис із кодом '{data['code']}' уже існує."
            ) from error
        record = _fetch_record_by_id(connection, int(record_id))
        if record is None:
            raise RepositoryError("Не вдалося прочитати створений запис.")
        return record


def replace_record(record_id: int, data: dict[str, Any]) -> dict[str, Any]:
    """Повністю замінити змінювані поля запису, зберігши id."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                existing = connection.execute(
                    "SELECT 1 FROM records WHERE id = ?",
                    (record_id,),
                ).fetchone()
                if existing is None:
                    raise NotFoundError(f"Запис з id={record_id} не знайдено.")
                if not _category_exists(connection, data["category_id"]):
                    raise NotFoundError(
                        f"Категорію з id={data['category_id']} не знайдено."
                    )
                connection.execute(
                    "UPDATE records "
                    "SET code = ?, title = ?, category_id = ?, "
                    "value = ?, status = ? "
                    "WHERE id = ?",
                    (
                        data["code"],
                        data["title"],
                        data["category_id"],
                        data["value"],
                        data["status"],
                        record_id,
                    ),
                )
        except sqlite3.IntegrityError as error:
            raise ConflictError(
                f"Запис із кодом '{data['code']}' уже існує."
            ) from error
        updated = _fetch_record_by_id(connection, record_id)
        if updated is None:
            raise NotFoundError(f"Запис з id={record_id} не знайдено.")
        return updated


def delete_record(record_id: int) -> None:
    """Видалити запис за id."""
    with closing(get_connection()) as connection, connection:
        cursor = connection.execute(
            "DELETE FROM records WHERE id = ?",
            (record_id,),
        )
        if cursor.rowcount == 0:
            raise NotFoundError(f"Запис з id={record_id} не знайдено.")


def create_records_bulk(
    records_data: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Атомарно додати пакет записів у межах однієї транзакції."""
    created_ids: list[int] = []
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        with connection:
            for item in records_data:
                if not _category_exists(connection, item["category_id"]):
                    raise NotFoundError(
                        f"Категорію з id={item['category_id']} не знайдено."
                    )
                try:
                    cursor = connection.execute(
                        "INSERT INTO records "
                        "(code, title, category_id, value, status) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (
                            item["code"],
                            item["title"],
                            item["category_id"],
                            item["value"],
                            item["status"],
                        ),
                    )
                except sqlite3.IntegrityError as error:
                    raise ConflictError(
                        f"Конфлікт унікальності для коду '{item['code']}'."
                    ) from error
                created_ids.append(int(cursor.lastrowid))

        created_records: list[dict[str, Any]] = []
        for rec_id in created_ids:
            record = _fetch_record_by_id(connection, rec_id)
            if record is not None:
                created_records.append(record)
        return created_records
