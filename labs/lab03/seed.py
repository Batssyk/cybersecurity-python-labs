import json
import logging
import sqlite3
import sys
from contextlib import closing

from pydantic import ValidationError

from labs.lab03.database import BASE_DIR, get_connection, initialize_database
from labs.lab03.schemas import SeedData

SEED_PATH = BASE_DIR / "data" / "seed.json"
logger = logging.getLogger(__name__)


def load_seed_data() -> SeedData:
    """Прочитати та провалідувати початкові дані із seed.json."""
    raw_content = SEED_PATH.read_text(encoding="utf-8")
    parsed = json.loads(raw_content)
    return SeedData.model_validate(parsed)


def seed_database() -> int:
    """Заповнити порожню базу навчальними даними в одній транзакції."""
    try:
        initialize_database()
        data = load_seed_data()
    except FileNotFoundError:
        print(f"Помилка: файл початкових даних не знайдено ({SEED_PATH}).")
        return 1
    except json.JSONDecodeError as error:
        print(f"Помилка формату JSON у seed.json: {error}")
        return 1
    except ValidationError as error:
        print(f"Помилка валідації початкових даних:\n{error}")
        return 1
    except sqlite3.Error as error:
        logger.exception("Помилка ініціалізації бази даних")
        print(f"Помилка ініціалізації бази даних: {error}")
        return 1

    with closing(get_connection()) as connection:
        cat_count = connection.execute("SELECT COUNT(*) FROM categories").fetchone()[0]
        rec_count = connection.execute("SELECT COUNT(*) FROM records").fetchone()[0]

        if cat_count > 0 or rec_count > 0:
            print(
                f"База даних уже містить дані (категорій: {cat_count}, "
                f"записів: {rec_count}). Повторне заповнення пропущено."
            )
            return 0

        try:
            with connection:
                connection.executemany(
                    "INSERT INTO categories (id, name) VALUES (?, ?)",
                    [(cat.id, cat.name) for cat in data.categories],
                )
                connection.executemany(
                    "INSERT INTO records "
                    "(code, title, category_id, value, status) "
                    "VALUES (?, ?, ?, ?, ?)",
                    [
                        (
                            rec.code,
                            rec.title,
                            rec.category_id,
                            rec.value,
                            rec.status,
                        )
                        for rec in data.records
                    ],
                )
        except sqlite3.Error as error:
            logger.exception("Помилка транзакції початкового заповнення")
            print(f"Помилка вставки початкових даних; усі зміни скасовано: {error}")
            return 1

    print(
        f"Базу успішно заповнено: додано {len(data.categories)} категорій "
        f"та {len(data.records)} записів."
    )
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    sys.exit(seed_database())
