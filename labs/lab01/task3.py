import csv
import functools
import hashlib
import json
import os
from datetime import datetime

from shared.student import VARIANT_NUMBER

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
CSV_FILE = os.path.join(DATA_DIR, "users.csv")
JSON_LOG = os.path.join(DATA_DIR, "log.json")
MIN_PASSWORD_LENGTH = 12
PERSONAL_SALT = f"{VARIANT_NUMBER:05d}"


class ValidationError(Exception):
    pass


def generate_hash(password: str, salt: str = "00000") -> str:
    if not password or not salt:
        raise ValueError("Пароль або сіль не можуть бути порожніми.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(
            f"Довжина пароля має бути не менше {MIN_PASSWORD_LENGTH} символів."
        )
    combined = f"{password}{salt}".encode()
    return hashlib.sha3_512(combined).hexdigest()


def create_user(username: str, password: str) -> tuple[str, str]:
    hash_value = generate_hash(password, PERSONAL_SALT)
    return (username, hash_value)


def create_users(users_list: tuple[tuple[str, str], ...]) -> None:
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(CSV_FILE, mode="w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            for username, password in users_list:
                user_record = create_user(username, password)
                writer.writerow(user_record)
    except FileNotFoundError as error:
        print(f"Файл не знайдено: {error}")
    except PermissionError as error:
        print(f"Немає прав доступу до файлу: {error}")
    except OSError as error:
        print(f"Помилка введення/виведення: {error}")
    except (ValidationError, ValueError) as error:
        print(f"Помилка валідації при реєстрації: {error}")


def load_users_db() -> list[list[str]]:
    users_db: list[list[str]] = []
    try:
        with open(CSV_FILE, mode="r", encoding="utf-8") as file:
            reader = csv.reader(file)
            for row in reader:
                if len(row) == 2:
                    users_db.append(row)
    except FileNotFoundError as error:
        print(f"Базу даних не знайдено: {error}")
    except PermissionError as error:
        print(f"Немає прав на читання бази даних: {error}")
    except OSError as error:
        print(f"Помилка читання файлу: {error}")
    return users_db


def display_users_db(users_db: list[list[str]]) -> None:
    print(f"{'Логін':<15} | {'Хеш пароля (SHA3-512)'}")
    print("-" * 72)
    for username, password_hash in users_db:
        print(f"{username:<15} | {password_hash[:50]}...")


def log_event(func):
    @functools.wraps(func)
    def wrapper(username: str, password: str, *args, **kwargs):
        result_status = "failure"
        try:
            result = func(username, password, *args, **kwargs)
            if result:
                result_status = "success"
            return result
        finally:
            log_entry = {
                "event": "login",
                "user": username,
                "result": result_status,
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "args": list(args),
                "kwargs": kwargs,
            }
            try:
                os.makedirs(DATA_DIR, exist_ok=True)
                logs = []
                if os.path.exists(JSON_LOG):
                    with open(JSON_LOG, mode="r", encoding="utf-8") as file:
                        content = file.read().strip()
                        if content:
                            logs = json.loads(content)
                logs.append(log_entry)
                with open(JSON_LOG, mode="w", encoding="utf-8") as file:
                    json.dump(logs, file, indent=4, ensure_ascii=False)
            except FileNotFoundError as error:
                print(f"Файл логу не знайдено: {error}")
            except PermissionError as error:
                print(f"Немає прав доступу до логу: {error}")
            except OSError as error:
                print(f"Помилка запису логу: {error}")

    return wrapper


@log_event
def login(username: str, password: str) -> bool:
    if not username or not password:
        raise ValueError("Логін або пароль не можуть бути порожніми.")
    users_db = load_users_db()
    input_hash = generate_hash(password, PERSONAL_SALT)
    for db_user, db_hash in users_db:
        if db_user == username and db_hash == input_hash:
            return True
    return False


def main() -> None:
    users_to_register = (
        ("admin001", "AdminPass!2026"),
        ("analyst01", "CyberSec#1234"),
        ("manager02", "Manage$2026Pro"),
        ("operator03", "Oper@tor98765"),
        ("auditor04", "AuditLog!5432"),
        ("engineer05", "Engin33r@2026"),
        ("support06", "Supp0rt#Help1"),
        ("developer07", "DevCode$2026!"),
        ("tester08", "TestPass!8899"),
        ("guest09", "GuestAccess#12"),
    )

    create_users(users_to_register)
    users_db = load_users_db()
    display_users_db(users_db)

    print("\nПеревірка автентифікації:")
    test_attempts = [
        ("admin001", "AdminPass!2026"),
        ("admin001", "WrongPass!2026"),
        ("analyst01", "short"),
        ("", "AdminPass!2026"),
    ]
    for username, password in test_attempts:
        try:
            success = login(username, password)
            status = "Успішний вхід" if success else "Відмовлено у вході"
            print(f"user=[{username}] -> {status}")
        except ValidationError as error:
            print(f"user=[{username}] -> Помилка валідації: {error}")
        except ValueError as error:
            print(f"user=[{username}] -> Помилка значення: {error}")
        except FileNotFoundError as error:
            print(f"Файл не знайдено: {error}")
        except PermissionError as error:
            print(f"Помилка прав доступу: {error}")
        except OSError as error:
            print(f"Помилка файлу: {error}")


if __name__ == "__main__":
    main()
