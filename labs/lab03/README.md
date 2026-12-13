# Лабораторна робота №3

**Варіант 1:** Реєстр вразливостей вебзастосунку (FastAPI + SQLite)

- **Предметна область:** облік знахідок перевірки вебзастосунку.
- **Категорії:** `web`, `api`, `database`.
- **Поле `value`:** навчальна оцінка небезпеки вразливості (`float` / `REAL`), одиниця вимірювання — `score`, межі — `0..10` включно, поріг — `7.0`.
- **Допустимі статуси:** `new`, `in_progress`, `done`.

## Встановлення залежностей

Виконуйте команди з кореня репозиторію в активованому віртуальному середовищі:

```powershell
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Ініціалізація та початкове заповнення бази даних

```powershell
python -m labs.lab03.database
python -m labs.lab03.seed
```

Повторний запуск `python -m labs.lab03.seed` на непорожній базі пропускає вставку без створення дублікатів.

## Запуск Web API

```powershell
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
```

- Інтерактивна документація Swagger UI: `http://127.0.0.1:8000/docs`
- OpenAPI-схема: `http://127.0.0.1:8000/openapi.json`

## Приклади основних запитів

### Перевірка доступності та даних студента

```powershell
curl.exe -i "[http://127.0.0.1:8000/ping](http://127.0.0.1:8000/ping)"
curl.exe -i "[http://127.0.0.1:8000/student](http://127.0.0.1:8000/student)"
curl.exe -i "[http://127.0.0.1:8000/categories](http://127.0.0.1:8000/categories)"
```

### Фільтрація та пагінація записів

```powershell
curl.exe -i "[http://127.0.0.1:8000/records?category_id=1&status=new&limit=5&offset=0](http://127.0.0.1:8000/records?category_id=1&status=new&limit=5&offset=0)"
```

### Створення запису

```powershell
curl.exe -i -X POST "[http://127.0.0.1:8000/records](http://127.0.0.1:8000/records)" -H "Content-Type: application/json" -d "{\"code\":\"V01-TEST\",\"title\":\"Навчальна знахідка\",\"category_id\":1,\"value\":7.5,\"status\":\"new\"}"
```

### Перевірка атомарного скасування пакета (транзакція)

```powershell
curl.exe -i -X POST "[http://127.0.0.1:8000/records/bulk](http://127.0.0.1:8000/records/bulk)" -H "Content-Type: application/json" -d "[{\"code\":\"V01-ROLLBACK\",\"title\":\"Перший елемент\",\"category_id\":1,\"value\":4.0,\"status\":\"new\"},{\"code\":\"V01-01\",\"title\":\"Дублікат коду\",\"category_id\":2,\"value\":5.0,\"status\":\"new\"}]"
```

Очікується `409 Conflict`, запис `V01-ROLLBACK` не зберігається.