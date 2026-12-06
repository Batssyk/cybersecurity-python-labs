# Лабораторна робота №2

**Варіант 1:** Аналізатор журналів веб-сервера (Nginx/Apache Access Log)

## Встановлення залежностей

Виконуйте команди з кореня репозиторію в активованому віртуальному середовищі з ЛР №1:

```powershell
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Структура вхідних даних (`lab2_data.zip`)

Каталог `data_v01` із архіву `lab2_data.zip` розміщено в `labs/lab02/data/`:

```text
labs/lab02/data/
└── data_v01/
    └── access.log
```

## Приклади запуску

### 1. Демонстрація Завдання 1 (ООП)

```powershell
python -m labs.lab02.main demo
```

### 2. Аналіз журналу веб-сервера (Завдання 2 — JSON)

```powershell
python -m labs.lab02.main analyze --log-file labs/lab02/data/data_v01/access.log --output labs/lab02/data/web_analysis_report.json --min-status 400 --top 5 --format json
```

### 3. Аналіз із фільтрацією за часовим інтервалом та експортом у CSV

```powershell
python -m labs.lab02.main analyze --log-file labs/lab02/data/data_v01/access.log --output labs/lab02/data/web_analysis_report.csv --min-status 400 --top 3 --format csv --start-time "2026-09-27 18:00:00" --end-time "2026-09-27 19:10:00"
```

## Параметри CLI команди `analyze`

- `--log-file` (обов'язковий) — шлях до файлу `access.log`.
- `--output` — шлях до вихідного файлу звіту (за замовчуванням `labs/lab02/data/web_analysis_report.json`).
- `--min-status` — мінімальний код HTTP-помилки в межах `100..599` (за замовчуванням `400`).
- `--top` — кількість IP-адрес у рейтингу помилок, додатне ціле число (за замовчуванням `5`).
- `--format` — формат збереження звіту: `json` або `csv` (за замовчуванням `json`).
- `--start-time` — початок часового вікна у форматі `YYYY-MM-DD HH:MM:SS` (необов'язковий).
- `--end-time` — кінець часового вікна у форматі `YYYY-MM-DD HH:MM:SS` (необов'язковий).

## Поведінка при помилках

- Якщо файл `--log-file` не існує або шлях вказує на директорію, утиліта логує `[ERROR]` і завершується з кодом повернення `1`.
- Некоректні значення `--min-status`, `--top`, `--format` або дат відхиляються на етапі валідації `argparse` із підказкою.
- Якщо `--start-time` пізніше за `--end-time`, виводиться `[ERROR]` і програма завершується з кодом `1`.
- Пошкоджені рядки у лог-файлі пропускаються з попередженням `[WARNING]` без аварійної зупинки.