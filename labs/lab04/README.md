# Лабораторна робота №4 — NVD Web API та pytest (варіант 1)

Консольна утиліта: шукає запис CVE в NVD (CVE API 2.0) або читає локальну
синтетичну відповідь, застосовує правило варіанта й друкує JSON-звіт.

## Варіант 1
Правило: `score >= 7.0` і `attackVector == "NETWORK"` у тій самій вибраній
оцінці CVSS v3.1 → `review`, інакше `other`. Метрика `attackVector` описує спосіб
доступу для атаки (`NETWORK` — вразливість експлуатується через мережу).

## Встановлення (Python 3.12+, PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install requests pytest ruff
```

## Запуск
Локально (без мережі):
```powershell
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```
Один ручний запит до NVD (необов'язковий ключ — змінна `NVD_API_KEY`,
передається в заголовку `apiKey`):
```powershell
python -m labs.lab04.main --cve CVE-2021-44228
```
Коди завершення: `0` — звіт сформовано (зокрема `not_found`, `insufficient_data`),
`1` — помилка отримання/читання/перевірки даних, `2` — неправильні аргументи
або номер варіанта.

## Формат звіту
Ключі: `cve_id`, `variant`, `description`, `vuln_status`, `cvss_version`, `score`,
`score_source`, `vector`, `rule` (`threshold`, `field`, `expected`), `observed`,
`decision` (`not_found` / `rejected` / `insufficient_data` / `review` / `other`).
Відсутні значення — `null`.

## Перевірка
```powershell
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```
Тести не звертаються до мережі (`tests/conftest.py` забороняє `Session.request`).