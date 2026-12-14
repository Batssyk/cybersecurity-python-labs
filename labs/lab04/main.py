from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def _cve_type(value: str) -> str:
    if CVE_PATTERN.fullmatch(value) is None:
        raise argparse.ArgumentTypeError(
            "очікується формат CVE-РРРР-NNNN (регістр має значення)"
        )
    return value


def _error(message: str) -> int:
    print(f"Помилка: {message}", file=sys.stderr)
    return 1


def load_response(path: str | Path) -> Any:
    """Читає UTF-8 JSON-файл із відповіддю NVD."""
    text = Path(path).read_text(encoding="utf-8")
    return json.loads(text)


def _fetch_error(exc: Exception) -> int:
    if isinstance(exc, requests.exceptions.JSONDecodeError):
        return _error("відповідь сервісу не є коректним JSON.")
    if isinstance(exc, requests.exceptions.HTTPError):
        code = getattr(exc.response, "status_code", None)
        return _error(f"HTTP-помилка від NVD, статус {code}.")
    if isinstance(exc, api_client.UnexpectedStatusError):
        return _error(f"неочікуваний HTTP-статус {exc.status_code}.")
    if isinstance(exc, requests.exceptions.Timeout):
        return _error("перевищено час очікування відповіді NVD.")
    if isinstance(exc, requests.exceptions.ConnectionError):
        return _error("не вдалося з'єднатися з NVD.")
    return _error("не вдалося виконати запит до NVD.")


def main(argv: list[str] | None = None) -> int:
    """Точка входу; повертає код завершення (0, 1 або 2)."""
    variant = VARIANT_NUMBER
    if isinstance(variant, bool) or not isinstance(variant, int):
        print("Помилка: номер варіанта має бути цілим числом.", file=sys.stderr)
        return 2
    if not 1 <= variant <= 15:
        print("Помилка: номер варіанта має бути від 1 до 15.", file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(description="Перегляд запису CVE у NVD")
    parser.add_argument("--cve", required=True, type=_cve_type)
    parser.add_argument("--input", help="шлях до локальної відповіді NVD (JSON)")
    args = parser.parse_args(argv)

    if args.input:
        try:
            payload = load_response(args.input)
        except json.JSONDecodeError:
            return _error("файл не містить коректного JSON.")
        except (OSError, UnicodeDecodeError):
            return _error("не вдалося прочитати файл.")
    else:
        try:
            payload = api_client.fetch_response(args.cve)
        except (
            requests.exceptions.RequestException,
            api_client.UnexpectedStatusError,
        ) as exc:
            return _fetch_error(exc)

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, variant)
    except ValueError as exc:
        return _error(f"некоректні дані: {exc}")

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
