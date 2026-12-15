from __future__ import annotations

from typing import Any

from bs4 import BeautifulSoup

RAW_COLUMNS: tuple[str, ...] = (
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
)


def parse_page(html: str, source_file: str) -> list[dict[str, Any]]:
    soup = BeautifulSoup(html, "html.parser")
    container = soup.select_one("main#measurements")
    if container is None:
        raise ValueError(
            f"У файлі {source_file} відсутній контейнер main#measurements."
        )

    cards = container.select("article.measurement")
    if not cards:
        raise ValueError(
            f"У файлі {source_file} не знайдено жодної картки article.measurement."
        )

    records: list[dict[str, Any]] = []
    for card_index, card in enumerate(cards, start=1):
        raw_id = card.get("data-id")
        record_id = str(raw_id).strip() if raw_id is not None else ""

        time_el = card.select_one("time")
        raw_datetime = time_el.get("datetime") if time_el is not None else None
        observed_at = str(raw_datetime).strip() if raw_datetime is not None else ""

        group_el = card.select_one(".group")
        group = group_el.get_text(" ", strip=True) if group_el is not None else ""

        x_el = card.select_one(".x")
        x_text = x_el.get_text(" ", strip=True) if x_el is not None else ""

        y_el = card.select_one(".y")
        y_text = y_el.get_text(" ", strip=True) if y_el is not None else ""

        records.append(
            {
                "source_file": source_file,
                "card_index": card_index,
                "record_id": record_id,
                "observed_at": observed_at,
                "group": group,
                "x": x_text,
                "y": y_text,
            }
        )

    return records
