from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from labs.lab05.analysis import (
    analyze_dataset,
    clean_records,
    compute_pearson_correlation,
)
from labs.lab05.main import main
from labs.lab05.parsing import parse_page


def test_parse_page_ignores_elements_outside_container() -> None:
    html = """
    <!doctype html>
    <html>
      <body>
        <aside><span class="y">999999</span>Поза контейнером</aside>
        <article class="measurement" data-id="OUT-001">
          <time datetime="2026-10-19">2026-10-19</time>
          <span class="group">group-1</span>
          <span class="x">10</span>
          <span class="y">200</span>
        </article>
        <main id="measurements">
          <article class="measurement featured" data-id="V01-001">
            <h2>Спостереження <span>1</span></h2>
            <time datetime="2026-10-19">Дата: 2026-10-19</time>
            <span class="group"> group-1 </span>
            <span class="x"> 15 </span>
            <span class="y"> 1250,50 </span>
          </article>
        </main>
      </body>
    </html>
    """
    records = parse_page(html, "page_1.html")
    assert len(records) == 1
    assert records[0] == {
        "source_file": "page_1.html",
        "card_index": 1,
        "record_id": "V01-001",
        "observed_at": "2026-10-19",
        "group": "group-1",
        "x": "15",
        "y": "1250,50",
    }


def test_parse_page_raises_when_container_or_cards_missing() -> None:
    with pytest.raises(ValueError):
        parse_page("<html><body><p>Empty</p></body></html>", "page_1.html")

    with pytest.raises(ValueError):
        parse_page(
            "<html><body><main id='measurements'></main></body></html>",
            "page_1.html",
        )


def test_cleaning_comma_decimal_allowed_missing_y_and_invalid_y() -> None:
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "V01-001",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "0",
                "y": "50,75",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "V01-002",
                "observed_at": "2026-10-19",
                "group": "group-2",
                "x": "25",
                "y": "—",
            },
            {
                "source_file": "page_1.html",
                "card_index": 3,
                "record_id": "V01-003",
                "observed_at": "2026-10-19",
                "group": "group-3",
                "x": "30",
                "y": "",
            },
            {
                "source_file": "page_1.html",
                "card_index": 4,
                "record_id": "V01-004",
                "observed_at": "2026-10-19",
                "group": "group-4",
                "x": "40",
                "y": "помилка",
            },
        ]
    )

    clean_df, rejected_df, quality = clean_records(raw_df)

    assert quality == {
        "raw_count": 4,
        "rejected_count": 1,
        "duplicate_count": 0,
        "clean_count": 3,
        "missing_y_count": 2,
    }
    assert list(clean_df["record_id"]) == ["V01-001", "V01-002", "V01-003"]
    assert clean_df.loc[0, "y"] == pytest.approx(50.75)
    assert pd.isna(clean_df.loc[1, "y"])
    assert pd.isna(clean_df.loc[2, "y"])
    assert list(rejected_df["record_id"]) == ["V01-004"]
    assert rejected_df.loc[0, "reason"] != ""


def test_duplicate_record_id_keeps_first_appearance() -> None:
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "V01-001",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "10",
                "y": "100,00",
            },
            {
                "source_file": "page_2.html",
                "card_index": 5,
                "record_id": "V01-001",
                "observed_at": "2026-10-20",
                "group": "group-2",
                "x": "99",
                "y": "999,00",
            },
        ]
    )

    clean_df, rejected_df, quality = clean_records(raw_df)

    assert quality == {
        "raw_count": 2,
        "rejected_count": 0,
        "duplicate_count": 1,
        "clean_count": 1,
        "missing_y_count": 0,
    }
    assert len(rejected_df) == 0
    assert len(clean_df) == 1
    assert clean_df.loc[0, "source_file"] == "page_1.html"
    assert clean_df.loc[0, "card_index"] == 1
    assert clean_df.loc[0, "y"] == pytest.approx(100.0)


def test_control_example_from_section_6_2() -> None:
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "V01-101",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": 1,
                "y": 10,
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "V01-102",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": 2,
                "y": None,
            },
            {
                "source_file": "page_1.html",
                "card_index": 3,
                "record_id": "V01-103",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": 3,
                "y": 30,
            },
        ]
    )

    _, _, group_summary_df, summary = analyze_dataset(
        raw_df=raw_df,
        variant=1,
        threshold=30,
    )

    assert len(group_summary_df) == 1
    row = group_summary_df.iloc[0]
    assert row["group"] == "group-1"
    assert row["rows"] == 3
    assert row["known_y"] == 2
    assert row["missing_y"] == 1
    assert row["mean_y"] == pytest.approx(20.0)
    assert row["median_y"] == pytest.approx(20.0)
    assert row["above_count"] == 1

    assert summary == {
        "variant": 1,
        "threshold": 30,
        "quality": {
            "raw_count": 3,
            "rejected_count": 0,
            "duplicate_count": 0,
            "clean_count": 3,
            "missing_y_count": 1,
        },
        "numpy_summary": {
            "mean_y": pytest.approx(20.0),
            "std_y": pytest.approx(10.0),
        },
        "correlation": {
            "overall": {"pairs": 2, "r": None, "status": "insufficient_data"},
            "by_group": {
                "group-1": {"pairs": 2, "r": None, "status": "insufficient_data"}
            },
        },
    }


def test_negative_linear_correlation_close_to_minus_one() -> None:
    df = pd.DataFrame({"x": [1.0, 2.0, 3.0], "y": [3.0, 2.0, 1.0]})
    result = compute_pearson_correlation(df)

    assert result["pairs"] == 3
    assert result["status"] == "ok"
    assert np.isclose(result["r"], -1.0)


def test_cli_end_to_end_variant_01_and_nonempty_output_protection(
    tmp_path: Path,
) -> None:
    variant_dir = Path("labs/lab05/data/variant_01")
    if not variant_dir.exists():
        pytest.skip("Дані variant_01 ще не розпаковано у labs/lab05/data/variant_01")

    out_dir = tmp_path / "run_01"
    exit_code = main(["--input-dir", str(variant_dir), "--output-dir", str(out_dir)])
    assert exit_code == 0

    for filename in ("clean.csv", "rejected.csv", "group_summary.csv", "summary.json"):
        assert (out_dir / filename).is_file()

    summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["variant"] == 1
    assert summary["threshold"] == 1000
    assert summary["quality"] == {
        "raw_count": 40,
        "rejected_count": 4,
        "duplicate_count": 2,
        "clean_count": 34,
        "missing_y_count": 2,
    }
    assert summary["correlation"]["overall"]["pairs"] == 32
    assert summary["correlation"]["by_group"]["group-4"]["status"] == "constant_input"
    assert summary["correlation"]["by_group"]["group-4"]["r"] is None

    second_exit_code = main(
        ["--input-dir", str(variant_dir), "--output-dir", str(out_dir)]
    )
    assert second_exit_code != 0
