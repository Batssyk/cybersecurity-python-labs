from __future__ import annotations

import datetime
import math
from typing import Any

import numpy as np
import pandas as pd
from scipy import stats

from labs.lab05.parsing import RAW_COLUMNS

VARIANT_THRESHOLDS: dict[int, int] = {
    1: 1000,
}

ALLOWED_GROUPS: frozenset[str] = frozenset({"group-1", "group-2", "group-3", "group-4"})
MISSING_Y_TOKENS: frozenset[str] = frozenset({"", "\u2014"})

CLEAN_COLUMNS: tuple[str, ...] = (
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
)
REJECTED_COLUMNS: tuple[str, ...] = (*RAW_COLUMNS, "reason")
GROUP_SUMMARY_COLUMNS: tuple[str, ...] = (
    "group",
    "rows",
    "known_y",
    "missing_y",
    "mean_y",
    "median_y",
    "above_count",
)


def get_threshold_for_variant(variant: int) -> int:
    if isinstance(variant, bool) or not isinstance(variant, int):
        raise TypeError("Номер варіанта має бути цілим числом.")
    if variant not in VARIANT_THRESHOLDS:
        raise ValueError(f"Варіант {variant} не підтримується цією реалізацією.")
    return VARIANT_THRESHOLDS[variant]


def _normalize_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, float) and math.isnan(value):
        return ""
    return str(value).strip()


def _is_valid_iso_date(text: str) -> bool:
    if len(text) != 10 or text[4] != "-" or text[7] != "-":
        return False
    if not (text[:4].isdigit() and text[5:7].isdigit() and text[8:10].isdigit()):
        return False
    try:
        datetime.date.fromisoformat(text)
    except ValueError:
        return False
    return True


def _parse_non_negative_float(raw_value: Any) -> float | None:
    if raw_value is None:
        return None
    if isinstance(raw_value, bool):
        return None
    if isinstance(raw_value, (int, float)):
        numeric = float(raw_value)
        if not math.isfinite(numeric) or numeric < 0.0:
            return None
        return numeric

    text = str(raw_value).strip().replace(",", ".")
    if not text:
        return None
    parsed = pd.to_numeric(pd.Series([text]), errors="coerce").iloc[0]
    if pd.isna(parsed):
        return None
    numeric = float(parsed)
    if not math.isfinite(numeric) or numeric < 0.0:
        return None
    return numeric


def clean_records(
    raw_df: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, int]]:
    missing_cols = [col for col in RAW_COLUMNS if col not in raw_df.columns]
    if missing_cols:
        raise ValueError(
            f"У первинній таблиці відсутні колонки: {', '.join(missing_cols)}."
        )

    raw_count = len(raw_df)
    valid_rows: list[dict[str, Any]] = []
    rejected_rows: list[dict[str, Any]] = []

    for row in raw_df.to_dict(orient="records"):
        record_id = _normalize_text(row.get("record_id"))
        observed_at = _normalize_text(row.get("observed_at"))
        group = _normalize_text(row.get("group"))
        x_raw = _normalize_text(row.get("x"))
        y_raw = _normalize_text(row.get("y"))

        reason: str | None = None
        x_val: float | None = None
        y_val: float = np.nan

        if not record_id:
            reason = "порожній обов'язковий ідентифікатор record_id"
        elif not _is_valid_iso_date(observed_at):
            reason = "некоректна календарна дата observed_at (очікується YYYY-MM-DD)"
        elif group not in ALLOWED_GROUPS:
            reason = "неприпустиме значення group"
        else:
            x_val = _parse_non_negative_float(row.get("x"))
            if x_val is None:
                reason = "некоректне або від'ємне обов'язкове значення x"
            elif y_raw not in MISSING_Y_TOKENS:
                parsed_y = _parse_non_negative_float(row.get("y"))
                if parsed_y is None:
                    reason = "некоректне або від'ємне значення y"
                else:
                    y_val = parsed_y

        if reason is not None:
            rejected_rows.append(
                {
                    "source_file": row.get("source_file", ""),
                    "card_index": row.get("card_index", ""),
                    "record_id": row.get("record_id", ""),
                    "observed_at": row.get("observed_at", ""),
                    "group": row.get("group", ""),
                    "x": x_raw,
                    "y": y_raw,
                    "reason": reason,
                }
            )
        else:
            valid_rows.append(
                {
                    "source_file": str(row["source_file"]),
                    "card_index": int(row["card_index"]),
                    "record_id": record_id,
                    "observed_at": observed_at,
                    "group": group,
                    "x": float(x_val),
                    "y": float(y_val) if not math.isnan(y_val) else np.nan,
                }
            )

    rejected_df = pd.DataFrame(rejected_rows, columns=list(REJECTED_COLUMNS))

    if valid_rows:
        valid_df = pd.DataFrame(valid_rows, columns=list(CLEAN_COLUMNS))
        clean_df = valid_df.drop_duplicates(
            subset=["record_id"], keep="first"
        ).reset_index(drop=True)
        clean_df["observed_at"] = pd.to_datetime(
            clean_df["observed_at"], format="%Y-%m-%d"
        )
        clean_df["x"] = clean_df["x"].astype(float)
        clean_df["y"] = clean_df["y"].astype(float)
    else:
        valid_df = pd.DataFrame(columns=list(CLEAN_COLUMNS))
        clean_df = pd.DataFrame(columns=list(CLEAN_COLUMNS))

    rejected_count = len(rejected_df)
    duplicate_count = int(len(valid_df) - len(clean_df))
    clean_count = len(clean_df)
    missing_y_count = int(clean_df["y"].isna().sum()) if clean_count > 0 else 0

    if raw_count != rejected_count + duplicate_count + clean_count:
        raise RuntimeError("Порушено баланс контролю якості записів.")

    quality = {
        "raw_count": raw_count,
        "rejected_count": rejected_count,
        "duplicate_count": duplicate_count,
        "clean_count": clean_count,
        "missing_y_count": missing_y_count,
    }
    return clean_df, rejected_df, quality


def build_group_summary(clean_df: pd.DataFrame, threshold: float) -> pd.DataFrame:
    if clean_df.empty:
        return pd.DataFrame(columns=list(GROUP_SUMMARY_COLUMNS))

    summary_rows: list[dict[str, Any]] = []
    for group_name, group_df in clean_df.groupby("group", sort=True):
        rows_count = len(group_df)
        known_series = group_df["y"].dropna()
        known_count = len(known_series)
        missing_count = rows_count - known_count

        if known_count > 0:
            mean_y = float(known_series.mean())
            median_y = float(known_series.median())
            above_count = int((known_series >= threshold).sum())
        else:
            mean_y = np.nan
            median_y = np.nan
            above_count = 0

        summary_rows.append(
            {
                "group": str(group_name),
                "rows": rows_count,
                "known_y": known_count,
                "missing_y": missing_count,
                "mean_y": mean_y,
                "median_y": median_y,
                "above_count": above_count,
            }
        )

    summary_df = pd.DataFrame(summary_rows, columns=list(GROUP_SUMMARY_COLUMNS))
    return summary_df.sort_values("group", ascending=True).reset_index(drop=True)


def compute_numpy_summary(clean_df: pd.DataFrame) -> dict[str, float | None]:
    known_values = clean_df["y"].dropna().to_numpy(dtype=float)
    if known_values.size == 0:
        return {"mean_y": None, "std_y": None}

    if not np.all(np.isfinite(known_values)):
        raise ValueError("Відомі значення y містять нескінченні або NaN елементи.")

    mean_val = float(np.mean(known_values))
    std_val = float(np.std(known_values, ddof=0))
    if not math.isfinite(mean_val) or not math.isfinite(std_val):
        raise ValueError("Помилка обчислення середнього або стандартного відхилення.")

    return {"mean_y": mean_val, "std_y": std_val}


def compute_pearson_correlation(df: pd.DataFrame) -> dict[str, Any]:
    complete_pairs = df[df["x"].notna() & df["y"].notna()]
    pairs_count = len(complete_pairs)

    if pairs_count < 3:
        return {"pairs": pairs_count, "r": None, "status": "insufficient_data"}

    x_arr = complete_pairs["x"].to_numpy(dtype=float)
    y_arr = complete_pairs["y"].to_numpy(dtype=float)

    if not (np.all(np.isfinite(x_arr)) and np.all(np.isfinite(y_arr))):
        raise ValueError("Парні спостереження містять нескінченні значення.")

    if np.all(x_arr == x_arr[0]) or np.all(y_arr == y_arr[0]):
        return {"pairs": pairs_count, "r": None, "status": "constant_input"}

    result = stats.pearsonr(x_arr, y_arr)
    r_value = float(result.statistic)
    if not math.isfinite(r_value):
        raise ValueError(
            "Бібліотека повернула невизначений або нескінченний коефіцієнт кореляції."
        )

    return {"pairs": pairs_count, "r": r_value, "status": "ok"}


def analyze_dataset(
    raw_df: pd.DataFrame,
    variant: int,
    threshold: float,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    clean_df, rejected_df, quality = clean_records(raw_df)
    if quality["clean_count"] == 0:
        raise ValueError("Після очищення не залишилося жодного придатного рядка.")

    group_summary_df = build_group_summary(clean_df, threshold)
    numpy_summary = compute_numpy_summary(clean_df)

    overall_corr = compute_pearson_correlation(clean_df)
    by_group_corr: dict[str, dict[str, Any]] = {}
    for group_name in sorted(clean_df["group"].unique()):
        group_slice = clean_df[clean_df["group"] == group_name]
        by_group_corr[str(group_name)] = compute_pearson_correlation(group_slice)

    threshold_value: int | float = (
        int(threshold) if float(threshold).is_integer() else float(threshold)
    )
    summary_payload: dict[str, Any] = {
        "variant": int(variant),
        "threshold": threshold_value,
        "quality": quality,
        "numpy_summary": numpy_summary,
        "correlation": {
            "overall": overall_corr,
            "by_group": by_group_corr,
        },
    }

    return clean_df, rejected_df, group_summary_df, summary_payload
