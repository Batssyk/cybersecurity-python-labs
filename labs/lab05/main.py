from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

import pandas as pd

from labs.lab05.analysis import analyze_dataset, get_threshold_for_variant
from labs.lab05.parsing import RAW_COLUMNS, parse_page
from shared.student import VARIANT_NUMBER

INPUT_FILES: tuple[str, str] = ("page_1.html", "page_2.html")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab05.main",
        description="Парсинг HTML-сторінок та побудова аналітичного звіту.",
    )
    parser.add_argument(
        "--input-dir",
        required=True,
        help="Каталог із вхідними файлами page_1.html та page_2.html.",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        help="Новий або порожній каталог для збереження результатів.",
    )
    return parser


def _load_raw_dataframe(input_dir: Path) -> pd.DataFrame:
    if not input_dir.exists() or not input_dir.is_dir():
        raise FileNotFoundError(f"Каталог вхідних даних не знайдено: {input_dir}")

    all_records = []
    for filename in INPUT_FILES:
        file_path = input_dir / filename
        if not file_path.exists() or not file_path.is_file():
            raise FileNotFoundError(f"Відсутній обов'язковий вхідний файл: {file_path}")
        try:
            html_text = file_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(
                f"Файл {file_path} має некоректне кодування UTF-8."
            ) from exc
        except OSError as exc:
            raise OSError(f"Не вдалося прочитати вхідний файл: {file_path}") from exc

        all_records.extend(parse_page(html_text, filename))

    return pd.DataFrame(all_records, columns=list(RAW_COLUMNS))


def _prepare_output_dir(output_dir: Path) -> None:
    if output_dir.exists():
        if not output_dir.is_dir():
            raise FileExistsError(
                f"Шлях результатів існує, але не є каталогом: {output_dir}"
            )
        if any(output_dir.iterdir()):
            raise FileExistsError(
                f"Цільовий каталог результатів непорожній (перезапис заборонено): "
                f"{output_dir}"
            )
    else:
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise OSError(
                f"Не вдалося створити каталог результатів: {output_dir}"
            ) from exc


def run_pipeline(input_dir: Path, output_dir: Path) -> None:
    threshold = get_threshold_for_variant(VARIANT_NUMBER)
    raw_df = _load_raw_dataframe(input_dir)
    clean_df, rejected_df, group_summary_df, summary_payload = analyze_dataset(
        raw_df=raw_df,
        variant=VARIANT_NUMBER,
        threshold=threshold,
    )

    _prepare_output_dir(output_dir)

    clean_out = clean_df.copy()
    clean_out["observed_at"] = clean_out["observed_at"].dt.strftime("%Y-%m-%d")

    clean_path = output_dir / "clean.csv"
    rejected_path = output_dir / "rejected.csv"
    group_summary_path = output_dir / "group_summary.csv"
    summary_json_path = output_dir / "summary.json"

    try:
        clean_out.to_csv(clean_path, index=False, encoding="utf-8", na_rep="")
        rejected_df.to_csv(rejected_path, index=False, encoding="utf-8", na_rep="")
        group_summary_df.to_csv(
            group_summary_path, index=False, encoding="utf-8", na_rep=""
        )
        json_text = json.dumps(
            summary_payload,
            ensure_ascii=False,
            indent=2,
            allow_nan=False,
        )
        summary_json_path.write_text(json_text + "\n", encoding="utf-8")
    except OSError as exc:
        raise OSError(
            f"Помилка запису вихідних файлів у {output_dir} "
            f"(результат може бути неповним)."
        ) from exc


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    input_dir = Path(args.input_dir)
    output_dir = Path(args.output_dir)

    try:
        run_pipeline(input_dir=input_dir, output_dir=output_dir)
    except (
        FileNotFoundError,
        FileExistsError,
        TypeError,
        ValueError,
        OSError,
        RuntimeError,
    ) as exc:
        print(f"Помилка: {exc}", file=sys.stderr)
        return 1

    print(f"Аналіз успішно завершено. Результати збережено у каталозі: {output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
