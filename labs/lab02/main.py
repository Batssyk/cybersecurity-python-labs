import argparse

from labs.lab02.task1 import run_demo
from labs.lab02.task2 import add_analyze_arguments, run_analyze
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            f"Лабораторна робота №2 | {STUDENT_NAME} "
            f"({GROUP_NAME}), варіант {VARIANT_NUMBER}"
        )
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser(
        "demo",
        help="Запустити демонстрацію ООП (Завдання 1)",
    )
    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Запустити аналізатор access.log (Завдання 2, Варіант 1)",
    )
    add_analyze_arguments(analyze_parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "demo":
        run_demo()
        return 0
    return run_analyze(args)


if __name__ == "__main__":
    raise SystemExit(main())
