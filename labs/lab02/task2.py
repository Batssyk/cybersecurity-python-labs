import argparse
import csv
import json
import logging
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote

LOG_PATTERN = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+"
    r'"(?P<method>[A-Z]+)\s+(?P<uri>.+?)\s+HTTP/\d+\.\d+"\s+'
    r"(?P<status>\d{3})\s+(?P<size>\d+|-)$"
)

ATTACK_PATTERNS: dict[str, re.Pattern[str]] = {
    "SQLi": re.compile(
        r"(\bunion\b.+\bselect\b|'\s*or\s*'?\d+'?\s*=\s*'?\d+"
        r"|\bor\s+1\s*=\s*1\b|--\s*$|;\s*drop\s+table\b)",
        re.IGNORECASE,
    ),
    "Directory Traversal": re.compile(
        r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow)",
        re.IGNORECASE,
    ),
    "XSS": re.compile(
        r"(<\s*script\b|</\s*script\s*>|javascript:"
        r"|onerror\s*=|onload\s*=|alert\s*\()",
        re.IGNORECASE,
    ),
}

TIMESTAMP_FORMAT = "%d/%b/%Y:%H:%M:%S %z"

logger = logging.getLogger(__name__)


@dataclass
class LogEntry:
    ip: str
    timestamp: datetime
    method: str
    uri: str
    status: int
    size: int


@dataclass
class AttackFinding:
    attack_type: str
    ip: str
    timestamp: str
    method: str
    uri: str
    status: int


def parse_filter_datetime(value: str) -> datetime:
    cleaned = value.strip().replace(" ", "T")
    try:
        return datetime.fromisoformat(cleaned)
    except ValueError as error:
        raise argparse.ArgumentTypeError(
            f"Некоректний формат дати/часу '{value}'. "
            "Використовуйте формат YYYY-MM-DD HH:MM:SS."
        ) from error


def positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(
            f"Значення '{value}' має бути цілим числом."
        ) from error
    if parsed <= 0:
        raise argparse.ArgumentTypeError("Значення має бути додатним числом.")
    return parsed


def valid_status_code(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(
            f"Код статусу '{value}' має бути цілим числом."
        ) from error
    if not 100 <= parsed <= 599:
        raise argparse.ArgumentTypeError(
            "Код статусу HTTP має бути в діапазоні 100..599."
        )
    return parsed


def parse_log_line(line: str) -> LogEntry | None:
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None
    raw_size = match.group("size")
    return LogEntry(
        ip=match.group("ip"),
        timestamp=datetime.strptime(match.group("timestamp"), TIMESTAMP_FORMAT),
        method=match.group("method"),
        uri=match.group("uri"),
        status=int(match.group("status")),
        size=0 if raw_size == "-" else int(raw_size),
    )


def in_time_range(
    entry_time: datetime,
    start_time: datetime | None,
    end_time: datetime | None,
) -> bool:
    if start_time is not None:
        cmp_start = (
            start_time
            if start_time.tzinfo is not None
            else start_time.replace(tzinfo=entry_time.tzinfo)
        )
        if entry_time < cmp_start:
            return False
    if end_time is not None:
        cmp_end = (
            end_time
            if end_time.tzinfo is not None
            else end_time.replace(tzinfo=entry_time.tzinfo)
        )
        if entry_time > cmp_end:
            return False
    return True


def detect_attacks(entry: LogEntry) -> list[AttackFinding]:
    decoded_uri = unquote(entry.uri)
    findings: list[AttackFinding] = []
    for attack_type, pattern in ATTACK_PATTERNS.items():
        if pattern.search(entry.uri) or pattern.search(decoded_uri):
            findings.append(
                AttackFinding(
                    attack_type=attack_type,
                    ip=entry.ip,
                    timestamp=entry.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                    method=entry.method,
                    uri=entry.uri,
                    status=entry.status,
                )
            )
    return findings


def analyze_log_file(
    log_file: Path,
    min_status: int = 400,
    top_n: int = 5,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
) -> dict:
    if not log_file.exists():
        raise FileNotFoundError(f"Файл логу не знайдено: {log_file}")
    if not log_file.is_file():
        raise ValueError(f"Вказаний шлях не є файлом: {log_file}")

    logger.info("Loading access log from %s...", log_file)
    entries: list[LogEntry] = []
    malformed_lines = 0

    with log_file.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            entry = parse_log_line(line)
            if entry is None:
                malformed_lines += 1
                logger.warning("Skipping malformed line %d", line_number)
                continue
            if in_time_range(entry.timestamp, start_time, end_time):
                entries.append(entry)

    error_ip_counter: Counter[str] = Counter()
    ip_status_breakdown: dict[str, Counter[int]] = defaultdict(Counter)
    attacks: list[AttackFinding] = []

    for entry in entries:
        if entry.status >= min_status:
            error_ip_counter[entry.ip] += 1
            ip_status_breakdown[entry.ip][entry.status] += 1
        attacks.extend(detect_attacks(entry))

    time_start = (
        min(entry.timestamp for entry in entries).strftime("%Y-%m-%d %H:%M:%S")
        if entries
        else None
    )
    time_end = (
        max(entry.timestamp for entry in entries).strftime("%Y-%m-%d %H:%M:%S")
        if entries
        else None
    )

    if entries:
        logger.info(
            "Processed %d log entries from %s to %s.",
            len(entries),
            time_start,
            time_end,
        )
    else:
        logger.warning("No matching log entries found.")

    top_error_ips = [
        {
            "ip": ip,
            "error_count": count,
            "statuses": dict(sorted(ip_status_breakdown[ip].items())),
        }
        for ip, count in error_ip_counter.most_common(top_n)
    ]

    return {
        "log_file": str(log_file),
        "processed_entries": len(entries),
        "malformed_lines": malformed_lines,
        "time_range": {"start": time_start, "end": time_end},
        "min_status": min_status,
        "top_error_ips": top_error_ips,
        "detected_attacks": [
            {
                "type": item.attack_type,
                "ip": item.ip,
                "timestamp": item.timestamp,
                "method": item.method,
                "uri": item.uri,
                "status": item.status,
            }
            for item in attacks
        ],
    }


def print_report(report: dict, top_n: int) -> None:
    print(
        f"\n=== Top-{top_n} IP Addresses with Error Statuses "
        f"(>={report['min_status']}) ==="
    )
    if not report["top_error_ips"]:
        print("No error entries matched the criteria.")
    for item in report["top_error_ips"]:
        breakdown = ", ".join(
            f"{code}: {cnt}" for code, cnt in item["statuses"].items()
        )
        print(f"{item['ip']:<18} {item['error_count']} errors ({breakdown})")

    print("\n=== Detected Attack Signatures ===")
    if not report["detected_attacks"]:
        print("No attack signatures detected.")
    for attack in report["detected_attacks"]:
        print(
            f"[ALERT] Potential {attack['type']} from {attack['ip']}: "
            f'"{attack["method"]} {attack["uri"]}"'
        )


def save_report(report: dict, output_path: Path, report_format: str) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if report_format == "json":
        with output_path.open(mode="w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=4, ensure_ascii=False)
    elif report_format == "csv":
        with output_path.open(mode="w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["section", "ip", "detail", "status_or_count", "timestamp"])
            for item in report["top_error_ips"]:
                statuses = "; ".join(
                    f"{code}:{cnt}" for code, cnt in item["statuses"].items()
                )
                writer.writerow(
                    [
                        "top_error_ip",
                        item["ip"],
                        statuses,
                        item["error_count"],
                        "",
                    ]
                )
            for attack in report["detected_attacks"]:
                writer.writerow(
                    [
                        "attack",
                        attack["ip"],
                        f"{attack['type']}: {attack['method']} {attack['uri']}",
                        attack["status"],
                        attack["timestamp"],
                    ]
                )
    else:
        raise ValueError(f"Непідтримуваний формат звіту: {report_format}")
    logger.info("Analysis report saved to %s", output_path)


def add_analyze_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--log-file",
        type=Path,
        required=True,
        help="Шлях до файлу access.log",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("labs/lab02/data/web_analysis_report.json"),
        help="Шлях до файлу вихідного звіту",
    )
    parser.add_argument(
        "--min-status",
        type=valid_status_code,
        default=400,
        help="Мінімальний HTTP статус-код помилки (за замовчуванням: 400)",
    )
    parser.add_argument(
        "--top",
        type=positive_int,
        default=5,
        help="Кількість топ IP-адрес (за замовчуванням: 5)",
    )
    parser.add_argument(
        "--format",
        choices=["json", "csv"],
        default="json",
        help="Формат звіту: json або csv (за замовчуванням: json)",
    )
    parser.add_argument(
        "--start-time",
        type=parse_filter_datetime,
        default=None,
        help="Початок часового інтервалу (YYYY-MM-DD HH:MM:SS)",
    )
    parser.add_argument(
        "--end-time",
        type=parse_filter_datetime,
        default=None,
        help="Кінець часового інтервалу (YYYY-MM-DD HH:MM:SS)",
    )


def run_analyze(args: argparse.Namespace) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="[%(levelname)s] %(message)s",
        stream=sys.stdout,
    )
    if (
        args.start_time is not None
        and args.end_time is not None
        and args.start_time > args.end_time
    ):
        logger.error("Початковий час не може бути більшим за кінцевий.")
        return 1

    try:
        report = analyze_log_file(
            log_file=args.log_file,
            min_status=args.min_status,
            top_n=args.top,
            start_time=args.start_time,
            end_time=args.end_time,
        )
        print_report(report, args.top)
        save_report(report, args.output, args.format)
        return 0
    except (FileNotFoundError, PermissionError, ValueError, OSError) as error:
        logger.error("Помилка виконання аналізу: %s", error)
        return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Аналізатор журналів веб-сервера (Nginx/Apache Access Log)"
    )
    add_analyze_arguments(parser)
    args = parser.parse_args(argv)
    return run_analyze(args)


if __name__ == "__main__":
    raise SystemExit(main())
