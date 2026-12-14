from __future__ import annotations

import math
from typing import Any, NoReturn

SUPPORTED_VERSION = "3.1"

ALLOWED: dict[str, tuple[str, ...]] = {
    "attackVector": ("NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"),
    "attackComplexity": ("LOW", "HIGH"),
    "privilegesRequired": ("NONE", "LOW", "HIGH"),
    "userInteraction": ("NONE", "REQUIRED"),
    "scope": ("UNCHANGED", "CHANGED"),
    "confidentialityImpact": ("NONE", "LOW", "HIGH"),
    "integrityImpact": ("NONE", "LOW", "HIGH"),
    "availabilityImpact": ("NONE", "LOW", "HIGH"),
}

RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}


def _fail(message: str) -> NoReturn:
    raise ValueError(message)


def _optional_str(container: dict[str, Any], key: str, where: str) -> str | None:
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value:
        _fail(f"{where}.{key} має бути непорожнім рядком")
    return value


def _pick_description(cve: dict[str, Any]) -> str | None:
    if "descriptions" not in cve:
        return None
    items = cve["descriptions"]
    if not isinstance(items, list):
        _fail("descriptions має бути списком")
    chosen = None
    for item in items:
        if not isinstance(item, dict):
            _fail("елемент descriptions має бути об'єктом")
        lang, value = item.get("lang"), item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            _fail("lang і value в descriptions мають бути рядками")
        if chosen is None and lang == "en" and value:
            chosen = value
    return chosen


def _valid_score(value: Any) -> float | int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail("baseScore має бути числом")
    if not math.isfinite(value) or not 0 <= value <= 10:
        _fail("baseScore має бути скінченним числом від 0 до 10")
    return value


def _select_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        _fail("metrics має бути об'єктом")
    if "cvssMetricV31" not in metrics:
        return None
    entries = metrics["cvssMetricV31"]
    if not isinstance(entries, list):
        _fail("cvssMetricV31 має бути списком")
    if not entries:
        return None
    if not all(isinstance(entry, dict) for entry in entries):
        _fail("елементи cvssMetricV31 мають бути об'єктами")
    for entry in entries:
        if entry.get("type") == "Primary":
            return entry
    return entries[0]


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевіряє відповідь NVD і повертає внутрішній запис або None.

    Запис — словник із ключами:
      state: "rejected" | "no_status" | "no_score" | "scored";
      vuln_status, description: str | None;
      cvss_version, vector, score_source: str | None;
      score: число або None;
      cvss_data: копія присутніх полів метрик (8 полів CVSS v3.1) вибраної
        оцінки (порожній словник, якщо оцінки немає).
    Піднімає ValueError, якщо відповідь порушує контракт.
    """
    if not isinstance(payload, dict):
        _fail("відповідь має бути JSON-об'єктом")
    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list):
        _fail("vulnerabilities має бути списком")
    if len(vulns) == 0:
        return None
    if len(vulns) > 1:
        _fail("для точного cveId очікується не більше одного запису")
    item = vulns[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        _fail("елемент vulnerabilities має містити об'єкт cve")
    cve = item["cve"]
    if cve.get("id") != cve_id:
        _fail("cve.id не збігається із запитаним ідентифікатором")

    status = _optional_str(cve, "vulnStatus", "cve")
    description = _pick_description(cve)
    record: dict[str, Any] = {
        "state": "scored",
        "vuln_status": status,
        "description": description,
        "cvss_version": None,
        "vector": None,
        "score_source": None,
        "score": None,
        "cvss_data": {},
    }
    if status == "Rejected":
        record["state"] = "rejected"
        return record
    if status is None:
        record["state"] = "no_status"
        return record

    entry = _select_metric(cve)
    if entry is None:
        record["state"] = "no_score"
        return record
    data = entry.get("cvssData")
    if not isinstance(data, dict):
        _fail("cvssData має бути об'єктом")
    if "baseScore" not in data:
        _fail("у cvssData відсутній baseScore")
    record["score"] = _valid_score(data["baseScore"])
    record["score_source"] = _optional_str(entry, "source", "оцінка")
    record["vector"] = _optional_str(data, "vectorString", "cvssData")
    version = _optional_str(data, "version", "cvssData")
    if version is not None and version != SUPPORTED_VERSION:
        _fail('cvssData.version має дорівнювати "3.1"')
    record["cvss_version"] = version
    record["cvss_data"] = {k: data[k] for k in ALLOWED if k in data}
    return record


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосовує правило варіанта до запису та повертає словник звіту."""
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or variant not in RULES
    ):
        _fail("недопустимий номер варіанта")
    threshold, field, expected = RULES[variant]
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": threshold, "field": field, "expected": expected},
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report

    report["description"] = record["description"]
    report["vuln_status"] = record["vuln_status"]
    state = record["state"]
    if state == "rejected":
        report["decision"] = "rejected"
        return report
    if state in ("no_status", "no_score"):
        report["decision"] = "insufficient_data"
        return report

    report["cvss_version"] = record["cvss_version"]
    report["score"] = record["score"]
    report["score_source"] = record["score_source"]
    report["vector"] = record["vector"]
    cvss_data = record["cvss_data"]
    if field not in cvss_data:
        report["decision"] = "insufficient_data"
        return report
    observed = cvss_data[field]
    if not isinstance(observed, str) or observed not in ALLOWED[field]:
        _fail(f"недопустиме значення поля {field}")
    report["observed"] = observed
    matches = record["score"] >= threshold and observed == expected
    report["decision"] = "review" if matches else "other"
    return report
