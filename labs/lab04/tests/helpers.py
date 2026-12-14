from __future__ import annotations

from typing import Any

CVE = "CVE-2099-10001"
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def cvss_entry(
    score: Any = 9.8,
    attack_vector: Any = "NETWORK",
    type_: str = "Primary",
    source: str = "nvd@nist.gov",
) -> dict[str, Any]:
    return {
        "source": source,
        "type": type_,
        "cvssData": {
            "version": "3.1",
            "vectorString": VECTOR,
            "attackVector": attack_vector,
            "attackComplexity": "LOW",
            "privilegesRequired": "NONE",
            "userInteraction": "NONE",
            "scope": "UNCHANGED",
            "confidentialityImpact": "HIGH",
            "integrityImpact": "HIGH",
            "availabilityImpact": "HIGH",
            "baseScore": score,
            "baseSeverity": "CRITICAL",
        },
    }


def make_payload(
    entries: list[dict[str, Any]] | None = None,
    status: str | None = "Analyzed",
    cve_id: str = CVE,
) -> dict[str, Any]:
    cve: dict[str, Any] = {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": "Synthetic."}],
        "metrics": {"cvssMetricV31": [cvss_entry()] if entries is None else entries},
    }
    if status is not None:
        cve["vulnStatus"] = status
    return {"vulnerabilities": [{"cve": cve}]}
