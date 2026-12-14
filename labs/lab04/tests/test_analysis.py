import copy
import json
from pathlib import Path

import pytest

from labs.lab04.analysis import build_report, extract_record
from labs.lab04.tests.helpers import CVE, cvss_entry, make_payload

SAMPLE = Path(__file__).parents[1] / "data" / "nvd_sample.json"


def report_for(payload, variant=1):
    return build_report(extract_record(payload, CVE), CVE, variant)


@pytest.mark.parametrize(
    "score, vector, expected",
    [
        (6.9, "NETWORK", "other"),
        (7.0, "NETWORK", "review"),
        (7.1, "NETWORK", "review"),
        (9.8, "LOCAL", "other"),
        (9.8, "ADJACENT_NETWORK", "other"),
        (0, "NETWORK", "other"),
        (10, "NETWORK", "review"),
    ],
)
def test_variant1_decision(score, vector, expected):
    payload = make_payload([cvss_entry(score=score, attack_vector=vector)])
    report = report_for(payload)
    assert report["decision"] == expected
    assert report["observed"] == vector
    assert report["rule"] == {
        "threshold": 7.0,
        "field": "attackVector",
        "expected": "NETWORK",
    }


def test_sample_file_gives_review_for_variant1():
    payload = json.loads(SAMPLE.read_text(encoding="utf-8"))
    assert report_for(payload) == {
        "cve_id": CVE,
        "variant": 1,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"},
        "observed": "NETWORK",
        "decision": "review",
    }


def test_sample_file_gives_other_for_variant8():
    payload = json.loads(SAMPLE.read_text(encoding="utf-8"))
    assert report_for(payload, 8)["decision"] == "other"


def test_not_found():
    report = report_for({"vulnerabilities": []})
    assert report["decision"] == "not_found"
    assert report["cve_id"] == CVE
    assert report["variant"] == 1
    assert report["rule"]["field"] == "attackVector"
    for key in (
        "description",
        "vuln_status",
        "cvss_version",
        "score",
        "score_source",
        "vector",
        "observed",
    ):
        assert report[key] is None


def test_rejected_ignores_high_score():
    report = report_for(make_payload(status="Rejected"))
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Synthetic."
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_status_is_insufficient():
    report = report_for(make_payload(status=None))
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["description"] == "Synthetic."
    assert report["score"] is None


@pytest.mark.parametrize("mode", ["no_metrics", "no_key", "empty_list"])
def test_missing_score_is_insufficient(mode):
    payload = make_payload()
    cve = payload["vulnerabilities"][0]["cve"]
    if mode == "no_metrics":
        del cve["metrics"]
    elif mode == "no_key":
        cve["metrics"] = {"cvssMetricV30": []}
    else:
        cve["metrics"]["cvssMetricV31"] = []
    report = report_for(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] is None
    assert report["vuln_status"] == "Analyzed"


def test_missing_variant_field_is_insufficient():
    payload = make_payload()
    cve = payload["vulnerabilities"][0]["cve"]
    del cve["metrics"]["cvssMetricV31"][0]["cvssData"]["attackVector"]
    report = report_for(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


@pytest.mark.parametrize("bad", [None, "INVALID", "network", 5, True, ["NETWORK"]])
def test_bad_variant_field_raises(bad):
    payload = make_payload([cvss_entry(attack_vector=bad)])
    record = extract_record(payload, CVE)
    with pytest.raises(ValueError):
        build_report(record, CVE, 1)


def test_primary_has_priority_over_earlier_secondary():
    payload = make_payload(
        [
            cvss_entry(
                score=5.0,
                attack_vector="LOCAL",
                type_="Secondary",
                source="other@example.invalid",
            ),
            cvss_entry(
                score=8.0,
                attack_vector="NETWORK",
                type_="Primary",
                source="nvd@nist.gov",
            ),
        ]
    )
    report = report_for(payload)
    assert report["score"] == 8.0
    assert report["score_source"] == "nvd@nist.gov"
    assert report["decision"] == "review"


def test_first_entry_when_no_primary():
    payload = make_payload(
        [
            cvss_entry(score=7.5, type_="Secondary", source="a@example.invalid"),
            cvss_entry(score=3.0, type_="Secondary", source="b@example.invalid"),
        ]
    )
    report = report_for(payload)
    assert report["score"] == 7.5
    assert report["score_source"] == "a@example.invalid"


def test_score_and_feature_from_same_entry():
    payload = make_payload(
        [
            cvss_entry(score=9.8, attack_vector="NETWORK", type_="Secondary"),
            cvss_entry(score=9.8, attack_vector="LOCAL", type_="Primary"),
        ]
    )
    assert report_for(payload)["decision"] == "other"


def test_description_picks_first_nonempty_english():
    payload = make_payload()
    payload["vulnerabilities"][0]["cve"]["descriptions"] = [
        {"lang": "es", "value": "Hola"},
        {"lang": "en", "value": ""},
        {"lang": "en", "value": "Hello"},
        {"lang": "en", "value": "Second"},
    ]
    assert report_for(payload)["description"] == "Hello"


def test_no_description_gives_none():
    payload = make_payload()
    del payload["vulnerabilities"][0]["cve"]["descriptions"]
    assert report_for(payload)["description"] is None


def test_optional_report_fields_absent_give_none():
    payload = make_payload()
    entry = payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    del entry["source"]
    del entry["cvssData"]["version"]
    del entry["cvssData"]["vectorString"]
    report = report_for(payload)
    assert report["score_source"] is None
    assert report["cvss_version"] is None
    assert report["vector"] is None
    assert report["decision"] == "review"


def test_functions_do_not_mutate_payload():
    payload = make_payload()
    snapshot = copy.deepcopy(payload)
    report_for(payload)
    assert payload == snapshot


def _mutate(path_fn):
    payload = make_payload()
    path_fn(payload["vulnerabilities"][0]["cve"])
    return payload


BAD_PAYLOADS = {
    "not_dict": [],
    "no_vulns": {},
    "vulns_not_list": {"vulnerabilities": {}},
    "two_items": {"vulnerabilities": [{"cve": {}}, {"cve": {}}]},
    "item_not_dict": {"vulnerabilities": ["x"]},
    "cve_not_dict": {"vulnerabilities": [{"cve": []}]},
    "id_mismatch": make_payload(cve_id="CVE-2099-99999"),
    "status_empty": _mutate(lambda c: c.update(vulnStatus="")),
    "status_null": _mutate(lambda c: c.update(vulnStatus=None)),
    "status_int": _mutate(lambda c: c.update(vulnStatus=5)),
    "descriptions_null": _mutate(lambda c: c.update(descriptions=None)),
    "descriptions_item": _mutate(lambda c: c.update(descriptions=["x"])),
    "descriptions_lang": _mutate(
        lambda c: c.update(descriptions=[{"lang": 1, "value": "x"}])
    ),
    "metrics_null": _mutate(lambda c: c.update(metrics=None)),
    "v31_null": _mutate(lambda c: c.update(metrics={"cvssMetricV31": None})),
    "v31_not_list": _mutate(lambda c: c.update(metrics={"cvssMetricV31": {}})),
    "entry_not_dict": _mutate(lambda c: c.update(metrics={"cvssMetricV31": [1]})),
    "no_cvss_data": _mutate(lambda c: c["metrics"]["cvssMetricV31"][0].pop("cvssData")),
    "no_base_score": _mutate(
        lambda c: c["metrics"]["cvssMetricV31"][0]["cvssData"].pop("baseScore")
    ),
}
for _name, _score in {
    "score_str": "9.8",
    "score_bool": True,
    "score_nan": float("nan"),
    "score_inf": float("inf"),
    "score_high": 10.1,
    "score_neg": -0.1,
    "score_null": None,
}.items():
    BAD_PAYLOADS[_name] = make_payload([cvss_entry(score=_score)])
BAD_PAYLOADS["version_30"] = _mutate(
    lambda c: c["metrics"]["cvssMetricV31"][0]["cvssData"].update(version="3.0")
)
BAD_PAYLOADS["vector_int"] = _mutate(
    lambda c: c["metrics"]["cvssMetricV31"][0]["cvssData"].update(vectorString=5)
)
BAD_PAYLOADS["source_empty"] = _mutate(
    lambda c: c["metrics"]["cvssMetricV31"][0].update(source="")
)


@pytest.mark.parametrize("name", sorted(BAD_PAYLOADS))
def test_invalid_payload_raises(name):
    with pytest.raises(ValueError):
        extract_record(copy.deepcopy(BAD_PAYLOADS[name]), CVE)


def test_rejected_skips_score_validation():
    payload = make_payload([cvss_entry(score="bad")], status="Rejected")
    assert report_for(payload)["decision"] == "rejected"


@pytest.mark.parametrize("variant", [0, 16, -1, True, "1", 1.0, None])
def test_invalid_variant_raises(variant):
    with pytest.raises(ValueError):
        build_report(None, CVE, variant)
