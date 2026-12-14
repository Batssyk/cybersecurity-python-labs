import json
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client
from labs.lab04 import main as cli
from labs.lab04.tests.helpers import CVE, cvss_entry, make_payload

SAMPLE = Path(__file__).parents[1] / "data" / "nvd_sample.json"

EXPECTED_REPORT = {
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


@pytest.fixture
def no_network(monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("мережевий запит у локальному режимі")

    monkeypatch.setattr(api_client.requests, "get", boom)


def run_local(path, capsys, cve=CVE):
    code = cli.main(["--cve", cve, "--input", str(path)])
    out = capsys.readouterr()
    return code, out.out, out.err


def test_local_run_outputs_report(capsys, no_network):
    code, out, err = run_local(SAMPLE, capsys)
    assert code == 0
    assert json.loads(out) == EXPECTED_REPORT
    assert err == ""


def test_variant8_on_sample_is_other(capsys, no_network, monkeypatch):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", 8)
    code, out, _ = run_local(SAMPLE, capsys)
    assert code == 0
    report = json.loads(out)
    assert report["variant"] == 8
    assert report["decision"] == "other"


def test_not_found_exit_code_zero(tmp_path, capsys, no_network):
    path = tmp_path / "empty.json"
    path.write_text(json.dumps({"vulnerabilities": []}), encoding="utf-8")
    code, out, _ = run_local(path, capsys)
    assert code == 0
    assert json.loads(out)["decision"] == "not_found"


def test_threshold_boundary_via_file(tmp_path, capsys, no_network):
    path = tmp_path / "boundary.json"
    path.write_text(json.dumps(make_payload([cvss_entry(score=7.0)])), encoding="utf-8")
    code, out, _ = run_local(path, capsys)
    assert code == 0
    assert json.loads(out)["decision"] == "review"


def test_output_is_not_ascii_escaped(tmp_path, capsys, no_network):
    payload = make_payload()
    payload["vulnerabilities"][0]["cve"]["descriptions"] = [
        {"lang": "en", "value": "Опис"}
    ]
    path = tmp_path / "ua.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    _, out, _ = run_local(path, capsys)
    assert "Опис" in out


def test_invalid_json_file(tmp_path, capsys, no_network):
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    code, out, err = run_local(path, capsys)
    assert code == 1
    assert out == ""
    assert err.strip() != ""
    assert "Traceback" not in err


def test_missing_file(tmp_path, capsys, no_network):
    code, out, err = run_local(tmp_path / "nope.json", capsys)
    assert code == 1
    assert out == ""
    assert err.strip() != ""


def test_non_utf8_file(tmp_path, capsys, no_network):
    path = tmp_path / "bin.json"
    path.write_bytes(b"\xff\xfe\x00")
    code, out, _ = run_local(path, capsys)
    assert code == 1
    assert out == ""


def test_invalid_data_in_file(tmp_path, capsys, no_network):
    path = tmp_path / "bad.json"
    path.write_text(
        json.dumps(make_payload([cvss_entry(score="9.8")])), encoding="utf-8"
    )
    code, out, err = run_local(path, capsys)
    assert code == 1
    assert out == ""
    assert err.strip() != ""


def test_cve_id_mismatch_in_file(capsys, no_network):
    code, out, _ = run_local(SAMPLE, capsys, cve="CVE-2099-99999")
    assert code == 1
    assert out == ""


@pytest.mark.parametrize(
    "bad",
    [
        "cve-2099-10001",
        "CVE-99-1234",
        "CVE-2099-123",
        "CVE-2099-10001 ",
        "CVE-2099-10001\n",
        "XCVE-2099-10001",
        "",
        "CVE-2099-1000a",
    ],
)
def test_invalid_cve_argument(bad, capsys):
    with pytest.raises(SystemExit) as info:
        cli.main(["--cve", bad])
    assert info.value.code == 2
    assert capsys.readouterr().out == ""


def test_missing_cve_argument(capsys):
    with pytest.raises(SystemExit) as info:
        cli.main([])
    assert info.value.code == 2


@pytest.mark.parametrize("variant", [0, 16, True, "1", 1.0, None])
def test_invalid_variant_number(variant, capsys, monkeypatch):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", variant)
    assert cli.main(["--cve", CVE, "--input", str(SAMPLE)]) == 2
    out = capsys.readouterr()
    assert out.out == ""
    assert out.err.strip() != ""


def test_network_mode_success(monkeypatch, capsys):
    payload = json.loads(SAMPLE.read_text(encoding="utf-8"))
    fetch = Mock(return_value=payload)
    monkeypatch.setattr(api_client, "fetch_response", fetch)
    assert cli.main(["--cve", CVE]) == 0
    fetch.assert_called_once_with(CVE)
    assert json.loads(capsys.readouterr().out) == EXPECTED_REPORT


def _http_error(status):
    response = Mock(spec=requests.Response)
    response.status_code = status
    return requests.exceptions.HTTPError("secret-detail", response=response)


@pytest.mark.parametrize(
    "error",
    [
        requests.exceptions.ConnectionError("secret-detail"),
        requests.exceptions.ConnectTimeout("secret-detail"),
        requests.exceptions.ReadTimeout("secret-detail"),
        requests.exceptions.JSONDecodeError("secret-detail", "{", 1),
        _http_error(500),
        api_client.UnexpectedStatusError(302),
        requests.exceptions.RequestException("secret-detail"),
    ],
)
def test_network_errors_give_exit_1(monkeypatch, capsys, error):
    monkeypatch.setattr(api_client, "fetch_response", Mock(side_effect=error))
    assert cli.main(["--cve", CVE]) == 1
    out = capsys.readouterr()
    assert out.out == ""
    assert out.err.strip() != ""
    assert "secret-detail" not in out.err
    assert "Traceback" not in out.err


def test_http_404_is_error_not_not_found(monkeypatch, capsys):
    monkeypatch.setattr(
        api_client, "fetch_response", Mock(side_effect=_http_error(404))
    )
    assert cli.main(["--cve", CVE]) == 1
    out = capsys.readouterr()
    assert "404" in out.err
    assert out.out == ""


def test_importing_main_has_no_side_effects(capsys):
    import importlib

    importlib.reload(cli)
    assert capsys.readouterr().out == ""
