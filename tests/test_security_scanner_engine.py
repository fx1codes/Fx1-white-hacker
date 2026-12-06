import json
from pathlib import Path

import pytest

from engine import security_scanner_engine as scanner


def test_target_validation_allows_loopback_and_rejects_external_hosts() -> None:
    assert scanner.validate_local_url("http://127.0.0.1:8000") == "http://127.0.0.1:8000/"
    assert scanner.validate_local_url("https://localhost/app") == "https://localhost/app"

    for target in (
        "https://example.com/",
        "http://192.0.2.10/",
        "http://localhost.example.com/",
        "http://user:pass@localhost/",
        "file:///etc/passwd",
    ):
        with pytest.raises(scanner.ScopeViolation):
            scanner.validate_local_url(target)


def test_active_scans_require_explicit_opt_in() -> None:
    nuclei = scanner.run_nuclei("http://127.0.0.1:8000")
    nmap = scanner.run_nmap("127.0.0.1")

    assert nuclei.status == "failed"
    assert nmap.status == "failed"
    assert "disabled" in (nuclei.error or "")
    assert "disabled" in (nmap.error or "")


def test_nmap_target_and_port_specification_are_bounded() -> None:
    assert scanner.validate_local_host("127.0.0.1") == "127.0.0.1"
    assert scanner._validate_port_spec("22,80,443,800-810") == "22,80,443,800-810"

    with pytest.raises(scanner.ScopeViolation):
        scanner.validate_local_host("example.com")
    with pytest.raises(ValueError):
        scanner._validate_port_spec("1-65535")
    with pytest.raises(ValueError):
        scanner._validate_port_spec("80;id")


def test_nmap_xml_parser_extracts_only_open_port_metadata() -> None:
    output = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <address addr="127.0.0.1" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="8080">
            <state state="open"/>
            <service name="http-proxy" product="Example" version="1.2"/>
          </port>
          <port protocol="tcp" portid="8081"><state state="closed"/></port>
        </ports>
      </host>
    </nmaprun>"""

    assert scanner.parse_nmap_xml(output) == [
        {
            "host": ["127.0.0.1"],
            "protocol": "tcp",
            "port": 8080,
            "state": "open",
            "service": "http-proxy",
            "product": "Example",
            "version": "1.2",
            "extra_info": None,
        }
    ]


def test_jsonl_parser_rejects_invalid_or_non_object_lines() -> None:
    assert scanner._parse_json_lines('{"template-id":"sample"}\n', "Nuclei") == [
        {"template-id": "sample"}
    ]

    with pytest.raises(scanner.ScannerError):
        scanner._parse_json_lines("{not-json}\n", "Nuclei")
    with pytest.raises(scanner.ScannerError):
        scanner._parse_json_lines("[]\n", "Nuclei")


def test_trivy_results_key_and_subfinder_scope_are_explicit() -> None:
    assert scanner._parse_json_output(
        json.dumps({"Results": [{"Target": "requirements.txt"}]}), "Trivy"
    ) == [{"Target": "requirements.txt"}]
    assert scanner.run_subfinder().status == "disabled"


def test_semgrep_and_trivy_are_confined_to_authorized_roots(tmp_path: Path) -> None:
    allowed = tmp_path / "workspace"
    allowed.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    semgrep = scanner.run_semgrep(outside, allowed_roots=(allowed,))
    trivy = scanner.run_trivy(outside, allowed_roots=(allowed,))

    assert semgrep.status == "failed"
    assert trivy.status == "failed"
    assert "authorized scan root" in (semgrep.error or "")
    assert "authorized scan root" in (trivy.error or "")


def test_httpx_command_receives_only_validated_loopback_target(monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run(argv, *, timeout_seconds, input_text=None):
        captured["argv"] = argv
        captured["timeout_seconds"] = timeout_seconds
        return type("Completed", (), {"stdout": json.dumps({"url": "http://127.0.0.1:8000"})})()

    monkeypatch.setattr(scanner, "_run_process", fake_run)

    result = scanner.run_httpx("http://127.0.0.1:8000")

    assert result.status == "completed"
    assert result.findings == [{"url": "http://127.0.0.1:8000"}]
    assert captured["argv"] == [
        "httpx-toolkit",
        "-u",
        "http://127.0.0.1:8000/",
        "-json",
        "-silent",
        "-sc",
        "-td",
    ]
