"""Local-lab security scanner orchestration.

Network scanning is restricted to loopback targets. Active scans require an
explicit ``allow_local_active_scans=True`` opt-in. Subfinder is intentionally
not invoked because its domain enumeration targets public infrastructure.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


DEFAULT_TIMEOUT_SECONDS = 120
MAX_OUTPUT_BYTES = 8_000_000
MAX_FINDINGS = 5_000
ACTIVE_SCAN_REQUIRED_MESSAGE = (
    "Active scanning is disabled. Pass allow_local_active_scans=True only "
    "for a local, authorized lab."
)


class ScannerError(RuntimeError):
    """Base error for scanner setup, execution, or parsing failures."""


class ScopeViolation(ScannerError):
    """Raised when a requested target or path is outside the local scope."""


class ToolUnavailable(ScannerError):
    """Raised when a requested command-line tool is not installed."""


@dataclass
class ToolResult:
    tool: str
    status: str
    started_at: str
    duration_seconds: float
    findings: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None


def _is_loopback_host(host: str) -> bool:
    normalized = host.rstrip(".").lower()
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def validate_local_url(value: str) -> str:
    """Return a normalized HTTP(S) URL only when it targets loopback."""
    if not isinstance(value, str) or not value or len(value) > 4096:
        raise ScopeViolation("A valid local HTTP(S) URL is required.")
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        _ = parsed.port
    except ValueError as error:
        raise ScopeViolation("The target URL is malformed.") from error

    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or not _is_loopback_host(hostname)
    ):
        raise ScopeViolation("Network targets must be HTTP(S) URLs on loopback.")

    return urlunsplit(
        (parsed.scheme.lower(), parsed.netloc, parsed.path or "/", parsed.query, "")
    )


def validate_local_host(value: str) -> str:
    """Validate an Nmap target as one loopback hostname or IP address."""
    host = value.strip().strip("[]")
    if not host or len(host) > 253 or not _is_loopback_host(host):
        raise ScopeViolation("Network targets must be localhost or a loopback IP.")
    return host


def _validate_port_spec(value: str) -> str:
    if not value or len(value) > 64:
        raise ValueError("Invalid port specification.")
    pieces = value.split(",")
    for piece in pieces:
        bounds = piece.split("-")
        if len(bounds) not in {1, 2} or not all(item.isdigit() for item in bounds):
            raise ValueError("Ports must be numeric values or numeric ranges.")
        numbers = [int(item) for item in bounds]
        if any(number < 1 or number > 1024 for number in numbers):
            raise ValueError("Local lab scans are restricted to ports 1-1024.")
        if len(numbers) == 2 and numbers[0] > numbers[1]:
            raise ValueError("Port range start must not exceed its end.")
    return value


def _parse_json_lines(text: str, tool: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as error:
            raise ScannerError(
                f"{tool} returned invalid JSON on output line {line_number}."
            ) from error
        if not isinstance(item, dict):
            raise ScannerError(f"{tool} returned a non-object JSON finding.")
        findings.append(item)
        if len(findings) >= MAX_FINDINGS:
            break
    return findings


def parse_nmap_xml(xml_text: str) -> list[dict[str, Any]]:
    """Extract open TCP/UDP ports and service metadata from Nmap XML."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as error:
        raise ScannerError("Nmap returned malformed XML.") from error

    findings: list[dict[str, Any]] = []
    for host in root.findall("host"):
        addresses = [
            item.attrib.get("addr", "")
            for item in host.findall("address")
            if item.attrib.get("addr")
        ]
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.attrib.get("state") != "open":
                continue
            service = port.find("service")
            findings.append(
                {
                    "host": addresses,
                    "protocol": port.attrib.get("protocol"),
                    "port": int(port.attrib["portid"]),
                    "state": "open",
                    "service": service.attrib.get("name") if service is not None else None,
                    "product": service.attrib.get("product") if service is not None else None,
                    "version": service.attrib.get("version") if service is not None else None,
                    "extra_info": service.attrib.get("extrainfo") if service is not None else None,
                }
            )
            if len(findings) >= MAX_FINDINGS:
                return findings
    return findings


def _run_process(
    argv: Sequence[str],
    *,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    if not argv:
        raise ValueError("A command is required.")
    executable = shutil.which(argv[0])
    if executable is None:
        raise ToolUnavailable(f"Required scanner executable was not found: {argv[0]}")

    try:
        completed = subprocess.run(
            [executable, *argv[1:]],
            input=input_text,
            capture_output=True,
            check=False,
            encoding="utf-8",
            errors="replace",
            shell=False,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired as error:
        raise ScannerError(f"{argv[0]} exceeded its {timeout_seconds}s timeout.") from error
    except OSError as error:
        raise ScannerError(f"Could not start {argv[0]}.") from error

    if (
        len(completed.stdout.encode("utf-8")) > MAX_OUTPUT_BYTES
        or len(completed.stderr.encode("utf-8")) > MAX_OUTPUT_BYTES
    ):
        raise ScannerError(f"{argv[0]} output exceeded the configured size limit.")
    if completed.returncode != 0:
        detail = completed.stderr.strip()[:1000] or f"exit code {completed.returncode}"
        raise ScannerError(f"{argv[0]} failed: {detail}")
    return completed


def _tool_result(tool: str, operation):
    started = time.monotonic()
    timestamp = datetime.now(UTC).isoformat()
    try:
        findings = operation()
        return ToolResult(
            tool=tool,
            status="completed",
            started_at=timestamp,
            duration_seconds=round(time.monotonic() - started, 3),
            findings=findings,
        )
    except (ScannerError, OSError, ValueError) as error:
        return _failed_tool_result(tool, error, timestamp, time.monotonic() - started)


def _failed_tool_result(
    tool: str,
    error: Exception,
    started_at: str | None = None,
    duration_seconds: float = 0,
) -> ToolResult:
    return ToolResult(
        tool=tool,
        status="failed",
        started_at=started_at or datetime.now(UTC).isoformat(),
        duration_seconds=round(duration_seconds, 3),
        error=str(error),
    )


class _RejectRedirects(HTTPRedirectHandler):
    def redirect_request(
        self, _request, _response, _code, _message, _headers, _new_url
    ):
        return None


class ZapClient:
    """Small ZAP REST client that only accepts its loopback daemon."""

    def __init__(
        self,
        base_url: str = "http://localhost:8080",
        api_key: str | None = None,
        timeout_seconds: int = 10,
    ) -> None:
        parsed = urlsplit(base_url)
        if (
            parsed.scheme != "http"
            or parsed.hostname not in {"localhost", "127.0.0.1", "::1"}
            or parsed.port != 8080
            or parsed.path not in {"", "/"}
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ScopeViolation("ZAP must use the local daemon at port 8080.")
        self.base_url = "http://localhost:8080"
        self.api_key = api_key if api_key is not None else os.environ.get("ZAP_API_KEY", "")
        self.timeout_seconds = timeout_seconds
        self._opener = build_opener(_RejectRedirects)

    def _request(self, component: str, category: str, action: str, params: dict[str, Any]):
        query = dict(params)
        if self.api_key:
            query["apikey"] = self.api_key
        path = f"/JSON/{component}/{category}/{action}/"
        url = f"{self.base_url}{path}?{urlencode(query)}"
        request = Request(url, headers={"Accept": "application/json"})
        try:
            with self._opener.open(request, timeout=self.timeout_seconds) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except HTTPError as error:
            raise ScannerError(f"ZAP API returned HTTP {error.code}.") from error
        except (URLError, TimeoutError, json.JSONDecodeError) as error:
            raise ScannerError("Could not complete the ZAP API request.") from error
        if not isinstance(payload, dict):
            raise ScannerError("ZAP API returned an invalid response.")
        return payload

    def _wait_for_scan(self, component: str, scan_id: str, deadline: float) -> None:
        while time.monotonic() < deadline:
            status_payload = self._request(
                component, "view", "status", {"scanId": scan_id}
            )
            status_value = status_payload.get("status")
            try:
                progress = int(status_value)
            except (TypeError, ValueError) as error:
                raise ScannerError("ZAP returned an invalid scan status.") from error
            if progress >= 100:
                return
            time.sleep(0.5)
        raise ScannerError("ZAP scan exceeded its configured timeout.")

    def scan_url(
        self,
        target_url: str,
        *,
        allow_active_scan: bool = False,
        timeout_seconds: int = 300,
    ) -> list[dict[str, Any]]:
        target = validate_local_url(target_url)
        if not allow_active_scan:
            raise ScannerError(ACTIVE_SCAN_REQUIRED_MESSAGE)
        deadline = time.monotonic() + timeout_seconds

        spider = self._request(
            "spider",
            "action",
            "scan",
            {"url": target, "subtreeOnly": "true"},
        )
        spider_id = spider.get("scan")
        if spider_id is None:
            raise ScannerError("ZAP did not return a spider scan identifier.")
        self._wait_for_scan("spider", str(spider_id), deadline)

        active = self._request(
            "ascan",
            "action",
            "scan",
            {"url": target, "recurse": "false"},
        )
        active_id = active.get("scan")
        if active_id is None:
            raise ScannerError("ZAP did not return an active scan identifier.")
        self._wait_for_scan("ascan", str(active_id), deadline)

        alerts = self._request(
            "core", "view", "alerts", {"baseurl": target, "start": 0, "count": MAX_FINDINGS}
        ).get("alerts")
        if not isinstance(alerts, list):
            raise ScannerError("ZAP returned an invalid alert list.")
        return [item for item in alerts[:MAX_FINDINGS] if isinstance(item, dict)]


def run_zap_scan(
    target_url: str,
    *,
    client: ZapClient | None = None,
    allow_active_scan: bool = False,
    timeout_seconds: int = 300,
) -> ToolResult:
    return _tool_result(
        "owasp_zap",
        lambda: (client or ZapClient()).scan_url(
            target_url, allow_active_scan=allow_active_scan, timeout_seconds=timeout_seconds
        ),
    )


def run_nuclei(
    target_url: str,
    *,
    allow_active_scan: bool = False,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
) -> ToolResult:
    def operation() -> list[dict[str, Any]]:
        target = validate_local_url(target_url)
        if not allow_active_scan:
            raise ScannerError(ACTIVE_SCAN_REQUIRED_MESSAGE)
        output = _run_process(
            [
                "nuclei",
                "--target",
                target,
                "-jsonl",
                "-severity",
                "info,low,medium,high,critical",
                "-silent",
            ],
            timeout_seconds=timeout_seconds,
        ).stdout
        return _parse_json_lines(output, "Nuclei")

    return _tool_result(
        "nuclei",
        operation,
    )


def run_nmap(
    target: str,
    *,
    ports: str = "1-1024",
    allow_active_scan: bool = False,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
) -> ToolResult:
    def operation() -> list[dict[str, Any]]:
        host = validate_local_host(target)
        port_spec = _validate_port_spec(ports)
        if not allow_active_scan:
            raise ScannerError(ACTIVE_SCAN_REQUIRED_MESSAGE)
        output = _run_process(
            ["nmap", "-sV", "-oX", "-", "-p", port_spec, host],
            timeout_seconds=timeout_seconds,
        ).stdout
        return parse_nmap_xml(output)

    return _tool_result(
        "nmap",
        operation,
    )


def run_httpx(
    target_url: str,
    *,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
) -> ToolResult:
    def operation() -> list[dict[str, Any]]:
        target = validate_local_url(target_url)
        output = _run_process(
            [
                "httpx-toolkit",
                "-u",
                target,
                "-json",
                "-silent",
                "-sc",
                "-td",
            ],
            timeout_seconds=timeout_seconds,
        ).stdout
        return _parse_json_lines(output, "httpx")

    return _tool_result(
        "httpx",
        operation,
    )


def run_subfinder() -> ToolResult:
    """Report that external domain enumeration is intentionally disabled."""
    return ToolResult(
        tool="subfinder",
        status="disabled",
        started_at=datetime.now(UTC).isoformat(),
        duration_seconds=0,
        error="External domain enumeration is disabled in this local-only module.",
    )


def _resolve_allowed_path(path: str | Path, allowed_roots: Sequence[Path]) -> Path:
    candidate = Path(path).expanduser().resolve(strict=True)
    if not candidate.is_dir():
        raise ValueError("Scanner path must be an existing directory.")
    roots = [root.expanduser().resolve(strict=True) for root in allowed_roots]
    if not roots:
        raise ScopeViolation("At least one authorized local scan root is required.")
    if not any(candidate == root or root in candidate.parents for root in roots):
        raise ScopeViolation("Local file scans must stay within an authorized scan root.")
    return candidate


def run_semgrep(
    path: str | Path,
    *,
    allowed_roots: Sequence[Path],
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
) -> ToolResult:
    try:
        local_path = _resolve_allowed_path(path, allowed_roots)
    except (OSError, ValueError, ScopeViolation) as error:
        return _failed_tool_result("semgrep", error)

    return _tool_result(
        "semgrep",
        lambda: _parse_json_output(
            _run_process(
                ["semgrep", "scan", "--config", "p/security-audit", "--json", str(local_path)],
                timeout_seconds=timeout_seconds,
            ).stdout,
            "Semgrep",
        ),
    )


def run_trivy(
    path: str | Path,
    *,
    allowed_roots: Sequence[Path],
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
) -> ToolResult:
    try:
        local_path = _resolve_allowed_path(path, allowed_roots)
    except (OSError, ValueError, ScopeViolation) as error:
        return _failed_tool_result("trivy", error)

    return _tool_result(
        "trivy",
        lambda: _parse_json_output(
            _run_process(
                [
                    "trivy",
                    "fs",
                    "--scanners",
                    "vuln,misconfig,secret",
                    "--format",
                    "json",
                    "--quiet",
                    str(local_path),
                ],
                timeout_seconds=timeout_seconds,
            ).stdout,
            "Trivy",
        ),
    )


def _parse_json_output(text: str, tool: str) -> list[dict[str, Any]]:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as error:
        raise ScannerError(f"{tool} returned invalid JSON.") from error
    if not isinstance(payload, dict):
        raise ScannerError(f"{tool} returned an invalid JSON document.")
    findings = payload.get(
        "results", payload.get("findings", payload.get("Results", []))
    )
    if not isinstance(findings, list):
        raise ScannerError(f"{tool} returned an invalid findings list.")
    return [item for item in findings[:MAX_FINDINGS] if isinstance(item, dict)]


class SecurityScannerEngine:
    """Run a bounded local audit and aggregate structured per-tool results."""

    def __init__(
        self,
        *,
        allowed_roots: Sequence[Path] | None = None,
        allow_local_active_scans: bool = False,
        zap_client: ZapClient | None = None,
    ) -> None:
        self.allowed_roots = tuple(
            allowed_roots if allowed_roots is not None else (Path.cwd(),)
        )
        self.allow_local_active_scans = allow_local_active_scans
        self.zap_client = zap_client

    def run_audit(
        self,
        *,
        target_urls: Sequence[str] = (),
        code_paths: Sequence[str | Path] = (),
        include_network_tools: bool = False,
    ) -> dict[str, Any]:
        results: list[ToolResult] = []
        if include_network_tools:
            results.append(run_subfinder())
            for target_url in target_urls:
                results.append(
                    run_httpx(target_url)
                )
                results.append(
                    run_nuclei(
                        target_url,
                        allow_active_scan=self.allow_local_active_scans,
                    )
                )
                results.append(
                    run_zap_scan(
                        target_url,
                        client=self.zap_client,
                        allow_active_scan=self.allow_local_active_scans,
                    )
                )
                try:
                    host = urlsplit(validate_local_url(target_url)).hostname or ""
                    if host == "localhost" or _is_loopback_host(host):
                        results.append(
                            run_nmap(
                                host,
                                allow_active_scan=self.allow_local_active_scans,
                            )
                        )
                except ScopeViolation as error:
                    results.append(_failed_tool_result("nmap", error))

        for code_path in code_paths:
            results.append(run_semgrep(code_path, allowed_roots=self.allowed_roots))
            results.append(run_trivy(code_path, allowed_roots=self.allowed_roots))

        return {
            "report_version": "1.0",
            "generated_at": datetime.now(UTC).isoformat(),
            "scope": {
                "network": "loopback only",
                "active_scans_enabled": self.allow_local_active_scans,
                "filesystem_roots": [str(root.resolve()) for root in self.allowed_roots],
                "external_enumeration": "disabled",
            },
            "results": [asdict(result) for result in results],
        }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run local-only security scanner checks.")
    parser.add_argument(
        "--target",
        action="append",
        default=[],
        help="Loopback HTTP(S) target; may be supplied multiple times.",
    )
    parser.add_argument(
        "--code-path",
        action="append",
        default=[],
        help="Local directory under the current workspace to scan.",
    )
    parser.add_argument(
        "--network",
        action="store_true",
        help="Run network tools against the supplied loopback targets.",
    )
    parser.add_argument(
        "--enable-local-active-scans",
        action="store_true",
        help="Explicitly allow active scanners against loopback lab targets only.",
    )
    args = parser.parse_args(argv)

    engine = SecurityScannerEngine(
        allowed_roots=(Path.cwd(),),
        allow_local_active_scans=args.enable_local_active_scans,
    )
    report = engine.run_audit(
        target_urls=args.target,
        code_paths=args.code_path,
        include_network_tools=args.network,
    )
    json.dump(report, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 1 if any(item["status"] == "failed" for item in report["results"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
