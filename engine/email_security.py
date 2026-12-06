import ipaddress
import re
import textwrap
from dataclasses import dataclass
from datetime import UTC, datetime
from email.parser import BytesHeaderParser
from email.policy import default
from email.utils import getaddresses
from typing import Any
from uuid import UUID, uuid4

import dns.exception
import dns.resolver
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
SELECTOR_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,63}$")
AUTH_RESULT_PATTERN = re.compile(
    r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|"
    r"temperror|permerror)\b",
    re.IGNORECASE,
)
EMAIL_PATTERN = re.compile(r"^[^@\s<>]+@[^@\s<>]+$")


class EmailSecurityRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


class DomainAssessmentRequest(EmailSecurityRequest):
    domain: str = Field(min_length=3, max_length=253)
    scope: str = Field(min_length=10, max_length=500)
    authorized: bool
    confirm_assessment: bool
    dkim_selectors: list[str] = Field(default_factory=list, max_length=10)

    @field_validator("domain")
    @classmethod
    def valid_domain(cls, value: str) -> str:
        return validate_domain(value)

    @field_validator("scope")
    @classmethod
    def nonempty_scope(cls, value: str) -> str:
        cleaned = " ".join(value.split())
        if len(cleaned) < 10:
            raise ValueError("Provide a specific assessment scope.")
        return cleaned

    @field_validator("dkim_selectors")
    @classmethod
    def valid_selectors(cls, values: list[str]) -> list[str]:
        if len(set(values)) != len(values):
            raise ValueError("DKIM selectors must be unique.")
        if any(not SELECTOR_PATTERN.fullmatch(value) for value in values):
            raise ValueError("Each DKIM selector must be a DNS label.")
        return values

    @model_validator(mode="after")
    def require_confirmation(self) -> "DomainAssessmentRequest":
        if not self.authorized:
            raise ValueError("Domain ownership or authorization is required.")
        if not self.confirm_assessment:
            raise ValueError("Confirm the assessment before running it.")
        return self


class SimulationRequest(EmailSecurityRequest):
    from_address: str = Field(min_length=5, max_length=254)
    recipient: str = Field(min_length=5, max_length=254)
    envelope_domain: str = Field(min_length=3, max_length=253)
    dkim_domain: str = Field(min_length=3, max_length=253)
    spf_authenticated: bool
    dkim_authenticated: bool
    dmarc_policy: str
    spf_alignment: str = "relaxed"
    dkim_alignment: str = "relaxed"

    @field_validator("from_address", "recipient")
    @classmethod
    def synthetic_address(cls, value: str) -> str:
        normalized = value.strip()
        if not EMAIL_PATTERN.fullmatch(normalized):
            raise ValueError("Enter a valid synthetic email address.")
        validate_domain(normalized.rsplit("@", maxsplit=1)[1])
        if not normalized.rsplit("@", maxsplit=1)[1].lower().endswith(".test"):
            raise ValueError("Simulation addresses must use the reserved .test domain.")
        return normalized

    @field_validator("envelope_domain", "dkim_domain")
    @classmethod
    def synthetic_domain(cls, value: str) -> str:
        normalized = validate_domain(value)
        if not normalized.endswith(".test"):
            raise ValueError("Simulation identities must use the reserved .test domain.")
        return normalized

    @field_validator("dmarc_policy")
    @classmethod
    def valid_policy(cls, value: str) -> str:
        normalized = value.lower()
        if normalized not in {"none", "quarantine", "reject"}:
            raise ValueError("DMARC policy must be none, quarantine, or reject.")
        return normalized

    @field_validator("spf_alignment", "dkim_alignment")
    @classmethod
    def valid_alignment(cls, value: str) -> str:
        normalized = value.lower()
        if normalized not in {"relaxed", "strict"}:
            raise ValueError("Alignment mode must be relaxed or strict.")
        return normalized


class HeaderAnalysisRequest(EmailSecurityRequest):
    content: str = Field(min_length=1, max_length=32_768)


@dataclass(frozen=True)
class DNSAnswer:
    status: str
    values: list[str]
    error: str | None = None


def validate_domain(value: str) -> str:
    normalized = value.strip().rstrip(".").lower()
    try:
        normalized = normalized.encode("idna").decode("ascii")
        ipaddress.ip_address(normalized)
        raise ValueError("A DNS domain name is required, not an IP address.")
    except UnicodeError as error:
        raise ValueError("Domain name is invalid.") from error
    except ValueError as error:
        if str(error).startswith("A DNS domain"):
            raise

    if len(normalized) > 253:
        raise ValueError("Domain name is too long.")
    labels = normalized.split(".")
    if len(labels) < 2 or any(not DOMAIN_LABEL.fullmatch(label) for label in labels):
        raise ValueError("Enter a valid fully qualified domain name.")
    return normalized


def _query_txt(name: str, resolver: Any) -> DNSAnswer:
    try:
        records = resolver.resolve(name, "TXT", lifetime=2.0)
    except dns.resolver.NoAnswer:
        return DNSAnswer("missing", [])
    except dns.resolver.NXDOMAIN:
        return DNSAnswer("missing", [])
    except (dns.resolver.NoNameservers, dns.exception.Timeout):
        return DNSAnswer("lookup_error", [], "DNS TXT lookup failed or timed out.")
    values = [
        b"".join(record.strings).decode("utf-8", errors="replace")
        for record in records
    ]
    return DNSAnswer("found" if values else "missing", values)


def _query_mx(name: str, resolver: Any) -> DNSAnswer:
    try:
        records = resolver.resolve(name, "MX", lifetime=2.0)
    except dns.resolver.NoAnswer:
        return DNSAnswer("missing", [])
    except dns.resolver.NXDOMAIN:
        return DNSAnswer("missing", [])
    except (dns.resolver.NoNameservers, dns.exception.Timeout):
        return DNSAnswer("lookup_error", [], "DNS MX lookup failed or timed out.")
    values = [
        f"{record.preference} {str(record.exchange).rstrip('.').lower()}"
        for record in sorted(records, key=lambda item: item.preference)
    ]
    return DNSAnswer("found" if values else "missing", values)


def _spf_assessment(answer: DNSAnswer) -> tuple[dict[str, Any], list[dict[str, str]]]:
    records = [value for value in answer.values if value.lower().startswith("v=spf1")]
    findings: list[dict[str, str]] = []
    if answer.status == "lookup_error":
        findings.append(
            _finding("medium", "SPF lookup failed", answer.error or "Retry DNS lookup.")
        )
    elif not records:
        findings.append(
            _finding("high", "SPF record missing", "Publish one SPF TXT record.")
        )
    elif len(records) > 1:
        findings.append(
            _finding("high", "Multiple SPF records", "Merge them into one SPF record.")
        )
    else:
        terms = records[0].lower().split()
        if any(term in {"+all", "all"} for term in terms):
            findings.append(
                _finding("critical", "SPF permits any sender", "Remove the +all mechanism.")
            )
        elif any(term == "?all" for term in terms):
            findings.append(
                _finding("medium", "SPF ends with neutral policy", "Use an intentional -all or ~all policy.")
            )
        lookup_terms = sum(
            term.startswith(("include:", "a", "mx", "ptr", "exists:", "redirect="))
            for term in terms
            if term not in {"all", "+all", "-all", "~all", "?all"}
        )
        if lookup_terms > 10:
            findings.append(
                _finding(
                    "high",
                    "SPF DNS lookup limit may be exceeded",
                    "Reduce SPF mechanisms that trigger DNS lookups to ten or fewer.",
                )
            )
    return (
        {
            "status": answer.status,
            "records": records,
            "record_count": len(records),
            "lookup_error": answer.error,
        },
        findings,
    )


def _dmarc_assessment(
    answer: DNSAnswer,
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    records = [value for value in answer.values if value.lower().startswith("v=dmarc1")]
    findings: list[dict[str, str]] = []
    policy = "missing"
    dkim_alignment = "relaxed"
    spf_alignment = "relaxed"
    if answer.status == "lookup_error":
        findings.append(
            _finding("medium", "DMARC lookup failed", answer.error or "Retry DNS lookup.")
        )
    elif not records:
        findings.append(
            _finding("high", "DMARC record missing", "Publish a DMARC policy at _dmarc.")
        )
    elif len(records) > 1:
        findings.append(
            _finding("high", "Multiple DMARC records", "Consolidate to one DMARC TXT record.")
        )
    else:
        tags = {}
        for item in records[0].split(";"):
            key, separator, value = item.strip().partition("=")
            if separator:
                tags[key.lower()] = value.strip().lower()
        policy = tags.get("p", "invalid")
        if policy not in {"none", "quarantine", "reject"}:
            findings.append(
                _finding("high", "Invalid DMARC policy", "Set p=none, p=quarantine, or p=reject.")
            )
        elif policy == "none":
            findings.append(
                _finding("medium", "DMARC is monitoring only", "Move to quarantine or reject after reviewing reports.")
            )
        dkim_alignment = tags.get("adkim", "relaxed")
        spf_alignment = tags.get("aspf", "relaxed")
        if tags.get("pct", "100") != "100":
            findings.append(
                _finding("medium", "DMARC policy is partially applied", "Increase pct to 100 after validating legitimate mail.")
            )
    return (
        {
            "status": answer.status,
            "records": records,
            "policy": policy,
            "dkim_alignment": dkim_alignment,
            "spf_alignment": spf_alignment,
            "lookup_error": answer.error,
        },
        findings,
    )


def _finding(severity: str, title: str, recommendation: str) -> dict[str, str]:
    return {
        "severity": severity,
        "title": title,
        "recommendation": recommendation,
    }


def assess_domain(
    domain: str,
    selectors: list[str],
    resolver: Any | None = None,
) -> dict[str, Any]:
    normalized_domain = validate_domain(domain)
    active_resolver = resolver or dns.resolver.Resolver()

    spf_answer = _query_txt(normalized_domain, active_resolver)
    spf, findings = _spf_assessment(spf_answer)
    dmarc_answer = _query_txt(f"_dmarc.{normalized_domain}", active_resolver)
    dmarc, dmarc_findings = _dmarc_assessment(dmarc_answer)
    findings.extend(dmarc_findings)
    mx_answer = _query_mx(normalized_domain, active_resolver)
    mx = {
        "status": mx_answer.status,
        "records": mx_answer.values,
        "lookup_error": mx_answer.error,
    }
    if mx_answer.status == "missing":
        findings.append(
            _finding("medium", "MX record missing", "Confirm the domain receives no email; otherwise publish MX records.")
        )
    elif mx_answer.status == "lookup_error":
        findings.append(_finding("medium", "MX lookup failed", mx_answer.error or "Retry DNS lookup."))

    dkim_results: list[dict[str, Any]] = []
    for selector in selectors:
        answer = _query_txt(f"{selector}._domainkey.{normalized_domain}", active_resolver)
        key_records = [
            record
            for record in answer.values
            if "p=" in record.lower() and "v=dkim1" in record.lower()
        ]
        result = {
            "selector": selector,
            "status": answer.status,
            "configured": bool(key_records),
            "public_key_present": bool(key_records),
            "lookup_error": answer.error,
        }
        dkim_results.append(result)
        if answer.status == "lookup_error":
            findings.append(
                _finding("medium", f"DKIM lookup failed for {selector}", answer.error or "Retry DNS lookup.")
            )
        elif not key_records:
            findings.append(
                _finding(
                    "medium",
                    f"DKIM selector not found: {selector}",
                    "Confirm the selector used by the mail provider and publish its public key.",
                )
            )

    if not selectors:
        findings.append(
            _finding(
                "info",
                "DKIM selectors not supplied",
                "Provide the selectors configured by your authorized mail provider; selector discovery is not performed.",
            )
        )

    errors = any(
        section.get("status") == "lookup_error"
        for section in (spf, dmarc, mx)
    ) or any(item["status"] == "lookup_error" for item in dkim_results)
    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    highest = max(
        (severity_rank[item["severity"]] for item in findings),
        default=0,
    )
    risk = (
        "unknown"
        if errors
        else "critical"
        if highest >= 4
        else "high"
        if highest == 3
        else "medium"
        if highest == 2
        else "low"
    )
    return {
        "domain": normalized_domain,
        "assessed_at": datetime.now(UTC).isoformat(),
        "spf": spf,
        "dkim": {
            "selectors_checked": selectors,
            "results": dkim_results,
            "status": "not_checked" if not selectors else "checked",
        },
        "dmarc": dmarc,
        "mx": mx,
        "alignment": {
            "spf_mode": dmarc["spf_alignment"],
            "dkim_mode": dmarc["dkim_alignment"],
            "note": "DNS configuration only; per-message SPF/DKIM alignment requires message authentication results.",
        },
        "findings": findings,
        "risk": risk,
        "assessment_status": "incomplete" if errors else "complete",
    }


def simulate_spoofing(payload: SimulationRequest) -> dict[str, Any]:
    from_domain = payload.from_address.rsplit("@", maxsplit=1)[1].lower()
    spf_aligned = _domains_aligned(
        from_domain, payload.envelope_domain, payload.spf_alignment
    )
    dkim_aligned = _domains_aligned(
        from_domain, payload.dkim_domain, payload.dkim_alignment
    )
    spf_pass = payload.spf_authenticated and spf_aligned
    dkim_pass = payload.dkim_authenticated and dkim_aligned
    dmarc_pass = spf_pass or dkim_pass
    disposition = (
        "accepted"
        if dmarc_pass or payload.dmarc_policy == "none"
        else "quarantined"
        if payload.dmarc_policy == "quarantine"
        else "rejected"
    )
    return {
        "simulation_id": str(uuid4()),
        "simulated_at": datetime.now(UTC).isoformat(),
        "from_header": payload.from_address,
        "recipient": payload.recipient,
        "authenticated_sending_identity": {
            "envelope_domain": payload.envelope_domain,
            "spf_authenticated": payload.spf_authenticated,
            "spf_aligned": spf_aligned,
            "dkim_domain": payload.dkim_domain,
            "dkim_authenticated": payload.dkim_authenticated,
            "dkim_aligned": dkim_aligned,
        },
        "dmarc": {
            "policy": payload.dmarc_policy,
            "passed": dmarc_pass,
            "disposition": disposition,
        },
        "mode": "synthetic-only; no DNS queries and no SMTP connection or email sent",
    }


def _domains_aligned(from_domain: str, auth_domain: str, mode: str) -> bool:
    if mode == "strict":
        return from_domain == auth_domain
    from_labels = from_domain.split(".")
    auth_labels = auth_domain.split(".")
    return len(from_labels) >= 2 and len(auth_labels) >= 2 and from_labels[-2:] == auth_labels[-2:]


def _mask_address(value: str) -> str:
    if "@" not in value:
        return "[REDACTED]"
    local, domain = value.rsplit("@", maxsplit=1)
    return f"{local[:1]}***@{domain}"


def analyze_headers(content: str) -> dict[str, Any]:
    raw = content.encode("utf-8")
    header = BytesHeaderParser(policy=default).parsebytes(raw)
    from_values = header.get_all("From", [])
    reply_values = header.get_all("Reply-To", [])
    return_values = header.get_all("Return-Path", [])
    authentication_results = header.get_all("Authentication-Results", [])
    received_values = header.get_all("Received", [])

    def parsed_addresses(values: list[Any]) -> list[str]:
        return [
            address.lower()
            for _, address in getaddresses([str(value) for value in values])
            if address
        ]

    original_from = parsed_addresses(from_values)
    original_reply = parsed_addresses(reply_values)
    original_return = parsed_addresses(return_values)
    from_addresses = [_mask_address(address) for address in original_from]
    reply_addresses = [_mask_address(address) for address in original_reply]
    return_addresses = [_mask_address(address) for address in original_return]
    statuses: dict[str, list[str]] = {"spf": [], "dkim": [], "dmarc": []}
    for value in authentication_results:
        for mechanism, result in AUTH_RESULT_PATTERN.findall(str(value)):
            statuses[mechanism.lower()].append(result.lower())

    findings: list[dict[str, str]] = []
    if len(original_from) > 1:
        findings.append(_finding("medium", "Multiple From addresses", "Verify whether multiple author identities are expected."))
    if original_from and original_reply:
        if _address_domain(original_from[0]) != _address_domain(original_reply[0]):
            findings.append(_finding("high", "Reply-To domain differs from From", "Verify the reply destination through a trusted channel."))
    if original_from and original_return:
        if _address_domain(original_from[0]) != _address_domain(original_return[0]):
            findings.append(_finding("low", "Return-Path domain differs from From", "This can be legitimate; verify alignment against the domain's DMARC policy."))
    for mechanism, results in statuses.items():
        if any(result in {"fail", "softfail", "permerror"} for result in results):
            findings.append(
                _finding("high", f"{mechanism.upper()} authentication failure reported", "Review the complete message path and authorized sender configuration.")
            )
    if not authentication_results:
        findings.append(_finding("info", "No Authentication-Results header", "Use trusted receiving-system logs; this header can be forged outside the receiver's trusted boundary."))

    return {
        "analyzed_at": datetime.now(UTC).isoformat(),
        "headers": {
            "from": from_addresses,
            "reply_to": reply_addresses,
            "return_path": return_addresses,
            "received_hops": len(received_values),
            "authentication_results": statuses,
            "message_id_present": bool(header.get("Message-ID")),
            "message_id": "[REDACTED]" if header.get("Message-ID") else None,
        },
        "findings": findings,
        "privacy": "Addresses are masked; raw headers and message bodies are not stored.",
    }


def _address_domain(address: str) -> str:
    return address.rsplit("@", maxsplit=1)[1].lower() if "@" in address else ""


def render_pdf_report(report: dict[str, Any]) -> bytes:
    lines = [
        "FX1 SHADOWCORE - EMAIL SECURITY REPORT",
        f"Report ID: {report.get('report_id', 'simulation')}",
        f"Target: {report.get('domain', 'Synthetic simulation')}",
        f"Assessed: {report.get('assessed_at', report.get('simulated_at', ''))}",
        f"Risk: {report.get('risk', report.get('dmarc', {}).get('disposition', 'informational'))}",
        "",
        "Findings",
    ]
    for finding in report.get("findings", []):
        lines.extend(
            textwrap.wrap(
                f"[{finding['severity'].upper()}] {finding['title']}: {finding['recommendation']}",
                width=88,
            )
        )
    if len(lines) == 6:
        lines.append("No additional findings.")

    def pdf_escape(value: str) -> str:
        safe = value.encode("ascii", errors="replace").decode("ascii")
        return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    commands = ["BT", "/F1 10 Tf", "50 790 Td", "14 TL"]
    for index, line in enumerate(lines[:48]):
        if index:
            commands.append("T*")
        commands.append(f"({pdf_escape(line)}) Tj")
    commands.append("ET")
    stream = "\n".join(commands).encode("ascii")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"\nendstream",
    ]
    output = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for index, obj in enumerate(objects, start=1):
        offsets.append(len(output))
        output.extend(f"{index} 0 obj\n".encode("ascii"))
        output.extend(obj)
        output.extend(b"\nendobj\n")
    xref_offset = len(output)
    output.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    output.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(output)
