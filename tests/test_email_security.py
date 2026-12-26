from pathlib import Path
from types import SimpleNamespace

import dns.resolver
from fastapi.testclient import TestClient

from engine.app import EngineSettings, create_app
from engine.email_security import (
    DNSAnswer,
    _dmarc_assessment,
    _spf_assessment,
    analyze_headers,
    assess_domain,
    render_pdf_report,
    simulate_spoofing,
)


class FakeTXT:
    def __init__(self, value: str) -> None:
        self.strings = (value.encode("ascii"),)


class FakeResolver:
    def __init__(self, answers: dict[tuple[str, str], list[object]]) -> None:
        self.answers = answers

    def resolve(self, name: str, record_type: str, lifetime: float):
        answer = self.answers.get((name, record_type))
        if answer is None:
            raise dns.resolver.NoAnswer()
        return answer


def test_domain_assessment_uses_provided_dns_answers() -> None:
    resolver = FakeResolver(
        {
            ("example.com", "TXT"): [FakeTXT("v=spf1 include:mail.example.net -all")],
            ("_dmarc.example.com", "TXT"): [
                FakeTXT("v=DMARC1; p=reject; adkim=s; aspf=r; pct=100")
            ],
            ("example.com", "MX"): [
                SimpleNamespace(preference=10, exchange="mx.example.com.")
            ],
            ("selector1._domainkey.example.com", "TXT"): [
                FakeTXT("v=DKIM1; k=rsa; p=synthetic-public-key")
            ],
        }
    )

    result = assess_domain("EXAMPLE.com.", ["selector1"], resolver)

    assert result["domain"] == "example.com"
    assert result["spf"]["records"] == ["v=spf1 include:mail.example.net -all"]
    assert result["dmarc"]["policy"] == "reject"
    assert result["dkim"]["results"][0]["public_key_present"] is True
    assert result["mx"]["records"] == ["10 mx.example.com"]
    assert result["assessment_status"] == "complete"
    assert not result["findings"]


def test_spf_and_dmarc_report_weak_or_missing_configuration() -> None:
    spf, spf_findings = _spf_assessment(
        DNSAnswer("found", ["v=spf1 +all"])
    )
    dmarc, dmarc_findings = _dmarc_assessment(
        DNSAnswer("missing", [])
    )

    assert spf["record_count"] == 1
    assert any(item["severity"] == "critical" for item in spf_findings)
    assert dmarc["policy"] == "missing"
    assert dmarc_findings[0]["severity"] == "high"


def test_invalid_domain_and_selector_are_rejected() -> None:
    from pydantic import ValidationError

    from engine.email_security import DomainAssessmentRequest

    for domain in ("127.0.0.1", "localhost", "bad..example.com"):
        try:
            DomainAssessmentRequest(
                domain=domain,
                scope="Authorized mail configuration",
                authorized=True,
                confirm_assessment=True,
            )
        except ValidationError:
            pass
        else:
            raise AssertionError(f"Invalid domain was accepted: {domain}")


def test_simulation_is_test_only_and_evaluates_alignment() -> None:
    from engine.email_security import SimulationRequest

    payload = SimulationRequest(
        from_address="executive@company.test",
        recipient="analyst@company.test",
        envelope_domain="attacker.test",
        dkim_domain="attacker.test",
        spf_authenticated=True,
        dkim_authenticated=True,
        dmarc_policy="quarantine",
    )

    result = simulate_spoofing(payload)

    assert result["dmarc"] == {
        "policy": "quarantine",
        "passed": False,
        "disposition": "quarantined",
    }
    assert "no DNS queries" in result["mode"]
    assert "no SMTP connection" in result["mode"]


def test_simulation_rejects_non_test_identities() -> None:
    from pydantic import ValidationError

    from engine.email_security import SimulationRequest

    try:
        SimulationRequest(
            from_address="person@example.com",
            recipient="analyst@company.test",
            envelope_domain="attacker.test",
            dkim_domain="attacker.test",
            spf_authenticated=False,
            dkim_authenticated=False,
            dmarc_policy="reject",
        )
    except ValidationError:
        return
    raise AssertionError("A non-.test identity must not enter the simulation")


def test_header_analysis_masks_addresses_and_does_not_return_raw_values() -> None:
    result = analyze_headers(
        "From: Executive <executive@example.com>\n"
        "Reply-To: attacker@outside.test\n"
        "Return-Path: <bounce@example.com>\n"
        "Authentication-Results: mx.example; spf=fail; dkim=pass; dmarc=fail\n"
        "Message-ID: <private-message-id@example.com>\n"
        "Received: by mx.example\n\n"
        "private body content"
    )
    serialized = str(result)

    assert result["headers"]["from"] == ["e***@example.com"]
    assert result["headers"]["reply_to"] == ["a***@outside.test"]
    assert result["headers"]["authentication_results"]["spf"] == ["fail"]
    assert any("Reply-To domain differs" in item["title"] for item in result["findings"])
    assert "executive@example.com" not in serialized
    assert "private-message-id" not in serialized
    assert "private body content" not in serialized


def test_email_api_authorization_storage_and_report_exports(tmp_path: Path) -> None:
    app = create_app(
        EngineSettings(
            scan_roots=(),
            database_path=tmp_path / "email.sqlite3",
            api_token="test-only-token",
        )
    )
    with TestClient(
        app,
        base_url="http://127.0.0.1:8765",
        client=("127.0.0.1", 8765),
    ) as client:
        denied = client.post(
            "/api/v1/email-security/simulations",
            json={},
        )
        headers = {"Authorization": "Bearer test-only-token"}
        unauthorized_assessment = client.post(
            "/api/v1/email-security/domains/assess",
            headers=headers,
            json={
                "domain": "example.com",
                "scope": "Email gateway configuration",
                "authorized": False,
                "confirm_assessment": True,
            },
        )
        simulation = client.post(
            "/api/v1/email-security/simulations",
            headers=headers,
            json={
                "from_address": "executive@company.test",
                "recipient": "analyst@company.test",
                "envelope_domain": "attacker.test",
                "dkim_domain": "attacker.test",
                "spf_authenticated": False,
                "dkim_authenticated": False,
                "dmarc_policy": "reject",
            },
        )
        header_analysis = client.post(
            "/api/v1/email-security/headers/analyze",
            headers=headers,
            json={
                "content": (
                    "From: private.person@example.com\n"
                    "Authentication-Results: mx.example; spf=pass\n\n"
                    "private message body"
                )
            },
        )
        history = client.get("/api/v1/email-security/history", headers=headers)
        record_id = simulation.json()["record_id"]
        json_report = client.get(
            f"/api/v1/email-security/reports/{record_id}?format=json",
            headers=headers,
        )
        pdf_report = client.get(
            f"/api/v1/email-security/reports/{record_id}?format=pdf",
            headers=headers,
        )

    assert denied.status_code == 401
    assert unauthorized_assessment.status_code == 422
    assert simulation.status_code == 200
    assert header_analysis.status_code == 200
    assert "private.person@example.com" not in header_analysis.text
    assert "private message body" not in header_analysis.text
    assert len(history.json()["records"]) == 2
    assert {record["record_type"] for record in history.json()["records"]} == {
        "synthetic_simulation",
        "header_analysis",
    }
    assert json_report.json()["record_id"] == record_id
    assert pdf_report.headers["content-type"] == "application/pdf"
    assert pdf_report.content.startswith(b"%PDF-1.4")
    assert b"startxref" in pdf_report.content
    assert b"synthetic .test identities" not in pdf_report.content


def test_domain_assessment_enforces_attestation_and_persists_actual_values(
    tmp_path: Path, monkeypatch
) -> None:
    from engine import app as engine_app

    calls: list[tuple[str, list[str]]] = []

    def fake_assess(domain: str, selectors: list[str]) -> dict[str, object]:
        calls.append((domain, selectors))
        return {
            "domain": domain,
            "assessed_at": "2026-12-26T00:00:00+00:00",
            "risk": "low",
            "findings": [],
            "assessment_status": "complete",
        }

    monkeypatch.setattr(engine_app, "assess_domain", fake_assess)
    app = engine_app.create_app(
        engine_app.EngineSettings(
            scan_roots=(),
            database_path=tmp_path / "email.sqlite3",
            api_token="test-only-token",
        )
    )
    valid_payload = {
        "domain": "example.com",
        "scope": "  Authorized   mail gateway review  ",
        "authorized": True,
        "confirm_assessment": True,
        "dkim_selectors": ["selector1"],
    }
    with TestClient(
        app,
        base_url="http://127.0.0.1:8765",
        client=("127.0.0.1", 8765),
    ) as client:
        headers = {"Authorization": "Bearer test-only-token"}
        missing_authorization = client.post(
            "/api/v1/email-security/domains/assess",
            headers=headers,
            json={**valid_payload, "authorized": False},
        )
        missing_confirmation = client.post(
            "/api/v1/email-security/domains/assess",
            headers=headers,
            json={**valid_payload, "confirm_assessment": False},
        )
        short_scope = client.post(
            "/api/v1/email-security/domains/assess",
            headers=headers,
            json={**valid_payload, "scope": "short"},
        )
        accepted = client.post(
            "/api/v1/email-security/domains/assess",
            headers=headers,
            json=valid_payload,
        )
        history = client.get("/api/v1/email-security/history", headers=headers)
        record_id = accepted.json()["record_id"]
        report = client.get(
            f"/api/v1/email-security/reports/{record_id}?format=json",
            headers=headers,
        )

    assert missing_authorization.status_code == 422
    assert missing_confirmation.status_code == 422
    assert short_scope.status_code == 422
    assert calls == [("example.com", ["selector1"])]

    body = accepted.json()
    assert accepted.status_code == 200
    assert body["scope"] == "Authorized mail gateway review"
    assert body["authorization"] == {
        "authorized": True,
        "confirm_assessment": True,
        "scope": "Authorized mail gateway review",
        "attested_at": body["authorization_attested_at"],
    }
    assert body["authorization_confirmed"] is True

    records = history.json()["records"]
    assert len(records) == 1
    assert records[0]["scope"] == "Authorized mail gateway review"
    assert records[0]["payload"]["authorization"] == body["authorization"]
    assert records[0]["payload"]["authorization_confirmed"] is True
    assert report.json()["authorization"] == body["authorization"]


def test_pdf_escapes_parentheses_and_backslashes() -> None:
    report = {
        "findings": [
            {
                "severity": "low",
                "title": "Check (mail) path",
                "recommendation": r"Review C:\mail\config",
            }
        ]
    }

    pdf = render_pdf_report(report)

    assert b"Check \\(mail\\) path" in pdf
    assert b"C:\\\\mail\\\\config" in pdf
