from pathlib import Path

from fastapi.testclient import TestClient

from engine.app import EngineSettings, create_app


def make_client(tmp_path: Path, token: str | None = "test-only-token"):
    root = tmp_path / "authorized"
    root.mkdir()
    (root / "fixture.txt").write_text(
        "api_key=synthetic-fixture-token\n", encoding="utf-8"
    )
    settings = EngineSettings(
        scan_roots=(root,),
        database_path=tmp_path / "data" / "findings.sqlite3",
        api_token=token,
    )
    app = create_app(settings)
    return TestClient(
        app,
        base_url="http://127.0.0.1:8765",
        client=("127.0.0.1", 8765),
    )


def test_scan_requires_bearer_token(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        response = client.get("/api/v1/scan-roots")

    assert response.status_code == 401


def test_scan_returns_masked_findings_and_history(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        headers = {"Authorization": "Bearer test-only-token"}
        roots = client.get("/api/v1/scan-roots", headers=headers)
        response = client.post(
            "/api/v1/scans",
            headers=headers,
            json={"root_id": "root-1"},
        )
        history = client.get("/api/v1/scans", headers=headers)

    assert roots.json()["roots"] == [
        {"root_id": "root-1", "label": "Authorized folder 1"}
    ]
    assert response.status_code == 201
    assert response.json()["findings"][0]["evidence"] == "api_key=[REDACTED]"
    assert "synthetic-fixture-token" not in response.text
    assert history.json()["scans"][0]["scan_id"] == response.json()["scan_id"]


def test_scan_rejects_unconfigured_root(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        response = client.post(
            "/api/v1/scans",
            headers={"Authorization": "Bearer test-only-token"},
            json={"root_id": "root-2"},
        )

    assert response.status_code == 404


def test_service_fails_closed_when_token_is_unconfigured(tmp_path: Path) -> None:
    with make_client(tmp_path, token=None) as client:
        response = client.get(
            "/api/v1/scan-roots",
            headers={"Authorization": "Bearer test-only-token"},
        )

    assert response.status_code == 503


def test_health_endpoint_only_reports_configuration_state(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ready",
        "scan_roots_configured": True,
    }


def test_authenticated_health_reports_engine_version_and_rejects_bad_tokens(
    tmp_path: Path,
) -> None:
    with make_client(tmp_path) as client:
        missing_token = client.get("/api/v1/health")
        incorrect_token = client.get(
            "/api/v1/health",
            headers={"Authorization": "Bearer incorrect-test-token"},
        )
        authenticated = client.get(
            "/api/v1/health",
            headers={"Authorization": "Bearer test-only-token"},
        )

    assert missing_token.status_code == 401
    assert incorrect_token.status_code == 401
    assert authenticated.status_code == 200
    assert authenticated.json() == {"status": "ready", "version": "0.1.0"}


def test_password_strength_is_offline_and_does_not_echo_input(tmp_path: Path) -> None:
    secret = "SyntheticPassphrase!2026"
    with make_client(tmp_path) as client:
        response = client.post(
            "/api/v1/password-strength",
            headers={"Authorization": "Bearer test-only-token"},
            json={"password": secret},
        )

    assert response.status_code == 200
    assert response.json()["rating"] in {"strong", "very strong"}
    assert "offline heuristic" in response.json()["method"]
    assert secret not in response.text


def test_password_validation_does_not_echo_oversized_input(tmp_path: Path) -> None:
    secret = "synthetic-secret-" * 20
    with make_client(tmp_path) as client:
        response = client.post(
            "/api/v1/password-strength",
            headers={"Authorization": "Bearer test-only-token"},
            json={"password": secret},
        )

    assert response.status_code == 422
    assert secret not in response.text


def test_service_rejects_non_loopback_clients(tmp_path: Path) -> None:
    root = tmp_path / "authorized"
    root.mkdir()
    app = create_app(
        EngineSettings(
            scan_roots=(root,),
            database_path=tmp_path / "data" / "findings.sqlite3",
            api_token="test-only-token",
        )
    )
    with TestClient(
        app,
        base_url="http://127.0.0.1:8765",
        client=("192.0.2.10", 12345),
    ) as client:
        response = client.get("/health")

    assert response.status_code == 403


def test_scan_endpoint_is_rate_limited(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        headers = {"Authorization": "Bearer test-only-token"}
        responses = [
            client.post(
                "/api/v1/scans",
                headers=headers,
                json={"root_id": "root-1"},
            )
            for _ in range(6)
        ]

    assert [response.status_code for response in responses] == [
        201,
        201,
        201,
        201,
        201,
        429,
    ]
