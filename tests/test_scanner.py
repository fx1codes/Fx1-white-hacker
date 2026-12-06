import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from engine.scanner import scan_directory
from engine.store import FindingStore


def test_scan_masks_email_and_secret(tmp_path: Path) -> None:
    secret = "synthetic-credential-123"
    (tmp_path / "settings.txt").write_text(
        f"owner=alice@example.test\nAPI_KEY={secret}\n",
        encoding="utf-8",
    )

    result = scan_directory(tmp_path)

    assert result.scanned_files == 1
    assert [(item.category, item.line) for item in result.findings] == [
        ("email", 1),
        ("secret", 2),
    ]
    assert result.findings[0].evidence == "a***@e***.test"
    assert result.findings[1].evidence == "API_KEY=[REDACTED]"
    assert secret not in repr(result)


def test_scan_skips_dependencies_and_binary_files(tmp_path: Path) -> None:
    dependency = tmp_path / "node_modules"
    dependency.mkdir()
    (dependency / "sample.txt").write_text("password=hidden-secret-value")
    (tmp_path / "binary.dat").write_bytes(b"not-text\x00with-secret")
    (tmp_path / "source.txt").write_text("safe content", encoding="utf-8")

    result = scan_directory(tmp_path)

    assert result.scanned_files == 1
    assert result.skipped_files == 1
    assert result.findings == []



def test_scan_skips_local_environment_and_database_files(tmp_path: Path) -> None:
    for directory_name in (".venv-kali", ".neon"):
        directory = tmp_path / directory_name
        directory.mkdir()
        (directory / "credentials.txt").write_text(
            "API_KEY=synthetic-hidden-secret",
            encoding="utf-8",
        )

    protected_files = (
        ".env",
        ".env.local",
        ".env.example",
        ".env.production",
        ".envrc",
        "env",
        "local.db",
        "cache.sqlite",
        "findings.sqlite3",
        "findings.sqlite3-wal",
        "findings.sqlite3-shm",
        "findings.sqlite3-journal",
    )

    for name in protected_files:
        (tmp_path / name).write_text(
            "API_KEY=synthetic-hidden-secret",
            encoding="utf-8",
        )

    (tmp_path / "source.py").write_text(
        "print('safe source')",
        encoding="utf-8",
    )

    result = scan_directory(tmp_path)

    assert result.scanned_files == 1
    assert result.skipped_files == len(protected_files)
    assert result.findings == []
    assert "synthetic-hidden-secret" not in repr(result)

def test_private_key_marker_is_reported_without_key_material(tmp_path: Path) -> None:
    (tmp_path / "key.pem").write_text(
        "-----BEGIN PRIVATE KEY-----\nsynthetic-private-material\n",
        encoding="utf-8",
    )

    result = scan_directory(tmp_path)

    assert len(result.findings) == 1
    assert result.findings[0].category == "private_key_marker"
    assert "synthetic-private-material" not in repr(result.findings)


def test_api_token_placeholder_is_ignored(tmp_path: Path) -> None:
    (tmp_path / ".env.example").write_text(
        "FX1_LOCAL_API_TOKEN=replace-with-a-random-token\n",
        encoding="utf-8",
    )

    result = scan_directory(tmp_path)

    assert result.findings == []


def test_persisted_findings_do_not_contain_secret_plaintext(tmp_path: Path) -> None:
    secret = "synthetic-credential-123"
    source = tmp_path / "fixture.env"
    source.write_text(f"password={secret}", encoding="utf-8")
    result = scan_directory(tmp_path)
    database = tmp_path / "data" / "findings.sqlite3"

    store = FindingStore(database)
    store.initialize()

    store.save_scan(uuid4(), "root-1", datetime.now(UTC).isoformat(), result)

    with sqlite3.connect(database) as connection:
        stored_values = repr(connection.execute("SELECT * FROM findings").fetchall())
    assert secret not in stored_values
    assert "[REDACTED]" in stored_values
