import json
import sqlite3
from pathlib import Path
from uuid import UUID

from engine.scanner import ScanResult


class FindingStore:
    def __init__(self, database_path: Path) -> None:
        self.database_path = database_path

    def initialize(self) -> None:
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.database_path) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    root_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    scanned_files INTEGER NOT NULL,
                    skipped_files INTEGER NOT NULL,
                    truncated INTEGER NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS email_security_records (
                    record_id TEXT PRIMARY KEY,
                    record_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS email_security_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    record_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL REFERENCES scans(scan_id),
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    file TEXT NOT NULL,
                    line INTEGER NOT NULL,
                    evidence TEXT NOT NULL
                )
                """
            )

    def save_scan(
        self,
        scan_id: UUID,
        root_id: str,
        created_at: str,
        result: ScanResult,
    ) -> None:
        with sqlite3.connect(self.database_path) as connection:
            connection.execute(
                """
                INSERT INTO scans
                    (scan_id, root_id, created_at, scanned_files, skipped_files, truncated)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    str(scan_id),
                    root_id,
                    created_at,
                    result.scanned_files,
                    result.skipped_files,
                    int(result.truncated),
                ),
            )
            connection.executemany(
                """
                INSERT INTO findings
                    (scan_id, category, severity, file, line, evidence)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        str(scan_id),
                        finding.category,
                        finding.severity,
                        finding.file,
                        finding.line,
                        finding.evidence,
                    )
                    for finding in result.findings
                ],
            )

    def list_scans(self, limit: int = 50) -> list[dict[str, object]]:
        with sqlite3.connect(self.database_path) as connection:
            connection.row_factory = sqlite3.Row
            scans = connection.execute(
                """
                SELECT scan_id, root_id, created_at, scanned_files, skipped_files, truncated
                FROM scans ORDER BY created_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
            output: list[dict[str, object]] = []
            for scan in scans:
                finding_rows = connection.execute(
                    """
                    SELECT category, severity, file, line, evidence
                    FROM findings WHERE scan_id = ? ORDER BY id
                    """,
                    (scan["scan_id"],),
                ).fetchall()
                output.append(
                    {
                        "scan_id": scan["scan_id"],
                        "root_id": scan["root_id"],
                        "created_at": scan["created_at"],
                        "scanned_files": scan["scanned_files"],
                        "skipped_files": scan["skipped_files"],
                        "truncated": bool(scan["truncated"]),
                        "findings": [dict(row) for row in finding_rows],
                    }
                )
            return output

    def save_email_record(
        self,
        record_id: str,
        record_type: str,
        target: str,
        scope: str,
        created_at: str,
        payload: dict[str, object],
    ) -> None:
        serialized = json.dumps(payload, ensure_ascii=True, separators=(",", ":"))
        with sqlite3.connect(self.database_path) as connection:
            connection.execute(
                """
                INSERT INTO email_security_records
                    (record_id, record_type, target, scope, created_at, payload_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (record_id, record_type, target, scope, created_at, serialized),
            )
            connection.execute(
                """
                INSERT INTO email_security_audit (record_id, action, created_at)
                VALUES (?, ?, ?)
                """,
                (record_id, f"created:{record_type}", created_at),
            )

    def get_email_record(self, record_id: str) -> dict[str, object] | None:
        with sqlite3.connect(self.database_path) as connection:
            connection.row_factory = sqlite3.Row
            row = connection.execute(
                """
                SELECT record_id, record_type, target, scope, created_at, payload_json
                FROM email_security_records WHERE record_id = ?
                """,
                (record_id,),
            ).fetchone()
        if row is None:
            return None
        return {
            "record_id": row["record_id"],
            "record_type": row["record_type"],
            "target": row["target"],
            "scope": row["scope"],
            "created_at": row["created_at"],
            "payload": json.loads(row["payload_json"]),
        }

    def list_email_records(self, limit: int = 50) -> list[dict[str, object]]:
        with sqlite3.connect(self.database_path) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(
                """
                SELECT record_id, record_type, target, scope, created_at, payload_json
                FROM email_security_records ORDER BY created_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "record_id": row["record_id"],
                "record_type": row["record_type"],
                "target": row["target"],
                "scope": row["scope"],
                "created_at": row["created_at"],
                "payload": json.loads(row["payload_json"]),
            }
            for row in rows
        ]
