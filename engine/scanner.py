import os
import re
from dataclasses import dataclass
from pathlib import Path

MAX_FILES = 2_000
MAX_FILE_BYTES = 1_000_000
MAX_FINDINGS = 5_000

SKIP_DIRECTORIES = {
    ".git",
    ".next",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
    ".venv-kali",
    ".neon",
    "venv",
}

SKIP_FILE_SUFFIXES = {".db", ".sqlite", ".sqlite3"}
SKIP_FILE_ENDINGS = ("-wal", "-shm", "-journal")

EMAIL_PATTERN = re.compile(
    r"(?<![\w.+-])[\w.+-]{1,64}@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}"
)
SECRET_ASSIGNMENT_PATTERN = re.compile(
    r"""(?ix)
    (?P<name>
        password|passwd|secret|credential|api[_-]?(?:key|token)|
        access[_-]?token|auth[_-]?token|bearer[_-]?token|
        client[_-]?secret|token
    )
    \s*["']?\s*[:=]\s*["']?
    (?P<value>[^\s"'`,;]{8,})
    """
)
PRIVATE_KEY_MARKER_PATTERN = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
)
PLACEHOLDER_VALUES = {
    "changeme",
    "example",
    "password",
    "placeholder",
    "redacted",
    "replace-me",
    "your-secret",
}


@dataclass(frozen=True)
class Finding:
    category: str
    severity: str
    file: str
    line: int
    evidence: str


@dataclass(frozen=True)
class ScanResult:
    findings: list[Finding]
    scanned_files: int
    skipped_files: int
    truncated: bool


def _mask_email(address: str) -> str:
    local, domain = address.split("@", maxsplit=1)
    domain_name, separator, suffix = domain.partition(".")
    masked_domain = f"{domain_name[:1]}***"
    if separator:
        masked_domain = f"{masked_domain}.{suffix}"
    return f"{local[:1]}***@{masked_domain}"


def _raise_walk_error(error: OSError) -> None:
    raise error


def _should_skip_file(file_name: str) -> bool:
    lowered = file_name.lower()
    return (
        lowered == ".env"
        or lowered.startswith(".env.")
        or lowered == ".envrc"
        or lowered == "env"
        or lowered == ".neon"
        or Path(lowered).suffix in SKIP_FILE_SUFFIXES
        or lowered.endswith(SKIP_FILE_ENDINGS)
    )


def scan_directory(root: Path) -> ScanResult:
    resolved_root = root.resolve(strict=True)
    if not resolved_root.is_dir():
        raise ValueError("The configured scan root is not a directory.")

    findings: list[Finding] = []
    scanned_files = 0
    skipped_files = 0
    truncated = False

    for current, directory_names, file_names in os.walk(
        resolved_root, followlinks=False, onerror=_raise_walk_error
    ):
        directory_names[:] = sorted(
            name
            for name in directory_names
            if name not in SKIP_DIRECTORIES
            and not (Path(current) / name).is_symlink()
        )
        current_path = Path(current)

        for file_name in sorted(file_names):
            file_path = current_path / file_name
            if _should_skip_file(file_name):
                skipped_files += 1
                continue
            if file_path.is_symlink():
                skipped_files += 1
                continue
            if scanned_files + skipped_files >= MAX_FILES:
                truncated = True
                break

            try:
                if file_path.stat().st_size > MAX_FILE_BYTES:
                    skipped_files += 1
                    continue
                content = file_path.read_bytes()
            except OSError:
                skipped_files += 1
                continue

            if b"\x00" in content:
                skipped_files += 1
                continue

            scanned_files += 1
            relative_path = file_path.relative_to(resolved_root).as_posix()
            text = content.decode("utf-8", errors="replace")
            for line_number, line in enumerate(text.splitlines(), start=1):
                for match in EMAIL_PATTERN.finditer(line):
                    findings.append(
                        Finding(
                            category="email",
                            severity="low",
                            file=relative_path,
                            line=line_number,
                            evidence=_mask_email(match.group(0)),
                        )
                    )

                for match in SECRET_ASSIGNMENT_PATTERN.finditer(line):
                    value = match.group("value")
                    normalized_value = value.lower().strip("<>[]{}")
                    if (
                        normalized_value in PLACEHOLDER_VALUES
                        or normalized_value.startswith("replace-with-")
                        or normalized_value.startswith("your-")
                    ):
                        continue
                    findings.append(
                        Finding(
                            category="secret",
                            severity="high",
                            file=relative_path,
                            line=line_number,
                            evidence=f"{match.group('name')}=[REDACTED]",
                        )
                    )

                if PRIVATE_KEY_MARKER_PATTERN.search(line):
                    findings.append(
                        Finding(
                            category="private_key_marker",
                            severity="high",
                            file=relative_path,
                            line=line_number,
                            evidence="Private-key PEM marker detected [REDACTED]",
                        )
                    )

                if len(findings) >= MAX_FINDINGS:
                    truncated = True
                    break

            if truncated:
                break

        if truncated:
            break

    return ScanResult(
        findings=findings,
        scanned_files=scanned_files,
        skipped_files=skipped_files,
        truncated=truncated,
    )
