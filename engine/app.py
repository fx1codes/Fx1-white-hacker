import hmac
import ipaddress
import os
import threading
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, AsyncIterator
from uuid import UUID, uuid4

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from engine.passwords import assess_password
from engine.scanner import Finding, ScanResult, scan_directory
from engine.store import FindingStore
from engine.email_security import (
    DomainAssessmentRequest,
    HeaderAnalysisRequest,
    SimulationRequest,
    analyze_headers,
    assess_domain,
    render_pdf_report,
    simulate_spoofing,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")


@dataclass(frozen=True)
class EngineSettings:
    scan_roots: tuple[Path, ...]
    database_path: Path
    api_token: str | None

    @classmethod
    def from_environment(cls) -> "EngineSettings":
        root_entries = [
            item.strip()
            for item in os.environ.get("FX1_SCAN_ROOTS", "").split(";")
            if item.strip()
        ]
        roots: list[Path] = []
        for index, entry in enumerate(root_entries, start=1):
            try:
                root = Path(entry).expanduser().resolve(strict=True)
            except OSError as error:
                raise ValueError(
                    f"FX1_SCAN_ROOTS entry {index} does not exist."
                ) from error
            if not root.is_dir():
                raise ValueError(f"FX1_SCAN_ROOTS entry {index} is not a directory.")
            roots.append(root)

        configured_data_dir = os.environ.get("FX1_DATA_DIR", "").strip()
        if configured_data_dir:
            data_dir = Path(configured_data_dir).expanduser()
        elif os.environ.get("LOCALAPPDATA"):
            data_dir = Path(os.environ["LOCALAPPDATA"]) / "FX1" / "Shadowcore"
        else:
            data_dir = Path.home() / ".local" / "share" / "fx1-shadowcore"

        token = os.environ.get("FX1_LOCAL_API_TOKEN", "").strip()
        if token.lower().startswith("replace-with-"):
            token = ""
        return cls(
            scan_roots=tuple(roots),
            database_path=data_dir / "findings.sqlite3",
            api_token=token or None,
        )


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    root_id: str = Field(pattern=r"^root-[1-9][0-9]{0,2}$")


class PasswordStrengthRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: Annotated[str, Field(min_length=1, max_length=256)]


class FindingResponse(BaseModel):
    category: str
    severity: str
    file: str
    line: int
    evidence: str


class ScanResponse(BaseModel):
    scan_id: UUID
    root_id: str
    created_at: datetime
    scanned_files: int
    skipped_files: int
    truncated: bool
    findings: list[FindingResponse]


class PasswordStrengthResponse(BaseModel):
    score: int
    rating: str
    recommendations: list[str]
    method: str


ENGINE_VERSION = "0.1.0"


class RateLimiter:
    def __init__(self, maximum: int = 5, window_seconds: int = 60) -> None:
        self.maximum = maximum
        self.window_seconds = window_seconds
        self._requests: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            attempts = [
                attempt
                for attempt in self._requests.get(key, [])
                if now - attempt < self.window_seconds
            ]
            if len(attempts) >= self.maximum:
                self._requests[key] = attempts
                return False
            attempts.append(now)
            self._requests[key] = attempts
            return True


def _finding_response(finding: Finding) -> FindingResponse:
    return FindingResponse(
        category=finding.category,
        severity=finding.severity,
        file=finding.file,
        line=finding.line,
        evidence=finding.evidence,
    )


def _scan_response(
    scan_id: UUID,
    root_id: str,
    created_at: datetime,
    result: ScanResult,
) -> ScanResponse:
    return ScanResponse(
        scan_id=scan_id,
        root_id=root_id,
        created_at=created_at,
        scanned_files=result.scanned_files,
        skipped_files=result.skipped_files,
        truncated=result.truncated,
        findings=[_finding_response(finding) for finding in result.findings],
    )


def create_app(settings: EngineSettings | None = None) -> FastAPI:
    configured = settings or EngineSettings.from_environment()
    store = FindingStore(configured.database_path)
    limiter = RateLimiter()
    password_limiter = RateLimiter(maximum=30)
    email_assessment_limiter = RateLimiter(maximum=3, window_seconds=60)
    email_analysis_limiter = RateLimiter(maximum=30, window_seconds=60)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        store.initialize()
        yield

    app = FastAPI(
        title="FX1 Local Defensive Engine",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        _: Request, __: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"detail": "Invalid request."},
        )

    @app.middleware("http")
    async def enforce_loopback(request: Request, call_next):
        hostname = request.url.hostname
        if hostname not in {"localhost", "127.0.0.1", "::1"}:
            return _error_response(status.HTTP_400_BAD_REQUEST, "Local host required.")

        client_host = request.client.host if request.client else ""
        try:
            is_loopback = ipaddress.ip_address(client_host).is_loopback
        except ValueError:
            is_loopback = False
        if not is_loopback:
            return _error_response(status.HTTP_403_FORBIDDEN, "Loopback access only.")
        return await call_next(request)

    def require_token(
        authorization: Annotated[str | None, Header()] = None,
    ) -> None:
        expected = configured.api_token
        if not expected:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Local API token is not configured.",
            )
        scheme, separator, supplied = (authorization or "").partition(" ")
        if (
            not separator
            or scheme.lower() != "bearer"
            or not hmac.compare_digest(supplied, expected)
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="A valid local bearer token is required.",
                headers={"WWW-Authenticate": "Bearer"},
            )

    @app.get("/health")
    def health() -> dict[str, object]:
        return {
            "status": "ready",
            "scan_roots_configured": bool(configured.scan_roots),
        }

    @app.get("/api/v1/health", dependencies=[Depends(require_token)])
    def authenticated_health() -> dict[str, str]:
        return {
            "status": "ready",
            "version": ENGINE_VERSION,
        }

    @app.get("/api/v1/scan-roots", dependencies=[Depends(require_token)])
    def list_scan_roots() -> dict[str, list[dict[str, str]]]:
        return {
            "roots": [
                {"root_id": f"root-{index}", "label": f"Authorized folder {index}"}
                for index, _ in enumerate(configured.scan_roots, start=1)
            ]
        }

    @app.post(
        "/api/v1/password-strength",
        response_model=PasswordStrengthResponse,
        dependencies=[Depends(require_token)],
    )
    def password_strength(
        payload: PasswordStrengthRequest,
        request: Request,
    ) -> PasswordStrengthResponse:
        client_host = request.client.host if request.client else "unknown"
        if not password_limiter.allow(client_host):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Assessment rate limit exceeded. Try again later.",
            )
        assessment = assess_password(payload.password)
        return PasswordStrengthResponse(
            score=assessment.score,
            rating=assessment.rating,
            recommendations=assessment.recommendations,
            method="offline heuristic; no breach database is queried",
        )

    @app.post(
        "/api/v1/email-security/domains/assess",
        dependencies=[Depends(require_token)],
    )
    def assess_email_domain(
        payload: DomainAssessmentRequest,
        request: Request,
    ) -> dict[str, object]:
        client_host = request.client.host if request.client else "unknown"
        if not email_assessment_limiter.allow(client_host):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Email assessment rate limit exceeded. Try again later.",
            )
        try:
            result = assess_domain(payload.domain, payload.dkim_selectors)
        except (OSError, ValueError):
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="DNS assessment could not be completed.",
            ) from None
        record_id = str(uuid4())
        attested_at = datetime.now(UTC).isoformat()
        authorization_confirmed = payload.authorized is True and payload.confirm_assessment is True
        result.update(
            {
                "record_id": record_id,
                "scope": payload.scope,
                # Persist the attestation the caller actually submitted, never a constant.
                "authorization": {
                    "authorized": payload.authorized,
                    "confirm_assessment": payload.confirm_assessment,
                    "scope": payload.scope,
                    "attested_at": attested_at,
                },
                "authorization_confirmed": authorization_confirmed,
                "authorization_attested_at": attested_at,
            }
        )
        store.save_email_record(
            record_id,
            "domain_assessment",
            payload.domain,
            payload.scope,
            str(result["assessed_at"]),
            result,
        )
        return result

    @app.post(
        "/api/v1/email-security/simulations",
        dependencies=[Depends(require_token)],
    )
    def run_email_simulation(
        payload: SimulationRequest,
        request: Request,
    ) -> dict[str, object]:
        client_host = request.client.host if request.client else "unknown"
        if not email_analysis_limiter.allow(client_host):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Simulation rate limit exceeded. Try again later.",
            )
        result = simulate_spoofing(payload)
        record_id = str(result["simulation_id"])
        if not result["dmarc"]["passed"]:
            result["findings"] = [
                {
                    "severity": "high",
                    "title": "Synthetic DMARC evaluation failed",
                    "recommendation": (
                        f"The synthetic message would be {result['dmarc']['disposition']} "
                        f"under the selected p={payload.dmarc_policy} policy."
                    ),
                }
            ]
        else:
            result["findings"] = []
        result["record_id"] = record_id
        store.save_email_record(
            record_id,
            "synthetic_simulation",
            "synthetic .test identities",
            "Synthetic-only policy evaluation; no message transmission.",
            str(result["simulated_at"]),
            result,
        )
        return result

    @app.post(
        "/api/v1/email-security/headers/analyze",
        dependencies=[Depends(require_token)],
    )
    def analyze_email_headers(
        payload: HeaderAnalysisRequest,
        request: Request,
    ) -> dict[str, object]:
        client_host = request.client.host if request.client else "unknown"
        if not email_analysis_limiter.allow(client_host):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Header analysis rate limit exceeded. Try again later.",
            )
        result = analyze_headers(payload.content)
        record_id = str(uuid4())
        result["record_id"] = record_id
        store.save_email_record(
            record_id,
            "header_analysis",
            "Imported headers",
            "Header fields only; raw content is not retained.",
            str(result["analyzed_at"]),
            result,
        )
        return result

    @app.get(
        "/api/v1/email-security/history",
        dependencies=[Depends(require_token)],
    )
    def email_security_history() -> dict[str, list[dict[str, object]]]:
        return {"records": store.list_email_records()}

    @app.get(
        "/api/v1/email-security/reports/{record_id}",
        dependencies=[Depends(require_token)],
    )
    def email_security_report(record_id: UUID, format: str = "json"):
        if format not in {"json", "pdf"}:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Report format must be json or pdf.",
            )
        record = store.get_email_record(str(record_id))
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Email security report not found.",
            )
        report = dict(record["payload"])
        report["report_id"] = str(record_id)
        if format == "pdf":
            from fastapi.responses import Response

            return Response(
                content=render_pdf_report(report),
                media_type="application/pdf",
                headers={
                    "Content-Disposition": f'attachment; filename="fx1-email-report-{record_id}.pdf"'
                },
            )
        return report

    @app.post(
        "/api/v1/scans",
        response_model=ScanResponse,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_token)],
    )
    def create_scan(payload: ScanRequest, request: Request) -> ScanResponse:
        client_host = request.client.host if request.client else "unknown"
        if not limiter.allow(client_host):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Scan rate limit exceeded. Try again later.",
            )

        root_index = int(payload.root_id.removeprefix("root-")) - 1
        if root_index >= len(configured.scan_roots):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Configured scan root not found.",
            )

        result = scan_directory(configured.scan_roots[root_index])
        scan_id = uuid4()
        created_at = datetime.now(UTC)
        store.save_scan(
            scan_id,
            payload.root_id,
            created_at.isoformat(),
            result,
        )
        return _scan_response(scan_id, payload.root_id, created_at, result)

    @app.get("/api/v1/scans", dependencies=[Depends(require_token)])
    def list_scans() -> dict[str, list[dict[str, object]]]:
        return {"scans": store.list_scans()}

    return app


def _error_response(code: int, message: str):
    return JSONResponse(status_code=code, content={"detail": message})


app = create_app()
