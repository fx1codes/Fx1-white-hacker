# FX1 Local Defensive Engine

The Python service is a local-only defensive MVP. It scans only directories
explicitly listed in `FX1_SCAN_ROOTS`, reports masked email addresses and
secret-like assignments, and persists findings in SQLite. Its Email Security
module performs bounded DNS lookups for SPF, caller-supplied DKIM selectors,
DMARC, and MX; analyzes imported message headers without storing raw content;
and evaluates synthetic `.test` sender identities without making SMTP or DNS
connections. It does not scan Git history, authenticate to any service, or
execute security tools.

## Setup on Windows

From the project root, create a virtual environment and install dependencies:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
Copy-Item .env.example .env
```

Edit `.env`: set `FX1_LOCAL_API_TOKEN` to a unique random value and set
`FX1_SCAN_ROOTS` to one or more authorized directories separated by semicolons.
Do not use the example token. The engine rejects protected requests until a
real token is configured. The Next.js server-side proxy reads the same
`FX1_LOCAL_API_TOKEN` from the project-root `.env`; restart both services after
changing it. The token is not sent to browser code. The SQLite database
defaults to the current user's local application data directory;
`FX1_DATA_DIR` can override it.

The dashboard checks `GET /api/v1/health`, which requires the bearer token and
returns the engine version. The Next.js server-side proxy at
`/api/engine/status` performs this authenticated check with a short timeout and
one retry; the token is not sent to the browser. The command-center console is
enabled only after that protected check succeeds.

Start the engine in one terminal:

```powershell
.\.venv\Scripts\python.exe -m engine
```

The service binds only to `127.0.0.1:8765`. `/health` is unauthenticated and
returns configuration status only. All scan and history routes require
`Authorization: Bearer <FX1_LOCAL_API_TOKEN>`. CORS, API documentation, and
network-interface binding are disabled.

Example request (replace the token locally; do not paste it into shared logs):

```powershell
$headers = @{ Authorization = "Bearer $env:FX1_LOCAL_API_TOKEN" }
Invoke-RestMethod http://127.0.0.1:8765/api/v1/scan-roots -Headers $headers
Invoke-RestMethod http://127.0.0.1:8765/api/v1/scans `
  -Method Post -ContentType "application/json" -Headers $headers `
  -Body '{"root_id":"root-1"}'
```

Run tests with:

```powershell
.\.venv\Scripts\python.exe -m pytest
```

## Email Security module

- The dashboard's **Email Security** navigation opens Overview, Authentication
  Analyzer, Spoofing Simulation Lab, Domain Assessment, Header Analyzer,
  Findings, Reports & History, and Settings sections.
- Domain assessments require the operator to confirm authorization and scope.
  They query only the entered domain, `_dmarc` record, and up to ten explicitly
  supplied DKIM selectors. Selector discovery is not performed. DNS lookups
  use short timeouts and reports distinguish lookup failures from missing data.
- DNS configuration alone cannot prove message-level SPF/DKIM alignment.
  Header analysis reports only masked addresses, parsed authentication outcomes,
  and indicators; raw headers and message bodies are not persisted.
- Simulations accept only `.test` identities. They never resolve DNS, connect
  to SMTP, or send messages. A local Mailpit/MailHog sink is not integrated.
- JSON and minimal PDF reports are available for persisted email assessments.
  Database files use the user's local data directory; filesystem encryption and
  multi-user role-based access control are not provided by this MVP.

## Local scanner orchestration

`engine/security_scanner_engine.py` provides a standalone, local-lab-only
orchestrator for ZAP, Nuclei, Nmap, httpx, Semgrep, and Trivy. It does not
change the running FastAPI service or invoke scans automatically.

Network targets must be `localhost` or a loopback IP. Nmap is further limited
to numeric ports 1-1024. Nuclei, ZAP active scan, and Nmap require the explicit
`--enable-local-active-scans` command-line flag. ZAP must be the local daemon on
port 8080; configure `ZAP_API_KEY` in the process environment if its API key is
enabled. Semgrep and Trivy accept only directories within the current
workspace. Subfinder is intentionally disabled because its domain enumeration
would extend beyond the local lab; httpx probes only explicitly supplied
loopback URLs.

Example from the project root, with the local target service and tools already
installed:

```bash
python -m engine.security_scanner_engine \
  --code-path engine \
  --network \
  --target http://127.0.0.1:8000 \
  --enable-local-active-scans
```

The command writes one JSON report to stdout. Each tool result includes its
status, elapsed time, structured findings, or an explicit error. Tool execution
uses argument arrays (no shell), bounded timeouts, and output-size limits.

## Current scope and limitations

- Scans configured working-tree files; `.git`, dependency/build folders,
  symlinks, binary files, and files over 1 MB are skipped. A scan is capped at
  2,000 files and 5,000 findings; capped scans report `truncated`.
- Secret values and complete email addresses are never returned or persisted.
  Findings store a masked indicator, relative file path, line number, category,
  and severity. The scanner does not retain source lines.
- `POST /api/v1/password-strength` runs a local heuristic only. The supplied
  password is neither persisted nor echoed, and no breach-checking service is
  contacted. This score is not a guarantee of password security.
- This is a local development MVP, not an EDR, network monitor, DLP transfer
  blocker, authentication provider, or production-ready secret vault. The
  dashboard reports the engine as pending until a live status integration is
  implemented; email operations require a configured token and running engine.
