🛡️ FX1 WhiteHat Lab

Full-Stack Ethical Hacking | Cybersecurity | Penetration Testing | Security Research

Welcome to FX1 WhiteHat Lab, a personal cybersecurity research and development laboratory focused on learning, building, testing, and understanding modern digital security.

This repository documents my journey into full-stack white-hat hacking, using Android Termux as my primary development environment.

My mission is to develop practical cybersecurity skills, build custom security tools, understand vulnerabilities, and learn how to protect digital infrastructure.

---

## WHITE HACKER workstation (current release)

WHITE HACKER is the owner-operated Next.js workstation; **SHADOWCORE** (`github.com/Fx1cryptos/shadow-core`) is the separate intelligence engine it calls over a signed Ed25519 service channel. The workstation exposes 13 sections:

1. Overview dashboard
2. SHADOWCORE AI (signed BRAIN conversations with cancel, retry and server-persisted history)
3. Security operations (assessment workspace, email security, cryptography lab)
4. Reconnaissance & investigations (OSINT intelligence)
5. Device management (enrollment, pairing, authorisation, revocation)
6. Network intelligence (local engine and FX1 Core Bridge health)
7. SENTINEL monitoring (honest "feed not connected" state + local security signals)
8. Memory & intelligence (governed MIND learning)
9. Voice & vision (browser speech in, browser speech out; no camera path)
10. Provider & model management
11. Administration (owner identity, sessions, remembered devices, lifecycle audit)
12. Settings & integrations (SHADOWCORE connection portal and diagnostics)
13. Activity & audit history

Related documents:

- [`docs/SHADOWCORE_INTEGRATION.md`](docs/SHADOWCORE_INTEGRATION.md) — trust path, endpoints, configuration, what is *not* exposed
- [`docs/DEVICE_ENROLLMENT.md`](docs/DEVICE_ENROLLMENT.md) — pairing contract, states and limits
- [`docs/DEVICE_ECOSYSTEM.md`](docs/DEVICE_ECOSYSTEM.md) — five-device readiness matrix, restricted commands, Smart TV findings and the SHADOWCORE authorization chain
- [`docs/OWNER_DEVICE_ECOSYSTEM_REPORT.md`](docs/OWNER_DEVICE_ECOSYSTEM_REPORT.md) — implementation, tests and remaining external dependencies
- [`docs/FEATURE_INVENTORY.md`](docs/FEATURE_INVENTORY.md) — discovered features mapped to the navigation
- [`AUTH_STORAGE.md`](AUTH_STORAGE.md) — owner sessions, remembered devices and renewal

Key behaviour:

- Owner sign-in persists in Neon Postgres (sessions, throttling, remembered devices, audit events, revocation outbox); the SQLite adapter remains for single-host use and the unit tests. See `AUTH_STORAGE.md`. `FX1_ADMIN_EMAIL` is required with no built-in default, and the legacy plaintext password path is always ignored in production.
- Remembered browsers renew an expired session with a rotating single-use token; rotation and token revocation use atomic compare-and-swap checks so concurrent replay succeeds at most once. Signing out revokes both session and remembered device.
- Privileged SHADOWCORE calls verify service identity and owner scope with HEART, then carry a short-lived nonce-bound `FX1-OWNER-SESSION-V1` owner-session assertion; revocations are queued durably and propagated with retries. See `docs/OWNER_SESSION_HEART_CONTRACT.md`.
- Irreversible learning-record deletion follows the SHADOWCORE PR #15 `learning:delete` contract: it is an explicit-only permission (never default, never inferred from `learning:review`), the owner grants or revokes it with fresh authorization (`shadowcore:delete_permission`) and audit events, and `DELETE /api/learning/:recordId` additionally requires fresh authorization (`learning:record_delete`), HEART verification of the `learning:delete` scope, and a durable intent audit before the signed SHADOWCORE delete request is sent. Any missing or revoked permission fails closed. See `docs/SHADOWCORE_INTEGRATION.md`.
- The configured owner is recognised as primary administrator only from a verified session plus the configured owner email (`lib/owner-identity.ts`); users, guests and devices are distinct principals with no owner access. Sensitive operations (device authorize/revoke, device action queueing and capability requests, session/remembered-device revocations) require fresh owner authorization: re-enter the owner password for a 5-minute grant bound to the session reference and exact purpose (`POST /api/admin/reauth`, `X-FX1-Owner-Reauth`).
- Device ecosystem: the **Owner & device control** area shows the recognised owner, five target devices (Windows laptop, Kali/WSL2, iPhone, itel Android, Samsung UE37D6500), pending approvals, revocation controls, SHADOWCORE connection health and audit history. Windows/Kali agents may only run four allowlisted read-only diagnostic probes; Smart TVs are monitor-only and the UE37D6500 capability research is recorded honestly (SmartThings and Tizen API unavailable, legacy TCP 55000 unverified and not enabled). Owner-mediated SHADOWCORE capability requests follow the seven-step chain with a post-operation authorization recheck. See `docs/DEVICE_ECOSYSTEM.md`.
- Every API route verifies the owner session server-side; mutations also require same-origin requests.
- SHADOWCORE credentials (`SHADOWCORE_ORIGIN`, `SHADOWCORE_SERVICE_KEY_ID`, `SHADOWCORE_SERVICE_PRIVATE_KEY`) are server-only. When they are absent the workstation reports "Not configured" and the AI workspace labels fallback-provider answers instead of pretending SHADOWCORE replied.
- Device registration issues a 10-minute, 5-attempt pairing code stored only as a hash and a QR enrollment link. Enrollment uses `POST /api/devices/enroll`, which issues a per-device session credential (stored only as a SHA-256 hash); authorisation is a separate owner action recorded as local owner approval because SHADOWCORE exposes no per-device HEART authorisation to signed services.
- The Android and iPhone companion at `/companion` enrolls with the pairing QR/code, reports a runtime device inspection (model, OS, storage quota, network, permissions, supported APIs), registers a P-256 device key plus a platform-authenticator credential where available (Android Keystore / Secure Enclave), sends signed authenticated heartbeats, and accepts only owner-approved actions (`ping`, `notify`, `permission_report`) after visible on-device confirmation. Voice input is transcribed by the browser speech service and only an explicitly sent transcript reaches WHITE HACKER; camera frames are never uploaded. See `docs/DEVICE_ENROLLMENT.md` for the security model and verification status (physical itel A60s and iPhone verification is pending until the owner opens the QR link on the phone).
- Windows, Linux and smart-TV agents, MFA, recovery flow, SENTINEL alert feed and a central evidence store do not exist yet; the UI says so wherever the gap is visible. Windows and Kali/WSL2 agent contracts (enrollment, signed heartbeats, restricted read-only probes) are prepared but the agents are not shipped. Owner-session assertions are issued by WHITE HACKER, but SHADOWCORE-side HEART enforcement and the revocation endpoint require a separate SHADOWCORE change documented in `docs/OWNER_SESSION_HEART_CONTRACT.md`.

Development: `pnpm dev` (Next.js 16), `pnpm test` (Node test runner; the sibling-repo loopback integration test skips when `../shadow-core` is not checked out), `pnpm lint`, `pnpm build`. The opt-in SHADOWCORE PR #15 delete contract test runs with `SHADOWCORE_PR15_CHECKOUT=/path/to/shadow-core@pr15 pnpm test` and skips otherwise.

---

🎯 Mission

To become a skilled full-stack white-hat hacker with practical knowledge of:

- Network security
- Web application security
- Linux security
- Android security
- Ethical penetration testing
- Python security automation
- Vulnerability assessment
- Defensive cybersecurity

🧰 Development Environment

Technology| Purpose
Termux| Android Linux environment
Python| Security automation and tool development
Git| Version control
GitHub| Project management and collaboration
Nmap| Network discovery and auditing
OpenSSH| Secure remote administration
Linux| System administration and security

📚 Learning Areas

1. Networking

Understanding IP addresses, DNS, ports, protocols, network discovery, and network diagnostics.

2. Reconnaissance

Learning authorized information gathering, domain intelligence, and asset discovery.

3. Web Application Security

Studying OWASP security principles, SQL injection, XSS, CSRF, authentication, and secure coding.

## Stage 5: assessment workspace

The initial assessment workspace supports administrator-only registration of public DNS hostnames, an explicit ownership/authorization declaration, browser-local asset inventory, a preparation checklist, and a browser-local activity trail. It does not send network probes, execute vulnerability checks, or claim to verify the authorization declaration. Browser-local records are not synchronized, durable server records, or tamper-resistant audit evidence. Central persistence and a separately reviewed, scope-enforcing assessment runner remain future work.

## Current implementation status

4. Python Security Tools

Developing custom scripts for network diagnostics, security automation, and vulnerability assessment.

## Local administrator sign-in

The Next.js dashboard is protected by the administrator session cookie. For local use, configure these variables in the ignored `.env.local` file in the application root:

- `FX1_ADMIN_EMAIL` (required; there is no built-in default)
- `FX1_ADMIN_PASSWORD_HASH` (preferred scrypt verifier produced by `pnpm auth:hash-password`; the legacy `FX1_ADMIN_PASSWORD` of at least 16 characters is development/test only and is always ignored in production)
- `FX1_SESSION_SECRET` (provide a random secret of at least 32 characters)

Do not commit `.env.local` or share its contents. The checked-in `.env.example` is not loaded as application credentials. Missing or too-short password/signing-secret configuration makes login unavailable; the server does not create or replace credentials.

Start the local frontend with `pnpm dev`, then open `http://localhost:3000/admin-login`. Production credentials must be configured in the hosting provider's server-side environment and have not been verified by this repository.

### Origin validation for browser mutations

Administrator login, session renewal, logout, session administration, learning review, AI chat, email intelligence and the other same-origin API routes validate the browser `Origin` header against a trusted allowlist instead of the request URL reconstructed by the hosting proxy. The trusted production origins are:

- `FX1_APP_ORIGIN` — the canonical public HTTPS origin (recommended, for example `https://fx1-white-hacker.vercel.app`). On Vercel, `VERCEL_PROJECT_PRODUCTION_URL` is used automatically when this is unset.
- `FX1_APPROVED_ORIGINS` — optional comma-separated extra HTTPS origins explicitly approved for browser mutations.
- Vercel platform-provided deployment hostnames (`VERCEL_PROJECT_PRODUCTION_URL`, `VERCEL_BRANCH_URL`, `VERCEL_URL`).

Production accepts only well-formed HTTPS origins. Wildcards, `Origin: null`, malformed origins, client-supplied `Host` / `X-Forwarded-*` headers and requests without an `Origin` header for state-changing methods are rejected. Local development and tests keep exact same-origin matching.

On a development server that runs behind a TLS-terminating preview proxy (such as the v0 preview, where the browser origin is the public `*.v0.build` hostname while the dev server sees an internal request URL), a state-changing request is also accepted when the browser marks it `Sec-Fetch-Site: same-origin` and its `Referer`, if present, has the same origin as `Origin`. Those headers are browser-controlled forbidden headers that cross-site pages cannot set, so this covers only the app's own pages. The rule is compiled out of production behavior: a production build never accepts an origin that is not on the allowlist.

## SHADOWCORE service and learning integration

The optional server-side SHADOWCORE status route uses the existing B0.1 Ed25519 service identity. Configure these variables only in the WHITE HACKER server runtime (for local development, the ignored `.env.local` file):

- `SHADOWCORE_ORIGIN`: the SHADOWCORE origin only, such as `https://shadowcore.example.internal`; do not include a path, query, or credentials.
- `SHADOWCORE_SERVICE_KEY_ID`: the provisioned key ID (1-80 characters; ASCII letters, digits, `.`, `_`, and `-`, starting with a letter or digit).
- `SHADOWCORE_SERVICE_PRIVATE_KEY`: the matching Ed25519 PKCS#8 private key in PEM format (`-----BEGIN PRIVATE KEY-----`); multiline PEM or escaped `\n` line breaks are accepted. Store it in the hosting environment's server-only secret facility; this project does not configure a secret manager.
- `SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV`: set to `true` only with `NODE_ENV=development` and a loopback HTTP origin (`localhost`, `127.0.0.1`, or `::1`) on an isolated development machine. HTTPS is required in every other mode.

Do not use `NEXT_PUBLIC_` variables for these credentials, put private-key material in source control, or send it to the browser. The service identity is fixed as `white-hacker`; its integration permissions are separate from the local Python engine token and WHITE HACKER administrator password/session. No real key is included here.

The server-side `/api/shadowcore/status` route verifies the signed service identity and then requests the signed status endpoint. Its response does not include signatures or credentials. `verified` means the authenticated status endpoint returned a valid `available` response; it does not assert that every SHADOWCORE subsystem is healthy. A status timestamp older than 90 seconds is reported as `stale`. SHADOWCORE returns generic 401 responses for authentication, timestamp, key, and replay rejection, so the client reports `authentication_failed` without claiming to distinguish those causes. Provision a public key in SHADOWCORE through an authenticated human administrator; keep its corresponding private key only in the WHITE HACKER server runtime.

**Configuration workflow.** `Settings & integrations` → **SHADOWCORE activation** validates each value against the SHADOWCORE contract before use and reports the exact issue for any invalid or missing field. `pnpm shadowcore:keygen [keyId]` generates an Ed25519 key pair in your own terminal and prints the public key plus the SHADOWCORE provisioning request; `pnpm shadowcore:import-key --key-file <pem> --key-id <id> [--public-key-file <pem>] [--target-env .env.local]` validates an existing private key, optionally verifies the pair against its public key, and imports the generated service identity into the git-ignored local env file without ever displaying the private key. The generated key ID `white-hacker-5682645665f0` is accepted by `SHADOWCORE_SERVICE_KEY_ID` (pattern and length are validated) and its Ed25519 PKCS#8 PEM is accepted by `SHADOWCORE_SERVICE_PRIVATE_KEY`. The activation checklist reports nine steps: private key configured, service key ID configured, public key registered in SHADOWCORE, service identity authenticated, HEART verified, BRAIN authorized, MIND available, device enrolled, and revocations synchronized. SHADOWCORE-facing steps stay unverified until a real signed probe succeeds. Environment variables are authoritative; the encrypted portal store (`POST /api/shadowcore/config`, AES-256-GCM with a key derived from `FX1_SESSION_SECRET`, persisted in `fx1_shadowcore_config`) fills only fields the environment leaves empty. Saved secrets are never returned in API responses, logs or the browser bundle. Diagnostics also read SHADOWCORE's signed `GET /capabilities` declaration and report every requested owner scope that HEART does not grant. The PowerShell import procedure and the later Vercel configuration steps are documented in `docs/SHADOWCORE_INTEGRATION.md`; no production environment changes are made during preparation.

**Revocation delivery.** Revocations are written locally first and delivered idempotently with retries; a record is marked delivered only after SHADOWCORE confirms with a 2xx. SHADOWCORE `5be026f` exposes no owner-session revocation endpoint, so owner-session and remembered-device records stay queued. The deployment device endpoint (`/learning/devices/revoke`) targets SHADOWCORE account devices, not WHITE HACKER local devices, so it is not used for those records. No revocation is discarded or reactivated.

**Local Python engine.** Optional. `/api/engine/status` performs the authenticated health check against `FX1_ENGINE_URL` (default `http://127.0.0.1:8765`) with `FX1_LOCAL_API_TOKEN` and returns a diagnosis code (`engine_token_missing`, `engine_token_invalid`, `engine_url_invalid`, `external_runtime_required`, `engine_unreachable`, `engine_auth_rejected`). The engine binds to loopback and cannot run inside the Vercel serverless runtime; Vercel reports `external_runtime_required` instead of simulating availability. Run `python -m engine` on a persistent host and point `FX1_ENGINE_URL` at an HTTPS origin that is explicitly listed in `FX1_ENGINE_TRUSTED_ORIGINS` (comma-separated HTTPS origins). `FX1_LOCAL_API_TOKEN` is never transmitted to an arbitrary HTTPS origin: the route refuses any engine origin that is neither loopback nor on the allowlist before attaching the bearer token. Changing the portal-saved engine URL or engine token requires fresh owner re-authorization (`engine:config_write`) and is audited.

The Training Centre uses same-origin authenticated WHITE HACKER routes and signed, replay-protected SHADOWCORE service endpoints. Set `FX1_DEVICE_ID` and `FX1_DEVICE_TOKEN` in the WHITE HACKER server runtime after enrolling each deployment as a device. Device tokens are shown only once at enrollment; store them in the hosting platform's secret facility. `FX1_ACCOUNT_ID` optionally pins one stable `fx1_<64 lowercase hex>` identifier across devices. Without it, WHITE HACKER hashes its configured administrator email; this is only a local pseudonymous key and is not proof of a verified account identity. An identity provider, account linking, and recovery flow are not implemented.

Lessons, text materials, manual owner observations, and corrections are proposed and must be explicitly approved before Brain can retrieve them. Content is bounded plain text; uploaded files are not OCR-processed. Source name, content hash, confidence, version, feedback, and learning events are stored in the SHADOWCORE Neon schema. Manual observation entry does not activate cameras, microphones, or background sensing. Fine-tuning is not implemented; persistent memory and approved knowledge remain separate from model training. Configure Neon server-side in SHADOWCORE (`FX1_NEON_DATABASE_URL`, `FX1_NEON_PROJECT_ID`, `FX1_NEON_BRANCH_ID`); the service does not auto-run migrations. See SHADOWCORE `SECURITY.md` for the additive schema, migration command, and operational limits.

For local development, WHITE HACKER and SHADOWCORE both default to port 3000; run Next.js on a separate port (for example 3001) and set `SHADOWCORE_ORIGIN` to the SHADOWCORE listener. SHADOWCORE development mode binds to all interfaces, so restrict its port with the host firewall or use an isolated development network. The local HTTP exception is only for loopback development.

5. Linux Security

Exploring permissions, processes, SSH, system administration, and security hardening.

6. Android Security

Learning Android application architecture, APK analysis, permissions, and mobile application security.

7. Penetration Testing

Practising structured security assessments in controlled and authorized environments.

8. Defensive Security

Learning threat detection, vulnerability remediation, monitoring, and incident response.

---

📂 Repository Structure

FX1-WhiteHat-Lab/
│
├── Networking/
├── Reconnaissance/
├── Web-Security/
├── Python-Tools/
├── Android-Security/
├── Linux/
├── Reports/
├── Documentation/
│
└── README.md

⚙️ Getting Started

Update your Termux packages:

pkg update && pkg upgrade -y

Install essential development tools:

pkg install git python python-pip curl wget nano openssh nmap dnsutils whois jq -y

Clone this repository:

git clone https://github.com/fx1codes/FX1-WhiteHat-Lab.git

Enter the project directory:

cd FX1-WhiteHat-Lab

🔐 Ethical Guidelines

This laboratory is strictly dedicated to ethical hacking, cybersecurity education, and authorized security research.

- Only test systems you own or have explicit permission to assess.
- Never access private systems without authorization.
- Respect user privacy and data protection.
- Disclose discovered vulnerabilities responsibly.
- Use security knowledge to protect rather than harm.

🚀 Long-Term Vision

Build an independent collection of cybersecurity tools, practical research projects, security documentation, and Python automation utilities.

The ultimate objective is to develop the technical ability to understand, assess, and secure digital systems across networks, websites, servers, and mobile applications.

---

Project: FX1 WhiteHat Lab
Focus: Full-Stack Ethical Hacking & Cybersecurity
Environment: Android Termux
Developer: FX1 Digital Hubs

Learn. Build. Test. Secure.
