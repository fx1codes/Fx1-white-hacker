# WHITE HACKER feature inventory

Discovered before this release and mapped into the 13-section navigation. Existing modules were preserved; gaps are listed as honest placeholders rather than simulated features.

| Section | Existing capability kept | New / completed in this release | Honest gaps |
| --- | --- | --- | --- |
| Overview dashboard | Engine status probe, SHADOWCORE status card | Organ topology, deployment readiness, diagnostic history, audit feed via `/api/overview`, recognised owner card + ecosystem summary | Per-organ health is operator-only in SHADOWCORE |
| Owner & device control | — | Owner recognition as primary administrator, identity separation, fresh-authorization policy, five-target ecosystem readiness matrix, pending approvals, enrolled devices with revocation controls, owner-mediated SHADOWCORE capability chain, connection health, owner activity + audit history (`/api/owner/control`) | Windows/Kali agents and physical device verification pending; SHADOWCORE-side assertion enforcement and revocation endpoint pending |
| SHADOWCORE AI | AI gateway route, provider router, voice input/output, provider/model pickers | Server-persisted conversations, cancel, retry, backend labels, BRAIN-first routing, connection banner | No streaming (BRAIN returns one JSON document); image input unsupported |
| Memory & intelligence | Learning Centre (lessons, observations, feedback, review) | Connection and device-credential readiness strip | Requires SHADOWCORE device credential |
| Voice & vision | Browser speech recognition and synthesis in the AI workspace | Dedicated status workspace explaining what is available | EYES camera flow and remote EARS/MOUTH services not integrated |
| Security operations | Assessment workspace, Email security, Cryptography lab | Tabbed workspace; explicit findings placeholder | Central findings/evidence store not provisioned |
| Reconnaissance & investigations | OSINT Intelligence | Authorised-sources notice | No new data sources added |
| Network intelligence | `/api/engine/status`, `/api/core/status` | Health workspace for both loopback services | No discovery source connected; no fabricated inventory |
| Device management | — | Owner-scoped registry, pairing codes, public enrollment endpoint, authorisation (fresh-auth protected), revocation, audit, restricted read-only probes for Windows/Kali agents, Smart TV monitor-only enforcement | Windows/Kali companion agents not shipped; HEART per-device authorisation unavailable; Samsung TV capability profile only |
| SENTINEL monitoring | — | Local security signal view (rejected logins, device lifecycle events) | No signed SHADOWCORE alert feed |
| Providers & models | Presence checks, Ollama health, model registry | Readiness workspace for SHADOWCORE, OpenAI, Anthropic, Gemini, Cerebras, Ollama, Groq, OpenRouter | Usage and spend limits not exposed; Groq and OpenRouter not integrated |
| Administration | — | Session list, revocation, remembered devices, lifecycle audit, signed owner-session assertion issuance and revocation queue, MFA/recovery readiness disclosures | MFA, recovery flow and SHADOWCORE-side HEART assertion enforcement/revocation endpoint pending (documented contract) |
| Settings & integrations | SHADOWCORE status endpoint | Full connection portal with signed diagnostics and probe history | — |
| Activity & audit | Console audit logs | Durable audit trail and owner sign-in events in the workstation database | — |

## Authentication and storage changes

- Owner sessions, login throttling, remembered devices and sign-in events now persist in the Neon Postgres database when no local SQLite path is configured. The SQLite adapter remains for single-host installations and unit tests (`FX1_AUTH_DATABASE_PATH`).
- Owner session: rolling one-year window, extended by `/api/admin/session` once fewer than 30 days remain, so the session does not expire after 12 hours; sign-out and revocation still end it immediately.
- Remembered device: 30-day rotating, single-use token stored as SHA-256 hash. Rotation and token-based revocation are atomic compare-and-swap operations, so concurrent replay of one token succeeds at most once. Sign-in can opt in; a missing session is renewed silently when the browser presents a valid device token. Logout revokes both session and remembered device.
- Owner session / HEART contract: privileged SHADOWCORE calls verify service identity and scope with HEART, then carry a short-lived nonce-bound `FX1-OWNER-SESSION-V1` assertion. Revocations are queued in `fx1_shadowcore_revocations` and propagated with retries. SHADOWCORE-side enforcement is documented in `docs/OWNER_SESSION_HEART_CONTRACT.md`.
- Owner recognition and fresh authorization: the configured owner is recognised as primary administrator only from a verified session (`lib/owner-identity.ts`). Sensitive operations (device authorize/revoke, device action queueing and capability requests, session and remembered-device revocation) require re-entering the owner password for a 5-minute grant bound to the session reference and purpose (`lib/owner-fresh-auth.ts`, `POST /api/admin/reauth`).
- All API routes authorise on the server with the verified session cookie; mutations additionally require same-origin requests.
