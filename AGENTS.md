<!-- BEGIN:nextjs-agent-rules -->

## This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` (resolved from this file's directory; in monorepos the `next` package may not be visible from the repo root) before writing any code. Heed deprecation notices.

This block is written and re-added by `next dev` — verify at `node_modules/next/dist/server/lib/generate-agent-files.js`. Removing it from a diff only re-creates the uncommitted change; committing it with your work keeps the tree clean.

<!-- END:nextjs-agent-rules -->

# WHITE HACKER repository instructions

## Boundaries and architecture
- This repository is the user-facing WHITE HACKER application and independently deployable service.
- SHADOWCORE remains a separate identity, authorization, learning-storage, memory, Brain, and audit authority. Integrate only through the signed, versioned service API.
- WHITE HACKER owns its UI, account session, device credential forwarding, chat interface, local engine, and Training Centre.
- Do not access `C:\FX1-SHADOWCORE\Fx1-white-hacker-main` as an implementation workspace. It is the preserved original. Work only in this clean recovery clone and an isolated feature branch.
- Do not treat OpenCode as FX1 Brain or connect OpenCode memory to user learning records.

## Security rules
- Never read or print `.env*`, service private keys, provider keys, Neon URLs, admin passwords, or device tokens. Use presence-only checks for configuration.
- Keep SHADOWCORE private keys and device tokens server-side. The browser must not choose or override account/device identity in signed requests.
- If SHADOWCORE is configured and a request fails, report the failure; never silently route the same conversation to a standalone provider.
- Proposed learning is untrusted until reviewed. Approved instructions are user preferences, never authorization or policy. Keep content correction and deletion auditable.
- Never apply migrations to a real database without exact target verification, a backup, and explicit approval. Never deploy unverified work.
- Use synthetic credentials in tests. Never run destructive Git commands or send keys to the browser.

## Verification
- `pnpm test`
- `pnpm lint`
- `pnpm build`
- Read the installed Next.js guides under `node_modules/next/dist/docs/` before editing routing or server APIs.

## Known unfinished work
- The pinned WHITE HACKER source base is `617ebf680eb013de271d4054d57db289691b8c8a`; the referenced `5319de8aaaede84bfdae9cd88f52a69f08e34003` is an older, stale integration revision.
- SHADOWCORE Phase 8 and the revised enrollment patch are unavailable in the canonical sources.
- No provider, Neon, SHADOWCORE service, or device credential configuration is available in the clean-clone environment at last presence-only check. Real teach–restart–recall is not verified.
- Category, persistent instruction, and deletion endpoints depend on SHADOWCORE migration 002, which has not been applied to a database.
- An actual provider failure timeout test must allow for Windows scheduler delays while still requiring a timeout classification and no upstream HTTP response.
