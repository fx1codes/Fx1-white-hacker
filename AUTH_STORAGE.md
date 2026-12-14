# WHITE HACKER authentication storage

WHITE HACKER now uses Node's built-in SQLite module to keep administrator sessions and login throttling in a durable local database. The database stores only a hash of each random session ID; session cookies are signed, expire after 12 hours, and are revoked on logout. The login throttle is atomic and applies to the single administrator account, so changing `X-Forwarded-For` cannot reset the counter.

This adapter is intentionally **single-instance and single-host**. Keep the database on a durable local disk, restrict the directory to the application identity, back it up using the hosting platform's encrypted backup mechanism, and run only one WHITE HACKER instance. Do not put the SQLite file on a network share. Do not deploy this authentication store to Vercel/serverless or multiple replicas; those environments need a shared transactional session/rate-limit store before deployment.

The Node runtime must be 22.13.0 or newer for `node:sqlite`. Production startup requires:

- `FX1_ADMIN_EMAIL`
- `FX1_ADMIN_PASSWORD_HASH` (preferred scrypt verifier)
- `FX1_SESSION_SECRET` (at least 32 bytes, generated out of band)
- `FX1_AUTH_DATABASE_PATH` (absolute path on durable local storage)

For a migration from existing `FX1_ADMIN_PASSWORD`, the application temporarily accepts that setting only when no encoded hash is configured. Create the new verifier in a hidden-input terminal, install it in the host secret store, restart, confirm sign-in, then remove the legacy password variable:

```powershell
$verifierPath = Join-Path $env:TEMP 'fx1-admin-verifier.env'
pnpm auth:hash-password -- --out $verifierPath
```

The helper does not echo the entered password or verifier and refuses to overwrite an existing file. Treat the generated file as a secret and transfer it directly to the deployment secret manager. The environment variable is read by the server only; never prefix it with `NEXT_PUBLIC_`.

Login throttling is persisted in the same SQLite database and intentionally applies to the one configured administrator account rather than an untrusted forwarded IP address. An upstream proxy may add its own IP-based controls, but it must overwrite forwarding headers and be configured explicitly.
