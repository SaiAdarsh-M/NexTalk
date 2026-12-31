# NexTalk — C++ chat API

NexTalk uses Crow and SQLite for its HTTP and WebSocket chat API. The companion
[NexTalk frontend](https://github.com/SaiAdarsh-M/NexTalk-frontend) must be deployed
with the matching authentication implementation.

## Build and run locally

Install a C++17 compiler, standalone Asio, SQLite development headers and
libsodium development headers. On Debian/Ubuntu:

```sh
sudo apt-get install g++ libasio-dev libsqlite3-dev libsodium-dev libssl-dev libcurl4-openssl-dev
bash build.sh
FRONTEND_ORIGIN=http://localhost:3000 AUTH_INSECURE_LOCAL_DEV=1 PORT=18080 ./server
```

Set the frontend's `REACT_APP_API_URL=http://localhost:18080`. Use the **same
hostname** on both sides (localhost or 127.0.0.1, not a mixture). Insecure mode
binds the backend to loopback only and is for development, never production.

## Production configuration

- Serve the browser app and API under the same HTTPS origin using a reverse proxy
  (forward API paths and WebSocket Upgrade headers to this service). Same-site
  HTTPS subdomains also work with the configured exact frontend origin.
- Set `FRONTEND_ORIGIN` to the exact frontend origin (e.g.
  `https://chat.example.com`, without trailing slash). No wildcard.
- `AUTH_INSECURE_LOCAL_DEV` must be absent/0. HTTPS must terminate at the trusted
  reverse proxy, which must not expose the plain HTTP service publicly.
- For genuinely cross-site deployments, `AUTH_CROSS_SITE=1` enables
  `SameSite=None; Secure; Partitioned` (CHIPS). The cookie is isolated to the
  top-level site on supporting browsers. Older browsers or more restrictive
  privacy settings may still block it; prefer same-origin proxying where possible.
  No localStorage token fallback.
- `DB_PATH` defaults to `chat.db`; use an access-controlled persistent volume
  (`/data/chat.db` in the container). Mount that directory owned by the container's
  unprivileged user. `PORT` defaults to 18080.
- Keep Crow at concurrency 2 (one IO worker). The bounded in-memory session,
  rate-limit and socket state is worker-confined. Use a shared session store
  and synchronized state before introducing processes or workers.
- Configure a request body size cap (16 KiB), connection limits, TLS, and
  gateway rate limiting with verified client addresses. The built-in limiter
  uses the direct peer IP, not spoofable forwarded headers.

## Authentication design

1. `POST /register` accepts username/password JSON. New passwords must contain at least 6 Unicode code points and at most 1024
   UTF-8 bytes. Longer passwords are strongly recommended. libsodium's Argon2id interactive profile creates a randomly salted,
   encoded password hash. The password itself is not persisted.
2. `POST /login` verifies the stored hash, rotates the browser's existing
   session, and sets a host-only `__Host-nextalk_session` cookie in production
   (`Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=43200`). The token is
   256 bits of cryptographic randomness; only its SHA-256 digest is retained
   server-side, with the authenticated username and an absolute 12-hour expiry.
   No JWT, password or bearer secret is returned in JSON or stored in JS.
3. `GET /me` restores identity on reload; protected HTTP routes resolve the
   session before accessing data. All POSTs require the exact configured
   Origin and JSON; credentialed CORS uses only that origin.
4. WebSocket `/ws` verifies Origin and the session cookie during the upgrade
   and binds the verified username to that connection. Incoming sender/user
   fields do not establish identity. Every incoming event and outgoing delivery
   checks the session; revocation disconnects affected sockets. Expired idle
   sockets receive no private events; the next event or connection sweep closes
   them. The UI checks its session periodically.
5. Message queries return only the authenticated user's conversations; seen and
   delete operations verify recipient/owner, and deleted-for-me is stored in a
   per-user table. Message IDs and timestamps are generated server-side.
6. Logout revokes the current session. Password changes and account deletion
   require the current password and revoke all sessions for that account.
   Process restarts intentionally invalidate all sessions.

## API contracts

| Endpoint | Public? | Request / behavior |
| --- | --- | --- |
| POST /register | Yes | username, password; 201 or 409 duplicate |
| POST /login | Yes | username, password; 200 username + cookie, or 401 |
| GET /me | No | 200 authenticated username |
| POST /logout | Idempotent | empty JSON; clears cookie and revokes session |
| GET /users | No | registered usernames, not credentials |
| GET /messages | No | current user's messages |
| POST /send | No | receiver, text; server-generated ID |
| POST /setActiveChat | No | chat |
| GET /status?user=... | No | registered user's online status |
| POST /changePassword | No | oldPassword, newPassword; 204 + re-login |
| POST /deleteAccount | No | password; 204 + account and message deletion |
| WebSocket /ws | No | authenticated cookie; JSON message/typing/seen/seen_all/delete_for_me/delete_for_everyone |

## Migration and release checklist

- Before deployment, stop the old server and securely back up the actual
  persistent DB (including any journal/WAL files). Do not commit a backup.
- On first start, the new server detects the old `users.password` schema and
  rebuilds it transactionally with Argon2id hashes. Empty, missing or invalid
  legacy passwords are disabled. Historical message-only usernames are reserved
  as disabled placeholders to prevent account claiming. Resolve those manually
  after verifying ownership; do not assign accounts by username alone.
- SQLite secure deletion and VACUUM remove obsolete plaintext pages from the
  active database, but cannot erase copied DBs, backups, old WALs or Git history.
  Do not treat migration as proof of historical confidentiality.
- The old repository tracked `chat.db`, and old commits may contain credentials
  and personal messages. Remove runtime DBs from the new tip, restrict access to
  historical data, rotate any exposed or reused passwords, and coordinate Git
  history cleanup if required. Deleting a file in a new commit does not remove
  earlier copies. Existing weak legacy passwords should be changed.
- Deploy **backend and matching frontend together** after setting origin/TLS,
  persistent storage, and gateway configuration. Old frontend clients cannot
  authenticate with the new contract. All users must sign in again.
- Keep production DB backups restricted and review whether password reset,
  account recovery, MFA and durable distributed sessions are required.

## Tests

```sh
bash build.sh
g++ -std=c++17 tests/auth_db_test.cpp src/utils/Database.cpp -o tests/auth_db_test -lsqlite3 -lsodium -lcrypto
./tests/auth_db_test
python -m pip install websockets==16.0
python tests/integration_test.py
```

Tests create temporary synthetic data; no live account data is used. CI builds
and runs both the database/session tests and HTTP/WebSocket integration tests.

## Render troubleshooting and release

The production server intentionally refuses to start without an exact
`FRONTEND_ORIGIN` (no trailing slash). Do not weaken the origin check or
enable insecure development mode to get a deployment to pass.

For the existing Docker web service in Render:

1. Set `FRONTEND_ORIGIN` to the actual HTTPS frontend origin (its public
   address), `AUTH_INSECURE_LOCAL_DEV=0`, and use Render's `PORT`.
2. Set the health-check path to `/healthz`. It returns HTTP 200 only after
   successful database initialization and a database read. A startup misconfiguration
   will still fail closed.
3. Configure `DB_PATH` on the persistent database volume, after verifying
   permissions, the existing data location, and a secure backup. Render's
   default local filesystem is ephemeral and a disk is not available on all
   plans. **Do not change DB_PATH to an empty database simply to unblock deployment.**
4. The frontend build needs `VITE_API_URL` (or legacy `REACT_APP_API_URL`)
   when hosted separately. Configure `AUTH_CROSS_SITE=1` only where needed
   for a cross-site HTTPS frontend/backend pair. Partitioned cookies support modern cross-site browsers, but older browsers
   may still block third-party cookies. Prefer a same-site custom domain pair or a
   same-origin reverse proxy. Do not set a wildcard CORS origin.
5. Back up the database before redeployment, wait for readiness, and verify
   sign-in, message delivery, logout and registration using synthetic accounts.
   Leave old services running until a coordinated cutover where possible.

## Security audit

The server records registration, login success/failure, logout, denied
protected requests, origin rejection, password changes, account deletion,
and rejected WebSocket requests/events. The `security_audit` table contains
an event ID, server UTC timestamp, bounded event/outcome labels, and the
verified username when available. Unauthenticated usernames, passwords, raw
tokens, request bodies and private message contents are not recorded.
Retention is 30 days, pruned on startup and every 256 writes, with a cap of
50,000 retained records (plus up to 255 between pruning passes).
Audit write errors generate a generic operational warning; monitor for these.
No public endpoint exposes logs. Use restricted database access for authorized
operators. SQLite application writers are not tamper-proof auditors; a stronger
deployment should ship security events to a restricted external log sink.

The CI pipeline uses a temporary production-configured Docker container
to verify the image can start at the configured port and serve readiness.
Dependabot tracks Docker and GitHub Actions updates; the separate frontend
also runs an npm audit. Gitleaks scans the current tracked tree with redacted findings; the only
allowlist is the public RFC 6455 handshake example in two vendored Crow files.
Trivy blocks HIGH/CRITICAL vulnerabilities in the minimal multi-stage runtime
image. GitHub
security settings and historical exposure should be reviewed separately.


## Account recovery, email verification and authenticator MFA

Recovery codes are opt-in: authenticated users re-enter their password (and TOTP when enabled) to generate a 256-bit one-time code, displayed once. Only its SHA-256 digest is stored. A recovery reset consumes it in the same transaction as the password update, removes any enrolled authenticator, and revokes all sessions. Generate a new code and re-enroll after recovery; never share or commit codes.

Optional authenticator MFA uses RFC 6238 SHA-1 six-digit 30-second TOTP with a +/- one-step window and persistent replay prevention. Seeds are encrypted with XChaCha20-Poly1305 using a 32-byte deployment key and user identity as authenticated associated data. Enrollment requires a saved recovery code and proof of a working authenticator. MFA is required for login and sensitive account changes. Email reset preserves MFA. Enrollment and disabling revoke all sessions. Keep the MFA key stable across deploys; missing keys with enrolled accounts fail startup.

The Gmail API sender is optional and disabled unless all four Gmail environment settings are provided. When enabled, new signups must verify their email before logging in. Registration rejects an exact, already-verified email address with HTTP 409 and an actionable message before creating an account or sending email. Addresses are lowercased as before; Gmail dotted and plus aliases remain distinct, and unverified signups do not reserve an address. The verified-address conflict response intentionally reveals whether that address is registered; rate limits remain in place. No separate public email lookup endpoint is provided. Existing accounts can enroll a verified email from Account security. Verification links expire after 30 minutes, reset links after 15 minutes, and their digests are stored server-side. Email recovery requires only the username. The server looks up the stored email and sends a reset link only if that address is verified. The browser receives a random, short-lived send receipt and a fixed-mask hint (the last two characters before @, or no characters for very short local parts); the full address is never returned. Missing and unverified addresses have distinct user-facing errors. This is an intentional demo usability/privacy tradeoff: public responses can reveal account eligibility and a small portion of the registered address. For a privacy-sensitive production application, use uniform responses without public email hints or account-specific send receipts. The bounded in-memory mail queue reports queued, sent (Gmail API accepted the message, not guaranteed inbox delivery), failed, or unknown (e.g. network timeout). Failed or expired receipts never imply that an email was sent. Rate limits apply to IP, username, email address and global recovery traffic. Users can resend verification if needed. Tokens travel in frontend URL fragments and are submitted via same-origin-protected POST, not server URL query parameters. No actual Gmail credentials are included.

### Dedicated Gmail setup (owner action)

1. Create a separate Gmail account exclusively for NexTalk. Enable two-step verification. Do not provide your personal Gmail password.
2. In Google Cloud Console, create a project, enable Gmail API, configure the OAuth consent screen for the dedicated account, and create OAuth client credentials. Authorize only `https://www.googleapis.com/auth/gmail.send` with offline access. Google may expire refresh tokens for external apps in Testing status after seven days; review publishing/verification requirements for the actual app. Do not grant inbox-reading scopes.
3. Obtain the refresh token with the OAuth flow (e.g. Google OAuth Playground with your own OAuth client). Store `GMAIL_SENDER`, `GMAIL_CLIENT_ID`, `GMAIL_CLIENT_SECRET`, `GMAIL_REFRESH_TOKEN` as backend-only Render environment variables; enter secrets directly in the dashboard, never GitHub, frontend configuration, or chat. Set `AUTH_MFA_KEY` to a stable randomly generated 64-character lowercase hexadecimal string (32 bytes). A partial Gmail setup fails startup rather than silently omitting mail; configure all four values together.
4. Redeploy and verify delivery with an owned test mailbox. Confirm a verification link works once, an expired/reset link fails, and password reset preserves an enrolled authenticator. Never use real credentials in CI. The integration tests cover recovery and MFA with synthetic data and the database tests cover email token consumption; real Gmail delivery needs the owner's OAuth setup.

For a live public service, use durable SQLite storage or a managed database, a durable mail queue, gateway abuse controls, and centralized audit storage. Free Render local storage is ephemeral; a restart/redeploy can lose accounts, recovery data, and messages. Redis-backed sessions remain a scaling decision, not required for one worker.


## Chat reliability regression coverage

Every authenticated WebSocket connection receives its own authoritative `chat_snapshot` before subsequent live events. Clients opting into `/ws?history=paged` receive up to 50 latest visible messages **per conversation**, exact unread counts, latest-message previews and an older-page cursor. Older clients and authenticated `GET /messages` keep the original full-history protocol for compatibility.

To request older messages on a paged socket, send `{"type":"history_page","peer":"bob","beforeTime":"...","beforeId":"..."}` using the returned cursor. The server replies to that socket with `history_page`, chronological messages, the request cursor and `before` (next cursor or null). The cursor uses timestamp and ID, so inserting or hiding messages between requests does not shift pages. Parameterized queries always restrict both conversation participants to the authenticated actor and selected peer and apply the same per-user visibility rules as the legacy path. `chat_summary` events refresh unread totals and latest previews after relevant mutations. The frontend must not infer unread totals from only cached rows.

Paged reconnects replace local pages with a fresh bounded snapshot; older pages can be loaded again. Pending incoming messages advance to delivered only when their snapshot/page is queued to the recipient, not merely because the recipient reconnects. Both participants receive a receipt; seen still requires a recipient read action. Verified registrations notify connected clients. Delivery is server dispatch, not proof of storage or reading. Paged snapshots are bounded per conversation, not globally across all contacts. This change retains SQLite and does not provide persistent storage on free Render.

`tests/chat_flow_test.py` runs against temporary SQLite storage with synthetic users and no live mail. It covers multi-tab presence, typing, online and offline delivery, read receipts, message privacy, private/global deletion, and verified-account announcements. Large histories still need pagination/bounded synchronization before scaling to high-volume production use.



### Replies and edits

Clients can pass an optional `replyTo` message ID to authenticated `POST /send` or the WebSocket `message` event. The target must be a visible, non-deleted message in the same conversation. Replies store a reference only; each viewer receives a current, at-most-160-character quote only if the parent is still visible to them. A missing/hidden/deleted parent has no quote content.

`POST /messages/edit` accepts `{ "id": "...", "text": "..." }` and returns 204 on success. Only the authenticated original sender can modify a visible, non-deleted message. The 4096-byte text limit applies, and blank edits are rejected. The original ID, timestamp, read/delivery status and reply reference remain unchanged. The backend broadcasts `message_edited` to viewers who can see the edited message, and refreshes summaries. Edits use last accepted write; there is no edit history or time limit. Additive SQLite migrations introduce nullable reply and edit fields without deleting rows. Free Render storage remains ephemeral. The snapshot's `messageActions` flag enables editing/reply UI on compatible clients.
