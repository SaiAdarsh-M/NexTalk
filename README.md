# NexTalk — C++ chat API

NexTalk uses Crow and SQLite for its HTTP and WebSocket chat API. The companion
[NexTalk frontend](https://github.com/SaiAdarsh-M/NexTalk-frontend) must be deployed
with the matching authentication implementation.

## Build and run locally

Install a C++17 compiler, standalone Asio, SQLite development headers and
libsodium development headers. On Debian/Ubuntu:

```sh
sudo apt-get install g++ libasio-dev libsqlite3-dev libsodium-dev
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
  `SameSite=None; Secure`. Some browsers block third-party cookies even with
  these attributes; prefer same-origin proxying. No localStorage token fallback.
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

1. `POST /register` accepts username/password JSON. New passwords must be 12–1024
   bytes. libsodium's Argon2id interactive profile creates a randomly salted,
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
g++ -std=c++17 tests/auth_db_test.cpp src/utils/Database.cpp -o tests/auth_db_test -lsqlite3 -lsodium
./tests/auth_db_test
python -m pip install websockets==16.0
python tests/integration_test.py
```

Tests create temporary synthetic data; no live account data is used. CI builds
and runs both the database/session tests and HTTP/WebSocket integration tests.
