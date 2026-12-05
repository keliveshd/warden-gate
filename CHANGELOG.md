# Changelog

## [Unreleased]

### Added
- Screenshots in both READMEs (docs/images/): the approval console, the device
  binding page and the phone approval page. They are generated from synthetic
  ledger data (	ools/seed_screenshots.py + 	ools/shoot.js), so no real
  hostname, item or device appears in the repository.
- **ntfy approval channel** (`NTFY_URL` / `NTFY_TOPIC` / `NTFY_TOKEN`). The gate
  publishes each pending request to an ntfy topic; the phone receives it over
  cellular with no VPN, and the notification's three buttons (Use once / Clone /
  Deny) are the usual signed, single-use `/approve` links. This is the first
  notification path that needs neither an installed PWA nor inbound
  reachability of the console.
### Changed
- **The IdP binding is now plain OIDC.** Set `OIDC_ISSUER` and the gate reads
  `<issuer>/.well-known/openid-configuration`, so Keycloak, Authentik, Zitadel,
  Kanidm, Auth0, Entra and Rauthy all work with the same three variables; the two
  `OIDC_*` endpoint variables remain for providers without discovery. `RAUTHY_*`
  is still accepted as a fallback so an existing `.env` keeps working. A failed
  discovery now reports `auth.mode = "broken"` and answers 503 on `/mcp` instead
  of degrading to no auth.
- Approval notifications now carry **why** the agent is asking, not just which item:
  Web Push bodies read `mcp wants prod-db — 迁移前的一致性校验`, ntfy puts the reason on a
  second line, and the phone's `/approve` page prints it under the status. Reasons are
  flattened to one line and capped at 60 (push) / 90 (ntfy) characters.
- `/healthz` reports `ntfy: {enabled, topic}` next to `push`.

- **Per-device binding.** `/ui/devices` mints one ntfy topic per phone
  (`wg-<name>-<8hex>`), shows a QR code with the `ntfy://` deep link, and can
  revoke or rotate a device. Requests remember the device they were sent to, so
  notifications no longer fan out to every subscriber, and the ledger records
  `decided_by = ntfy:<name>`.
- **Console rebuilt on Pico.css + Alpine.js**, both vendored into the binary and
  served from `/assets/*` — no CDN, no bundler, no hand-written CSS framework.
  `/ui`, `/ui/devices` and the public `/approve` pages share the same styling.
- `/healthz` reports `devices: {active, total, source}`.

### Changed
- README (both languages) rewritten as a usage guide: prerequisites table,
  10-minute quick start, client configuration for Claude Code / JSON-configured
  clients / Cherry Studio / raw curl, a full request→approve→redeem walkthrough
  with real payloads, per-tool parameter and return shapes, operations
  (rotation, backup, health), and a symptom→cause troubleshooting table.
- `docs/rust-server.md` caught up with 0.4.x: complete configuration tables
  (gate, authentication, push, vault), the real startup log lines, the state
  files on disk, and the journal of Bitwarden/axum pitfalls.
- `docs/deployment.md`: corrected the `/healthz` sample (`auth.mode` is `idp`,
  not `bearer`), `open` instead of `edge` for the proxy-authenticates mode, and
  `--gen-vapid` via `docker compose run --rm --no-deps warden-gate`.

## [0.4.1] — 2026-12-04

### Fixed
- Single-listener mode (`GATE_INTERNAL_PORT=0`) panicked on startup with
  `Overlapping method route`: `/healthz`, `/approve` and the PWA files were
  registered on both the public and the internal router, and the two routers are
  merged when only one port is used. The shared paths are now registered once,
  and the split/merged choice is explicit in `public_router` / `internal_router`.

## [0.4.0] — 2026-12-03

### Added
- Web Push approvals: RFC 8291 `aes128gcm` encryption and ES256 VAPID are
  implemented in-tree (`src/push.rs`), so the image needs no OpenSSL bindings.
  `--gen-vapid` prints a key pair; `/push/*` manages subscriptions; a pending
  request notifies every device with a link to `/approve?mode=ask`.
- Console PWA: `/manifest.webmanifest`, `/sw.js`, `/icon.svg` and
  `/ui/push.js`, so the console installs to a home screen and can subscribe.
- Shared-token auth mode (`GATE_TOKEN`): `/mcp` verifies a bearer token without
  any identity provider, and `/token` serves the same value on the internal
  listener. `/healthz` reports `idp`, `token` or `open`.
- `PUSH_SUBS_FILE`, `PUSH_TTL_SECONDS`, `VAPID_PRIVATE_KEY`, `VAPID_SUBJECT`,
  `GATE_TOKEN` configuration, documented in `.env.example`.
- **Two listeners.** `PORT` serves the MCP endpoint (and the signed approval
  link); `GATE_INTERNAL_PORT` carries `/token`, `/ui` and `/healthz`. On the
  public listener `/token` and `/ui` do not exist at all, so a mis-scoped proxy
  cannot leak them.
- **`GET /token`** mints a client-credentials token from the IdP and caches it,
  refreshing once **80 %** of its lifetime is gone so a caller never receives a
  token that expires mid-request. `?refresh=1` forces a new one;
  `X-Gate-Token` optionally guards the endpoint with a shared secret.
- **Bearer enforcement in-process.** With `OIDC_TOKEN_URL` and
  `OIDC_INTROSPECT_URL` set, `/mcp` and `/sse` verify the bearer token by
  introspection (60 s verdict cache, fail-closed 503 when the IdP is down) and
  the edge no longer has to do it.
- `healthz` now reports `listeners` and an `auth` block (mode, URLs, cached
  service token) so a deployment can be verified with one request.
- The approval console moved to the internal listener; nginx only has to
  restrict `/token` and `/ui` to LAN/VPN instead of the whole port.

### Changed
- `/token` answers `404` on the public listener in every mode; it is a LAN-only
  route by design.
- Startup log prints the resolved auth mode instead of only "edge".

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] — 2026-12-03

Single binary. The Python broker and the upstream `warden-mcp` container are gone:
one Rust process speaks Bitwarden's API, talks MCP directly, and keeps the same
six tools.

### Added

- `rust/` — `warden-gate` crate: Bitwarden crypto (`PBKDF2`/`Argon2id` → HKDF →
  AES-256-CBC with HMAC-SHA256, RSA-OAEP for org keys), API-key login, /sync
  decryption, organization-cipher creation with the collections_v2 attachment.
- MCP endpoint at `/mcp` (streamable HTTP) with `vault_search`, `vault_get`,
  `vault_request`, `vault_request_status`, `vault_redeem`, `vault_store`.
- Ledger at `/data/requests.jsonl` (append-only JSONL) replacing the SQLite table.
- `/debug/sync` and `/debug/delete`, gated behind `GATE_DEBUG=1`.
- Multi-stage `rust/Dockerfile` on `debian:bookworm-slim`; final image ~91 MB,
  runs as uid 10001 with a `HEALTHCHECK`.
- `cargo test` (crypto round-trip, key determinism, ledger state), `cargo fmt` and
  `cargo clippy -D warnings` in CI, plus a container smoke test.

### Changed

- `compose.yaml` builds `./rust` and publishes only `127.0.0.1:3200`.
- `Makefile` targets are `build`/`check`/`fmt`/`test`/`image`/`up`/`down`/`logs`,
  with `test-legacy` for the old suite.
- `docs/` rewritten for the single-process topology; `deployment.md` no longer
  mentions `warden-mcp`.
- `.github/workflows/ci.yml` now runs the Rust matrix on Linux, macOS and Windows
  next to the preserved Python job.

### Moved

- The Python implementation, its tests and its compose file now live under
  `legacy/python-broker/` — kept for reference, no longer deployed.

### Fixed

- Organization ciphers created through the API were invisible: Vaultwarden needs
  `encryptedFor` set to the caller's user id, and the collection link must be
  attached with `POST /api/ciphers/{id}/collections_v2`.

## [Unreleased]

### Added
- `BROKER_LANG` (`zh` default, `en`) with all console, notification and approval-page
  copy moved to `broker/i18n.py`; agent-facing payloads stay English.
- `tests/test_i18n.py`: locale key/placeholder parity, no-CJK-in-English, and a guard
  that fails if user-facing copy reappears in `app.py`.

### Changed
- Default `COLLECTION_LABEL` is now `AgentSecrets` and the default IdP client id is
  `warden-gate`, so a fresh checkout carries no deployment-specific naming.

## [0.1.0] — 2026-12-03

First public extraction of the broker that had been running against a
Vaultwarden + warden-mcp pair.

### Added

- MCP facade over warden-mcp with six tools: `vault_search`, `vault_get`,
  `vault_request`, `vault_request_status`, `vault_redeem`, `vault_store`.
- Collection-scoped visibility: personal-vault items never return without an
  owner decision.
- Approval state machine: `pending → approved_once → used`,
  `approved_clone`, `denied`, `expired`, `clone_failed`.
- Signed approval links — `HMAC_SHA256(APPROVE_SECRET, "rid|mode|exp")`,
  10-minute default TTL, single use, replay answered with HTTP 409.
- Owner console at `/ui` with Basic auth, pending queue and history.
- Web Push (VAPID) delivery to an installable PWA, including an iOS-specific
  "open from the home screen" flow.
- ntfy as an optional second channel (`--profile notify`).
- `/healthz` reporting collection id plus push/ntfy readiness.
- Dockerfile (`python:3.11-slim`, wheels for `cryptography`), compose file with an
  external `edge` network, nginx snippet with auth_request wiring.
- 16 unit tests covering signing, decisions, expiry and the HTTP surface.

### Known limitations

- Single process, SQLite only.
- The collection label shown to agents is hardcoded.
- No per-agent identity: `requests.agent` is client-supplied.
- `/approve` trusts the signature alone; add rate limiting at the edge.
