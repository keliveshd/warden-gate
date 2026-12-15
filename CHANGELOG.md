# Changelog

## [Unreleased]

### Added
- **Per-kind TTL windows.** `GATE_TTL_FILE` (default `/data/ttl.txt`) holds
  `<kind> <seconds>` per line: `request` overrides `REQUEST_TTL_SECONDS` for a
  new pending request, `redeem` overrides `ONCE_TTL_SECONDS` for an
  `approved_once` grant, and `store` is the `vault_store` bypass window — when
  positive, a store into a collection is allowed only while a human approved a
  request for that collection within the last N seconds; `0` or absent keeps
  writes open as before. The file is read once at startup, listed on `/ui`
  (including unreadable lines), and `GATE_TTL_FILE` names its path.
- **Per-term policy: what shape a grant may take.** `GATE_POLICY_FILE` (default
  `/data/policy.txt`) holds `<glob> <once|clone|deny>` per line, same matcher and
  same whole-name rule as the deny-list, and **the first match wins** — so a
  narrow exception is written above the family rule and the file reads top-down.
  `once` allows only a one-time grant, `clone` only a clone into the collection;
  both are enforced in `decide_as`, not just when drawing the page, so a link
  signed before the file was tightened is refused. `deny` is the deny-list's
  outcome: refused inside `vault_get`/`vault_request` before a request row
  exists. Denying a grant is never restricted by a rule about approving. The
  rules in force are listed on `/ui` under 生效规则, in order, and every
  unparseable line is named there instead of being guessed at — one restart
  fixes them all.
- **Deny-list of item names.** `GATE_DENY_FILE` (default `/data/deny.txt`) holds
  one case-insensitive glob per line — `#` comments, `"…"` to keep a literal
  `#`, `*` and `?` the only metacharacters. A name is refused when the whole name
  matches, so `prod-db-root` does not catch `prod-db-root-backup`; write
  `prod-db-root*` for the family. The refusal happens in `vault_get` and
  `vault_request` **before** a request row exists or a human is paged, names the
  rule but never the reason, and the list in force is shown on `/ui` — including
  a read failure, because a policy that silently failed to load is worse than
  none. A missing file is a policy of nothing and says so. Not applied to
  `vault_store`.
- **Backup and restore of gate state.** `/ui` → 备份与恢复: **下载备份** returns
  one `warden-gate-backup/1` JSON file (devices, ledger, push subscriptions and
  the non-secret half of the config), **恢复** takes that file back behind a
  typed `恢复`. Import is additive by id — existing rows are skipped, never
  overwritten — and the response reports `added / skipped` per section. Secrets
  (vault password, user key, client secret, `APPROVE_SECRET`, gate token,
  console password) are never in the file; the flows suite asserts that by
  grepping for those field names.
- **Audit export** (`GET /ui/audit.csv`, button 下载审计 CSV in 备份与恢复).
  One RFC 4180 row per ledger entry — id, four UTC timestamps, status, term,
  item name, collection, agent, deciding channel, whether the grant was used.
  Columns are picked off named fields of `Request`, so `reason` and the raw
  JSON never reach the file and a secret cannot ride along; `scripts/flows.sh`
  asserts that by grepping the download for the six secret field names. The
  page spells out the difference the two exports have: the audit CSV is what
  you hand to someone else, the backup bundle is what you keep.
- `scripts/backup-data.sh` snapshots the data directory and prunes `data-*` and
  `src-*` archives under separate budgets (`KEEP`, `KEEP_SRC`), so a backups
  directory cannot silently fill up with source tarballs and no state.
- **密钥轮换** (`POST /ui/rotate`, panel 安全 · 密钥轮换 on `/ui`). Rotates the
  approval/link signing secret or the shared bearer token without touching
  `docker-compose`. Requires a console session, a `what` of `approve`/`token`
  and the typed word `轮换`; the body is parsed as JSON, so a plain form post
  can never fire it. The new token is returned exactly once and never echoed
  for the approval secret (only a sha256 fingerprint). Retired approval secrets
  are kept (three deep, in `retired_approve`) so a pending link signed with the
  old value answers **410 密钥已经轮换** instead of a bare 403 — after a restart
  too. The first rotation also mints `session_secret`, because rotating the
  approval secret otherwise invalidates every console session; that first one
  asks for a relogin (`relogin:true`), later ones do not.

### Fixed
- An `approved_once` grant was redeemable past its `expires_at`; expiry is
  now enforced when redeeming (`vault_redeem` answers `expired`).
- A restore could look like data loss: `Store::open` drops a ledger line it
  cannot parse, and the next append rewrites the file from memory, so an id the
  live box has already forgotten can never be restored. The import now reports
  those ids in `report.refused` and the console says how many rows "这台机器已经不
  认（旧版本写入或写坏的行）" — the archive keeps them, the gate does not pretend
  it can take them back. Duplicates are *not* refusals (a replayed bundle skips
  them, which is the point), so `refused` stays empty on a clean round trip
  instead of listing every id that was already there.
- `devices.jsonl` grew a line per QR scan **and** per push upsert, so production
  reached 38 lines holding 3 devices. Reads were always right (last line wins),
  but every save snapshotted the duplicates back, so the file only got longer.
  `Devices::open` now notices that the file held more lines than it produced
  devices and rewrites it once, at startup, when no append can race it.
- Device rows now carry the Web Push `p256dh` and `auth` halves of the browser
  subscription. Without them a restored push row is a channel that can never
  deliver, because `VAPID_PRIVATE_KEY` lives in `.env` and does not travel with
  a restore.
- A rotation (or any wizard re-run) opened `/setup` again on every deployment
  that left `APPROVE_SECRET` unset — which is every box that authenticates at
  the edge — and the wizard blanks `ui_pass`, so the console became unusable.
  The merge now writes the live secret through to `setup.json` and mints one
  when only the placeholder was configured.
- `needs_setup` is also false once `session_secret` exists: a box that rotated
  is by definition configured.
- `GET /` answered 404 even though the console lives at `/ui`: a bare host name
  looked broken. It now runs the same guard chain (`/ui/init` → `/setup` →
  login) and lands the browser on the console.
- `/ui` push panel said "此浏览器不支持 Web Push" and stopped there. It now says
  what to do: iOS → Safari 分享 → 添加到主屏幕 → 从图标启动; Android/desktop →
  use Chrome/Edge/Firefox, installed PWA for iOS 16.4+ only.
- The unlock page's key box was hidden until JavaScript decided it was needed, so
  a script that failed to load left a page with no way in. The box is now visible
  by default and is hidden once a local key exists.
- `key` mode left the user key in `setup.json` with no way to retrieve it after
  the wizard was gone. `/ui/unlock/key` (console session required, `no-store`)
  hands it back and the page offers 一键「从这台 gate 取已保存的密钥」.

## [0.5.0] — 2026-12-06

### Added
- **PWA-held vault key** (`GATE_AUTH_MODE=pwa`): the 64-byte user key lives in the
  browser (IndexedDB, non-extractable signing key), and `/ui/unlock` hands it over
  through a one-shot challenge — ECDSA-P256 signature over `unlock|device|nonce|ts`,
  key wrapped with ECDH → HKDF-SHA256 → AES-256-GCM to a per-process key pair. The
  process keeps it `GATE_UNLOCK_MINUTES` (15) and `/ui/lock` clears it. Recovery is
  the setup wizard on the LAN with the master password. See `docs/unlock.md`;
  `scripts/unlock-e2e.mjs` plays the browser end to end.
- **Multiple collections per organization** (`COLLECTIONS="<uuid>:<label>,…"`).
  First entry is the default for read-only tools; MCP tools take an optional
  `collection` argument (label or id) and the tool descriptions name the
  configured labels, so `tools/list` doubles as discovery. `vault_store` must
  name a collection once there are several. Requests record the collection they
  were filed against and clone lands back there. The wizard offers a checklist
  instead of a single select; rows written before 0.5 read back as "the only
  collection that existed then" — `requests.jsonl` is not migrated.
- 61 unit tests / 98 black-box flows.
- **Console accounts.** First visit lands on `/ui/init`, the operator picks the
  user and password there, and the result is stored as `ui_user` / `ui_pass` in
  `setup.json` (0600, atomic write, `.bak-<ts>` on every change). The session is
  an HMAC-SHA256 cookie (`wg_session`, `HttpOnly`, `SameSite=Lax`, `Secure`),
  lifetime from `GATE_SESSION_HOURS` (default 12). `Basic` still works for curl.
- **First-run wizard** (`/setup`) that binds the vault from the browser:
  `BW_HOST`, account email, master password *or* API key, the organisation and
  the collection (with a probe that lists collections the credential can see).
  On the LAN the page needs no token; from outside it requires the token printed
  at startup, which is also written to `/data/setup-token.txt` so a headless
  install does not need `docker logs | grep`.
- **Three credential modes** (`GATE_AUTH_MODE`, also chosen in the wizard):
  `account` (master password on disk), `key` (only the 64-byte derived user key,
  `GATE_USER_KEY`), `manual` (nothing on disk — the run is authorized from
  `/ui/authorize` and lives in memory until restart).
- **Login gate** (`GATE_LOGIN_PROBE`, defaults to the OIDC issuer's host:port):
  no session is handed out unless the probe is reachable, so "prove you are
  inside once, then use the session from anywhere" is the supported shape.
- **Conditional reset** (`/ui/reset`): reset the console account, the vault
  binding, or both, behind the current password plus a typed `重置`; every reset
  is backed up and audited in the log.
- **Web Push as a first-class device.** `/push/subscribe` now registers the
  device (`kind: "push"`, platform sniffed from the UA), `/ui/devices` lists it
  next to the ntfy phones, and each row has "test push" and "revoke" (revoking a
  push device also drops the subscription, so it actually stops receiving).
- **Passwordless capability probe.** At login the gate asks Vaultwarden whether
  the trusted-device endpoints exist; `/healthz` reports
  `passwordless: {supported: [...]}`. Nothing can use it yet — the upstream PRs
  are unmerged — but the console can now say *why* device mode is unavailable.
- `scripts/flows.sh` + `docs/testing.md`: an 85-assertion black-box suite over
  three containers (fresh, configured, login-gated) covering the wizard, login,
  cookie tampering, approvals (single use, replay, forged signature, expiry),
  device management, push reporting and console/reset, plus the manual recipes
  the suite cannot replace (live vault, Apple push, TLS).

### Changed
- **The console is templated, not string-built.** Pages moved out of
  `format!` calls in `rust/src/console.rs` (2352 lines) into askama templates under
  `rust/templates/` (`layout`, `login`, `init`, `reset`, `notice`, `kit`); the stylesheet
  and scripts moved out of the binary into `rust/static/app.css`, `app.js`, `theme.js`,
  served at stable URLs so a browser can cache them. A page is now `1567 B` of HTML
  instead of ~15 KB with the CSS inlined. Askama compiles the templates, so a typo is a
  build error. `docs/ui.md` explains the three-file split and how to add a page.
- **The wizard is five steps instead of one long form**: 选方案 → 连接 → 范围 → 对外地址 →
  确认. Each step validates what it owns and focuses the offending field, the progress bar
  marks done/current/not-yet, and a successful "测试连接" advances by itself instead of
  leaving you to find the next button.
- **The wizard shows only what the chosen scheme needs**: the side-by-side table is gone
  (it made people read three columns to answer one question), and each of the three
  schemes now explains itself where you pick it. Fields follow the choice — 临时授权 hides
  the password entirely, 只保存派生密钥 always shows the API key pair, 专用账号 shows it
  only after you tick "this account has 2FA", and the answer to "what do I need to
  prepare" is one line under the radio group instead of a table cell.
- **The approval board and device page are templates too**, closing the loop started
  above: `console.html` and `devices.html` take `Vec<Card>` / `Vec<HistRow>` / `Vec<DevRow>`
  built in the handler, so a row variant is a `{% if %}` instead of a `format!` inside a
  loop. The first-run wizard followed: `setup.html` + `static/setup.js`, with the values
  it needs on `data-*` attributes so no page carries inline `<script>` any more.
- **`/ui/kit`**: a component gallery where every class in the stylesheet appears once, so
  a visual change can be judged on one page. `templates::drift_tests` renders each
  template, collects the classes it emits and fails the build if one has no CSS rule.
- **Dead front-end code removed**: `static/pico.min.css`, `static/alpine.min.js` and
  their handlers/routes were still compiled into the image and referenced by the
  `/approve` page; that page now uses the same design system as everything else.
- **One hand-written design system instead of Pico.css + Alpine.js.** All console
  and public pages share `console::CSS` (dark by default, `[data-theme=light]`,
  `prefers-color-scheme`, 44px touch targets, `prefers-reduced-motion`) and a
  single inline script for theme, copy-to-clipboard and the confirm dialog. No
  CDN, no framework, no build step — and no `/assets/pico.css`.
- Approval cards are real cards with a live countdown (`data-exp`), a native
  `<dialog>` for clone/deny instead of `confirm()`, and an empty state; expired
  requests are settled to `expired` before rendering, so no dead buttons.
- **Every failure is a page, not a sentence.** `request is already expired`
  became `/approve` → 409 with "这条审批已经过期" and buttons back to the console;
  `missing` is 404, `vanished` 410, `clone_failed` 409 — all with the same shell.
- `/ui` and `/ui/devices` moved to the same layout primitives; the device table
  shows channel, endpoint host, status and last error, and the empty state
  explains how to add one.
- Both READMEs and the six documents under `docs/` caught up with the console,
  the wizard, the three modes, the push behaviour and the new state files.

### Fixed
- **`auth_mode = "manual"` never left the setup state**: `needs_setup()` demanded
  a non-empty email unconditionally, so a manual-mode install answered 503 on
  `/ui` and `/mcp` forever. Only `account` and `key` require the email plus a
  password or user key now.
- **Push was silently broken against HTTPS endpoints**: `ureq` is built with
  `default-features = false`, so `send_one` had no TLS backend and every send to
  `web.push.apple.com` failed locally with `Unknown Scheme`. The agent now
  installs `native_tls` explicitly, and `/push/test` reports
  `sent` / `dropped` / `errors` instead of claiming success.
- **Bitwarden login hash**: the modern `PBKDF2(HKDF-Expand(master,"auth",32))`
  formula is tried first and the legacy `PBKDF2(master)` is kept as a fallback,
  because Vaultwarden 1.37 still validates the latter. Accounts with 2FA get a
  message that names the provider instead of a bare `400`.
- `setup.json` is read with `chown 10001:999` semantics in mind: the wizard and
  the reset page now fail with a message about ownership instead of a bare 500.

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
