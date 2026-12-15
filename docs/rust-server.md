# The Rust server

`rust/` is the product: a single binary that talks to the Vaultwarden/Bitwarden HTTP
API directly, decrypts the collection **in-process**, and never shells out to the
official `bw` CLI. It replaces the old two-container setup (`vault-broker` + upstream
`warden-mcp`); the Python implementation stays in `legacy/python-broker/` as the
reference for the approval semantics.

## Why

- one container, one process, no `node`, no `bw`, no patched npm dependency;
- the collection key is unwrapped once at login and kept in memory;
- the approval state machine lives next to the crypto, so "approved once" can hand back
  a decrypted secret without a second network hop;
- ~2 kLOC of audited Rust instead of a 1.1 kLOC Python file plus a third-party MCP
  server we do not control.

## Bitwarden pieces we do implement

| Concern | Implementation |
| --- | --- |
| KDF | PBKDF2-SHA256 (`kdf: 0`) and Argon2id (`kdf: 1`) |
| Master key | `HKDF-Expand(masterKey, "enc")` + `"mac"` (64 bytes) |
| Auth hash | `PBKDF2(password, password, 1)` → base64 for `masterPasswordHash` |
| Item fields | `EncString` type 2 (`iv\|ct\|mac`, AES-256-CBC + HMAC-SHA256), legacy type 0 |
| RSA | type 4/6 → RSA-OAEP-SHA1, used to unwrap the org key |
| Session | API key (`client_credentials`) so 2FA never blocks a headless deploy |
| Write path | `POST /api/ciphers` + `POST /api/ciphers/{id}/collections_v2` |
| Push | RFC 8291 `aes128gcm` + ES256 VAPID, in-tree (no OpenSSL) |

`encryptedFor` must be the **account uuid** of the caller (Vaultwarden rejects anything
else with `Invalid user cipher`); the server caches it from `sync`.

Vaultwarden ignores `collectionIds` when creating an org cipher, so membership is
attached right after creation with `collections_v2`.

## Tools

| Tool | Purpose |
| --- | --- |
| `vault_search` | list what the agent may see (the configured collection only) |
| `vault_get` | item from the collection, or file an approval request |
| `vault_request` | ask the owner to share one personal login into the collection |
| `vault_request_status` | poll a request |
| `vault_redeem` | collect the secret of an approved one-shot request |
| `vault_store` | write a new login into the collection |

Parameter and response shapes: [`api.md`](api.md).

## Configuration

Everything is read from the environment; `.env` is loaded by Compose, not by the binary.

### Vault

| Variable | Default | Meaning |
| --- | --- | --- |
| `BW_HOST` | `http://vaultwarden:80` | Vaultwarden base URL as seen from the container |
| `BW_EMAIL` | – | account e-mail; the wizard writes it to `setup.json` when unset here |
| `BW_PASSWORD` | – | master password for key derivation; not needed in `key`/`manual` auth modes |
| `BW_CLIENTID` / `BW_CLIENTSECRET` | – | personal API key (`user.<uuid>` + secret); required for `key`, and for any 2FA account |
| `BW_TWO_FACTOR` / `BW_TWO_FACTOR_PROVIDER` | – / `0` | one-shot code for a manual test login; runtime logins must be code-free |
| `GATE_AUTH_MODE` | `account` | how the vault is reached: `account` (password), `key` (stored `user_key`), `manual` (lend credentials at `/ui/authorize`), `pwa` (key held in the browser, lent on unlock) |
| `GATE_UNLOCK_MINUTES` | `15` | `pwa` only: how long a handed-over key stays in memory |
| `GATE_USER_KEY` | – | base64 `user_key` for `key` mode (`setup.json` overrides it) |
| `ORG_ID` | – | the organization whose collections the gate reads (required) |
| `COLLECTION_ID` / `COLLECTION_LABEL` | – / `AgentSecrets` | single-collection shorthand, still accepted |
| `COLLECTIONS` | – | `<uuid>:<label>[,<uuid2>:<label2>]` — several collections, first is the default; overrides the shorthand |
| label rules | – | labels are the addressing key: unique, no `:` or `,`, at most 8 entries; empty label falls back to the first 8 id characters |
| `GATE_DENY_FILE` | `/data/deny.txt` | names the agent may never ask for: one case-insensitive glob per line, matched against the whole item name; a missing file denies nothing |
| `GATE_POLICY_FILE` | `/data/policy.txt` | what shape a grant may take: `<glob> <once\|clone\|deny>` per line, first match wins, shown on `/ui`; a missing file restricts nothing |
| `GATE_TLS_INSECURE` | `0` | accept self-signed certs on `BW_HOST` (lab only) |

### Gate

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | `3200` | public listener: `/mcp`, `/sse`, `/approve`, `/healthz`, PWA files |
| `GATE_INTERNAL_PORT` | `3201` | internal listener: `/token`, `/ui`, `/push/*`, `/healthz`; `0` merges both into one port |
| `GATE_DB` | `/data/requests.jsonl` | approval ledger (append-only JSONL) |
| `UI_USER` / `UI_PASS` | `owner` / – | console credentials; empty means "not set yet", so `/ui` sends you to `/ui/init` to create them |
| `GATE_SESSION_HOURS` | `12` | lifetime of the signed console session cookie |
| `SETUP_FILE` | `/data/setup.json` | what the wizard collected (0600): vault credentials, console account, reset switches |
| `APPROVE_SECRET` | `change-me-too` | HMAC key for signed approval links (900 s, single use) |
| `PUBLIC_BASE` | `http://localhost:3200` | used to build links and push payloads |
| `ONCE_TTL_SECONDS` | `600` | how long an `approved_once` grant stays redeemable |
| `REQUEST_TTL_SECONDS` | `3600` | how long a pending request lives before `expired` |
| `GATE_TTL_FILE` | `/data/ttl.txt` | per-kind TTL overrides, `<kind> <seconds>` per line: `request` (pending window), `redeem` (approved_once redemption window), `store` (`vault_store` bypass window; `0`/absent keeps writes open), shown on `/ui`; read at startup |
| `GATE_DEBUG` | `0` | expose `/debug/sync` and `/debug/delete` on the internal listener |

### Authentication

| Variable | Default | Meaning |
| --- | --- | --- |
| `GATE_TOKEN` | – | shared bearer secret (`token` mode); `/token` hands it out |
| `OIDC_TOKEN_URL` / `OIDC_INTROSPECT_URL` | – | enable `idp` mode (client_credentials + introspection) |
| `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | – | service client used to mint and verify tokens |
| `AUTH_CACHE_SECONDS` | `60` | how long an introspection verdict is cached per token |
| `GATE_INTERNAL_TOKEN` | – | extra header (`X-Gate-Token`) required on `/token`, if you want it |
| `GATE_LOGIN_PROBE` | `OIDC_ISSUER` host:port | address that must be reachable before a console login is allowed (`host:port`, or a URL) |
| `GATE_LOGIN_REQUIRE_INTERNAL` | `1` | `0`/`false` drops that gate — then a stolen password works from anywhere |

With neither `GATE_TOKEN` nor the IdP pair set, the gate runs in `open` mode and the
reverse proxy owns authentication. `/healthz` reports which mode is active.

### Push (optional)

| Variable | Default | Meaning |
| --- | --- | --- |
| `VAPID_PRIVATE_KEY` | – | base64url 32-byte scalar; `warden-gate --gen-vapid` prints a pair |
| `VAPID_SUBJECT` | `mailto:…` | contact in the VAPID JWT `sub` claim |
| `PUSH_TTL_SECONDS` | `300` | how long the push service may hold an undelivered message |
| `PUSH_SUBS_FILE` | `/data/push_subs.jsonl` | subscription store (append-only, prunes 404/410) |
| `NTFY_URL` | `https://ntfy.sh` | ntfy server base; self-hosted works too |
| `NTFY_TOPIC` | – | ntfy topic name; empty disables the channel |
| `NTFY_TOKEN` | – | optional bearer token for `NTFY_TOKEN_AUTH` topics |
| `NTFY_PUBLIC_URL` | – | public base used for the `ntfy://` deep link and QR; falls back to `NTFY_URL` |
| `GATE_DEVICES_FILE` | `/data/devices.jsonl` | per-device topic ledger (append-only, last line wins) |
| `GATE_DEVICE_PREFIX` | `wg` | topic prefix: `wg-<slug>-<8 hex>` |

## Console and devices

The console is not a SPA: every route renders server-side HTML from a single design
system (`rust/src/console.rs` — tokens, dark/light, 44 px touch targets,
`prefers-reduced-motion`), inlined into the binary. No CDN, no CSS framework, no build
step, and the `/approve` pages still render on a phone that is off the VPN.

| Route | Listener | Purpose |
| --- | --- | --- |
| `/setup` | internal | first-run wizard: probe the vault, pick an auth mode, prove the login, restart |
| `/ui/init` | internal | create the console account on first visit (no `.env` edit, no restart) |
| `/ui` | internal | pending requests with live countdowns, three signed actions, recent decisions, push panel |
| `/ui/devices` | internal | add a phone, show its topic + QR, revoke, rotate, send a test push |
| `/ui/reset` | internal | rotate the console account, or re-run the vault wizard (needs the password **and** the word 重置) |
| `/ui/authorize` | internal | `manual` mode: lend vault credentials until the next restart |
| `/ui/qr?dev=<id>` | internal | SVG QR of the device's `ntfy://` deep link |
| `/approve?mode=ask` | public | the mobile landing page behind a notification |
| `/approve?mode=once\|clone\|deny` | public | signature-checked decision |

Sessions are an HMAC-signed cookie (`APPROVE_SECRET`, `GATE_SESSION_HOURS`); Basic auth
still works for scripts. Logging out clears the cookie — rotate `APPROVE_SECRET` to
invalidate every session at once.

Devices live in an append-only JSONL ledger: every mutation appends a full
record and the last line wins, which keeps rotation and revocation auditable
without a database. Requests remember the device they were addressed to, so
`notify` targets that topic only (`decided_by = ntfy:<name>`), and `settle_notice`
sends the outcome back to the same phone.

## Running it

From the repo root:

```bash
cp .env.example .env      # fill in the Vault section at minimum
docker compose up -d --build
docker compose logs -f
```

If crates.io is slow or filtered where you build, point the builder at a mirror
instead of waiting for the sparse index to time out:

```bash
docker compose build --build-arg CARGO_MIRROR=https://rsproxy.cn/index/
docker compose up -d
```

The argument is empty by default, so normal builds still use crates.io.

The Compose file publishes both listeners on loopback only
(`127.0.0.1:3200`, `127.0.0.1:3201`) and keeps state in the `warden-gate-data` volume.
Behind a reverse proxy that is exactly what you want: the proxy reaches
`127.0.0.1:3200` for `/mcp` and `127.0.0.1:3201` for `/ui` and `/token`, and nothing else
on the host can.

Startup log, in order:

```
prelogin: kdf=0 iterations=600000
login ok
warden-gate public listener on 0.0.0.0:3200 (auth: idp)
warden-gate internal listener on 0.0.0.0:3201 (/token /ui /healthz)
```

`login failed (will retry on first call)` is not fatal — the next tool call retries — but
it means `session: false` until it succeeds.

## State on disk

| File | Content |
| --- | --- |
| `requests.jsonl` | one line per request/decision/redemption: id, term, item id + name, mode, status, timestamps, agent label. **No secrets.** |
| `push_subs.jsonl` | endpoint, `p256dh`, `auth`, user agent, timestamps |
| `devices.jsonl` | one line per device (ntfy topic or Web Push endpoint), last line wins: name, owner, `kind`, `platform`, `revoked`, `last_error`, `sends` |
| `setup.json` | 0600: `bw_email`, `bw_password` (empty in `key` mode), `user_key_b64`, `auth_mode`, `org_id`, `collection_id`, console account, `console_reset`/`vault_reset` switches |

All of them are rewritten atomically (write `.tmp`, then rename) and are safe to back up
while the container runs. `setup.json` keeps a `setup.json.bak-<unix ts>` next to it
before every wizard save or reset.

## Journal of things that cost real time

Kept because they will bite the next person:

- `POST /api/ciphers` with `encryptedFor` set to the org id → 422 `Invalid user cipher`;
  it must be the **calling account uuid**.
- Vaultwarden skips `collectionIds` on create → the item exists but no collection sees
  it; attach with `collections_v2` afterwards.
- API key login still needs the master password: the key replaces 2FA, not the KDF.
- The master-password hash is `PBKDF2(HKDF-Expand(masterKey, "auth", 32), password, 1)`
  on Bitwarden cloud, but Vaultwarden 1.37 still expects the legacy
  `PBKDF2(masterKey, password, 1)`. `login()` therefore tries `auth` first and falls back
  to `master`, logging `login ok (hash scheme: …)`.
- `ureq` is built with `default-features = false`: any `AgentBuilder` without
  `.tls_connector(...)` cannot speak HTTPS, and Web Push to Apple fails with
  `Unknown Scheme: cannot make HTTPS request because no TLS backend is configured`.
- Merging two axum routers that both register `/healthz` panics at startup
  (`Overlapping method route`), and with `panic = "abort"` the container exits 139.
