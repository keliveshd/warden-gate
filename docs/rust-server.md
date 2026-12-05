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
| Item fields | `EncString` type 2 (`iv|ct|mac`, AES-256-CBC + HMAC-SHA256), legacy type 0 |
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
| `BW_EMAIL` | – | account e-mail (required) |
| `BW_PASSWORD` | – | master password, used locally for key derivation (required) |
| `BW_CLIENTID` / `BW_CLIENTSECRET` | – | personal API key (`user.<uuid>` + secret) |
| `ORG_ID` / `COLLECTION_ID` | – | the single collection this gate exposes (required) |
| `COLLECTION_LABEL` | `AgentSecrets` | human label, echoed by `vault_search` and `/healthz` |
| `GATE_TLS_INSECURE` | `0` | accept self-signed certs on `BW_HOST` (lab only) |

### Gate

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | `3200` | public listener: `/mcp`, `/sse`, `/approve`, `/healthz`, PWA files |
| `GATE_INTERNAL_PORT` | `3201` | internal listener: `/token`, `/ui`, `/push/*`, `/healthz`; `0` merges both into one port |
| `GATE_DB` | `/data/requests.jsonl` | approval ledger (append-only JSONL) |
| `UI_USER` / `UI_PASS` | `owner` / `change-me` | Basic auth for `/ui` |
| `APPROVE_SECRET` | `change-me-too` | HMAC key for signed approval links (900 s, single use) |
| `PUBLIC_BASE` | `http://localhost:3200` | used to build links and push payloads |
| `ONCE_TTL_SECONDS` | `600` | how long an `approved_once` grant stays redeemable |
| `REQUEST_TTL_SECONDS` | `3600` | how long a pending request lives before `expired` |
| `GATE_DEBUG` | `0` | expose `/debug/sync` and `/debug/delete` on the internal listener |

### Authentication

| Variable | Default | Meaning |
| --- | --- | --- |
| `GATE_TOKEN` | – | shared bearer secret (`token` mode); `/token` hands it out |
| `RAUTHY_TOKEN_URL` / `RAUTHY_INTROSPECT_URL` | – | enable `idp` mode (client_credentials + introspection) |
| `RAUTHY_CLIENT_ID` / `RAUTHY_CLIENT_SECRET` | – | service client used to mint and verify tokens |
| `AUTH_CACHE_SECONDS` | `60` | how long an introspection verdict is cached per token |
| `GATE_INTERNAL_TOKEN` | – | extra header (`X-Gate-Token`) required on `/token`, if you want it |

With neither `GATE_TOKEN` nor the Rauthy pair set, the gate runs in `open` mode and the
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

The console is not a SPA: three routes render server-side HTML, styled by a
vendored Pico.css and React-free interactivity from Alpine.js. Both files are
`include_str!`-ed into the binary and served from `/assets/*`, so the gate has no
CDN dependency and the pages still render on a phone that is off the VPN.

| Route | Listener | Purpose |
| --- | --- | --- |
| `/ui` | internal | pending requests, three signed actions, recent decisions |
| `/ui/devices` | internal | add a phone, show its topic + QR, revoke, rotate |
| `/ui/qr?dev=<id>` | internal | SVG QR of the device's `ntfy://` deep link |
| `/approve?mode=ask` | public | the mobile landing page behind a notification |
| `/approve?mode=once|clone|deny` | public | signature-checked decision |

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

Both are rewritten atomically (write `.tmp`, then rename) and are safe to back up while
the container runs.

## Journal of things that cost real time

Kept because they will bite the next person:

- `POST /api/ciphers` with `encryptedFor` set to the org id → 422 `Invalid user cipher`;
  it must be the **calling account uuid**.
- Vaultwarden skips `collectionIds` on create → the item exists but no collection sees
  it; attach with `collections_v2` afterwards.
- API key login still needs the master password: the key replaces 2FA, not the KDF.
- Merging two axum routers that both register `/healthz` panics at startup
  (`Overlapping method route`), and with `panic = "abort"` the container exits 139.
