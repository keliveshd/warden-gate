# The Rust server (v0.3)

`rust/` is a self-contained reimplementation of the gate: a single static-ish
binary that talks to the Vaultwarden/Bitwarden HTTP API directly, decrypts the
collection **server-side**, and never shells out to the official `bw` CLI.

It replaces the old two-container setup (`vault-broker` + upstream
`warden-mcp`); the Python implementation is kept in `legacy/python-broker/` as
the reference for the approval semantics.

## Why

- one container, one process, no `node`, no `bw`, no patched npm dependency;
- the collection key is unwrapped once at login and kept in memory;
- the approval state machine lives next to the crypto, so "approved once" can
  hand back a decrypted secret without a second network hop;
- ~1.4 kLOC of audited Rust instead of a 1.1 kLOC Python file plus a 3rd-party
  MCP server we do not control.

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

`encryptedFor` must be the **account uuid** of the caller (Vaultwarden rejects
anything else with `Invalid user cipher`); the server caches it from `sync`.

Vaultwarden ignores `collectionIds` when creating an org cipher, so the
membership is attached right after creation with `collections_v2`.

## Tools

| Tool | Purpose |
| --- | --- |
| `vault_search` | list what the agent may see (the configured collection only) |
| `vault_get` | item from the collection, or file an approval request |
| `vault_request` | ask the owner to share one personal-login into the collection |
| `vault_request_status` | poll a request |
| `vault_redeem` | collect the secret of an approved one-shot request |
| `vault_store` | write a new login into the collection |

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `BW_HOST` | `http://vaultwarden:80` | Vaultwarden base URL |
| `BW_EMAIL` | – | account e-mail |
| `BW_PASSWORD` | – | master password (only used locally, for key derivation) |
| `BW_CLIENTID` / `BW_CLIENTSECRET` | – | personal API key (`user.<uuid>` + secret) |
| `ORG_ID` / `COLLECTION_ID` | – | the single collection this gate exposes |
| `COLLECTION_LABEL` | `AgentSecrets` | human label for the collection |
| `GATE_DB` | `/data/requests.jsonl` | approval ledger (append-only JSONL) |
| `UI_USER` / `UI_PASS` | `owner` / `change-me` | Basic auth for `/ui` |
| `APPROVE_SECRET` | `change-me-too` | HMAC key for signed approval links |
| `PUBLIC_BASE` | `http://localhost:3200` | used to build those links |
| `ONCE_TTL_SECONDS` | `600` | how long "use once" stays redeemable |
| `REQUEST_TTL_SECONDS` | `3600` | how long a pending request lives |
| `PORT` | `3200` | listen port |
| `GATE_TLS_INSECURE` | `0` | accept self-signed upstream certs |
| `GATE_DEBUG` | `0` | expose `/debug/sync` and `/debug/delete` (LAN only) |

## Running it

```bash
docker compose -f deploy/nas/compose.yaml up -d --build
docker compose -f deploy/nas/compose.yaml logs -f
```

The container listens on `:3200` inside the edge network and publishes no host
port; the reverse proxy is expected to put the auth in front of `/mcp`.
