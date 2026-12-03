# Deployment

Reference topology: one host running Vaultwarden and `warden-gate`, plus a
reverse proxy (nginx + njs, Caddy, Traefik — any of them) that owns TLS and the
caller authentication.

## 1. Prerequisites

- Vaultwarden with an organization and one collection for agents
  (`AgentSecrets` in the reference setup) — note both UUIDs.
- The owner account's **personal API key** (Web vault → Settings → Security →
  Keys → API key): `BW_CLIENTID=user.<uuid>`, `BW_CLIENTSECRET=<64 chars>`.
- Docker (or a Rust toolchain if you run the binary directly).

## 2. Configure

```bash
cp .env.example .env
chmod 600 .env
```

Fill in `BW_HOST`, `BW_EMAIL`, `BW_PASSWORD`, `BW_CLIENTID`, `BW_CLIENTSECRET`,
`ORG_ID`, `COLLECTION_ID`, `UI_USER`, `UI_PASS`, `APPROVE_SECRET`, `PUBLIC_BASE`.

Optional but recommended: `GATE_INTERNAL_PORT=3201` plus the four `RAUTHY_*`
values. With both set the gate checks bearer tokens itself and mints them on the
internal listener; without them it stays in `edge` mode (the proxy authenticates).

`PUBLIC_BASE` must be the externally reachable origin — the approval links are
built from it. `APPROVE_SECRET` and `UI_PASS` should differ and both should be
random (`openssl rand -hex 24`).

## 3. Run

```bash
docker compose up -d --build
docker compose logs -f --tail=50
curl -s localhost:3200/healthz
```

```json
{ "status": "ok", "session": true,
  "collection": "AgentSecrets",
  "collection_id": "…", "upstream": "http://10.0.0.10:21080",
  "listeners": { "public": 3200, "internal": 3201 },
  "auth": { "mode": "bearer", "token_url": "…", "introspect_url": "…",
            "service_token": { "expires_in": 71320 } } }
```

`session: true` means the API-key login succeeded and the org key is unwrapped.
If it stays `false`, check the logs: `prelogin: kdf=0 iterations=600000` then
`login ok` should appear at startup.

## 4. Expose it safely

The gate has two listeners:

| Listener | Routes | Who may reach it |
|---|---|---|
| `PORT` = 3200 | `/mcp`, `/sse`, `/approve`, `/healthz` | the internet (via the proxy) |
| `GATE_INTERNAL_PORT` = 3201 | `/token`, `/ui`, `/healthz`, `/approve`, `/debug/*` | LAN/VPN only |

`/token` and `/ui` **do not exist** on 3200 — asking for them there is a plain
404 — so a mis-scoped proxy cannot accidentally publish them.

### Option A — the gate authenticates (recommended)

Set `RAUTHY_TOKEN_URL`, `RAUTHY_INTROSPECT_URL`, `RAUTHY_CLIENT_ID`,
`RAUTHY_CLIENT_SECRET`. The proxy only has to route and rate-limit:

```nginx
server {
    listen 443 ssl;
    server_name gate.example.com;

    resolver 127.0.0.11 valid=10s ipv6=off;
    set $gate_public    http://warden-gate:3200;
    set $gate_internal  http://warden-gate:3201;

    # Token minting: LAN/VPN only, never the internet.
    location = /token {
        allow 127.0.0.1; allow 10.0.0.0/8; allow 172.16.0.0/12;
        allow 100.64.0.0/10; allow fd00::/8;
        deny all;
        proxy_pass $gate_internal/token$is_args$args;
    }

    location /ui {
        allow 127.0.0.1; allow 10.0.0.0/8; allow 172.16.0.0/12;
        allow 100.64.0.0/10; allow fd00::/8;
        deny all;
        proxy_pass $gate_internal;
    }

    location = /approve { proxy_pass $gate_public; }

    location /mcp {
        proxy_pass $gate_public;   # the gate introspects the bearer token
        proxy_buffering off;
        proxy_read_timeout 300s;
    }
}
```

Keep the inbound `Authorization` header: the gate needs it. Clients fetch a
token from `https://…/token` (or from the LAN container network) and send
`Authorization: Bearer <token>` to `/mcp`.

### Option B — the edge authenticates

Without the `RAUTHY_*` values the gate answers `auth.mode = "edge"` in
`/healthz` and accepts every request that reaches it. Then the proxy must do the
work (`auth_request` against your IdP), and you should strip the `Authorization`
header before proxying — the gate does not consume it.

Leave `proxy_buffering off` in either option so streamed MCP frames are not held.

## 5. First run checklist

1. `curl -s localhost:3200/healthz` → `session: true`.
2. Create a throwaway login in the collection with `vault_store`, read it back
   with `vault_search` + `vault_get`, then delete it in the web vault.
3. Trigger a personal-vault request, open `/ui` with `UI_USER`/`UI_PASS`, approve
   **use once**, then `vault_redeem` and confirm the second redeem is refused.
4. Approve **clone** for another item and confirm `vault_search` now finds it.
5. Tail the ledger: `tail -f data/requests.jsonl` — ids and names only, no secrets.

## Upgrade / rollback

- Upgrade: `git pull && docker compose up -d --build`.
- Rollback: `docker compose down && git checkout <tag> && docker compose up -d --build`;
  the ledger volume is forward-compatible (one JSON object per line).
- Reset the ledger: stop the container, truncate `requests.jsonl`, start again.

## Running without Docker

```bash
cd rust && cargo build --release
./target/release/warden-gate    # reads the same environment variables
```

The binary needs no runtime files and stores the ledger at `GATE_DB`.

## Approval push

```bash
docker compose run --rm warden-gate /usr/local/bin/warden-gate --gen-vapid
# or, locally: cargo run -- --gen-vapid
```

Paste both lines into `.env`, then `docker compose up -d`. Open
`https://<your-host>/ui`, sign in, install the console as a PWA (iOS requires
the installed app for Web Push), and press **Enable push**. `/push/test`
sends a dummy notification so you can verify permissions without waiting for a
real request.

Subscriptions are stored in `PUSH_SUBS_FILE` (default `/data/push_subs.jsonl`)
next to the request ledger. Deleting that file only unsubscribes devices; it
does not touch pending requests.

`GET /push/vapid` serves the public key, which is why the console never embeds
it. If `VAPID_PRIVATE_KEY` is missing the endpoints answer `501` and the console
shows "push not configured" — everything else keeps working.

## Auth modes at a glance

| Mode | Required variables | Use when |
| --- | --- | --- |
| `token` | `GATE_TOKEN` | one credential, no IdP, clients fetch it from the internal `/token` |
| `idp` | `RAUTHY_TOKEN_URL`, `RAUTHY_INTROSPECT_URL`, `RAUTHY_CLIENT_ID`, `RAUTHY_CLIENT_SECRET` | you already run Rauthy/Keycloak and want per-client revocation |
| `open` | none | the reverse proxy already authenticates (mTLS, OIDC proxy, VPN only) |

`/healthz` echoes the active mode, and `/token` only exists on the internal
listener — the public port answers `404` for it in every mode.
