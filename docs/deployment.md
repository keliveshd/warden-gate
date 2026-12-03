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
  "collection_id": "…", "upstream": "http://10.0.0.10:21080" }
```

`session: true` means the API-key login succeeded and the org key is unwrapped.
If it stays `false`, check the logs: `prelogin: kdf=0 iterations=600000` then
`login ok` should appear at startup.

## 4. Put authentication in front of `/mcp`

The gate assumes the edge authenticates callers. The annotated reference lives in
`deploy/nginx/warden-gate.conf.example`; the essentials:

```nginx
server {
    listen 443 ssl;
    server_name gate.example.com;

    set $gate http://warden-gate:3200;
    resolver 127.0.0.11 valid=10s ipv6=off;

    location = /healthz { allow 10.0.0.0/8; deny all; proxy_pass $gate; }
    location /ui       { allow 10.0.0.0/8; deny all; proxy_pass $gate; }
    location = /approve{ proxy_pass $gate; }
    location /mcp {
        auth_request /_idp;          # your bearer/JWT/cookie check
        proxy_pass $gate;
        proxy_set_header Authorization "";
        proxy_buffering off;
        proxy_read_timeout 300s;
    }
}
```

Two things matter: strip the inbound `Authorization` header before proxying (the
gate does not consume it), and leave `proxy_buffering off` so streamed MCP frames
are not held.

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
