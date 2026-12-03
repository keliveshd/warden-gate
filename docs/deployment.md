# Deployment

Reference topology: one host running Vaultwarden, `warden-mcp`, `warden-gate` and
a reverse proxy (nginx + njs, Caddy, Traefik — any of them).

## 1. Prerequisites

- Vaultwarden with an organization and one collection for the agent
  (`AgentSecrets` in the reference setup). Note both UUIDs.
- A working `warden-mcp` reachable by container name, already able to list the
  organization's items.
- A reverse proxy with TLS, and — recommended — an identity provider in front of
  `/mcp`.

## 2. Configure

```bash
cp .env.example .env
chmod 600 .env
python3 broker/gen-vapid.py >> .env       # VAPID pair for Web Push
```

Fill in `ORG_ID`, `COLLECTION_ID`, `COLLECTION_LABEL`, `UI_USER`, `UI_PASS`,
`APPROVE_SECRET`, `PUBLIC_BASE`, and `EDGE_NETWORK` (the docker network shared
with `warden-mcp`).

`PUBLIC_BASE` must be the externally reachable origin — it is what the notification
links point at.

## 3. Run

```bash
docker compose up -d --build
docker compose --profile notify up -d     # optional ntfy
curl -s localhost:3200/healthz | jq
```

```json
{ "status": "ok", "org": "…", "collection": "…",
  "push": { "vapid": true, "subs": 0 }, "ntfy": false }
```

## 4. Reverse proxy

See [`deploy/nginx/warden-gate.conf.snippet`](../deploy/nginx/warden-gate.conf.snippet).

Key routing rules:

| Path | Exposure | Protection |
|---|---|---|
| `/mcp` | internet | IdP token (auth_request / forwardAuth) |
| `/ui`, `/push/*`, `/healthz` | LAN / VPN only | `allow`/`deny` + Basic auth |
| `/approve` | internet | HMAC signature, rate-limited |
| `/sw.js`, `/manifest.webmanifest`, `/icon.svg` | internet | none (static) |

If your IdP can validate tokens at a sub-request endpoint, use `auth_request`
(nginx) or `forwardAuth` (Traefik). With nginx + njs the reference implementation
calls the introspection endpoint and returns `204`/`401`.

## 5. Install the PWA and enable push

1. Open `https://<PUBLIC_BASE>/ui` on the phone (Safari on iOS).
2. *Share → Add to Home Screen*.
3. Launch from the home-screen icon (iOS only allows push from an installed PWA).
4. Tap **Enable notifications**, accept the permission, then **Send test**.

Desktop (Edge/Chrome): install from the address bar, then the same two buttons.

## 6. Verify end to end

```bash
./scripts/e2e.sh            # needs curl + jq and a broker URL
BROKER=https://broker.example.com TOKEN=… ./scripts/push-e2e.sh
```

The e2e script walks: search → miss → request → signed approve → redeem → clone,
asserting the state transitions.

## 7. Operations

| Task | Command |
|---|---|
| Restart after editing `app.py` | `docker restart warden-gate` |
| Rebuild after dependency change | `docker compose up -d --build warden-gate` |
| Rotate approval links | change `APPROVE_SECRET`, restart |
| Rotate push keys | regenerate VAPID, restart, re-subscribe every device |
| Inspect state | `docker exec warden-gate python -c "import sqlite3;…"` or `/ui` history |
| Prune old rows | `DELETE FROM requests WHERE created_at < strftime('%s','now') - 30*86400;` |

Back up the `warden-gate-data` volume if the audit trail matters. It holds request
metadata only.

## 8. Upgrades

Pin the image tag you deploy (`warden-gate:0.1.0`) and read
[CHANGELOG.md](../CHANGELOG.md) before moving. The SQLite schema is created with
`CREATE TABLE IF NOT EXISTS`; a migration is only needed when a column changes.

## 9. Uninstall

```bash
docker compose down -v      # removes the state volume
```

Then delete the nginx vhost, revoke the IdP client, and (if you cloned items for
testing) remove the test entries from the collection.
