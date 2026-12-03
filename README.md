# warden-gate

**English** | [简体中文](README.zh-CN.md)

**A human-in-the-loop approval gateway for AI agents that need passwords.**

`warden-gate` is a small MCP server that sits in front of
[warden-mcp](https://github.com/icoretech/warden-mcp) and a
[Vaultwarden](https://github.com/dani-garcia/vaultwarden)/Bitwarden vault.

Agents never see the whole vault. They see **one organization collection**. When
an agent asks for an item that only exists in the owner's personal vault, the
broker does not hand it over — it files an **approval request** and pings the
owner on their phone. The owner picks one of:

- **use once** — a short-lived, single-use grant (default 10 min) that the agent
  redeems exactly one time;
- **clone into the collection** — the item is copied into the shared collection,
  after which the agent finds it automatically and never asks again;
- **deny**.

Requests are delivered through **Web Push** to an installable PWA (iPhone and
desktop) with a **self-hosted ntfy** fallback, and every approve/deny action is a
short-lived **HMAC-signed link** — no login state ever travels in a notification.

```
         ┌────────────┐   MCP    ┌──────────────┐  MCP   ┌──────────────┐
 agent ──►      │ warden-gate │ ──────► │  warden-mcp  │ ─────►│ Vaultwarden  │
         │  (this repo) │         │  (upstream)  │        │   (bw API)   │
         └──────┬───────┘         └──────────────┘        └──────────────┘
                │  approval request
                ├──────────────► Web Push (PWA)  ── owner taps a button
                └──────────────► ntfy topic      ── owner taps a button
                                       │
                              signed /approve link ──► broker decides
```

## Why not just expose the vault MCP directly?

Because "give the agent my password manager" is not an acceptable blast radius.
The official Bitwarden MCP server is stdio-only and explicitly documented as
never to be exposed on a network; a general-purpose vault MCP exposes search,
create, move and delete over the entire account. `warden-gate` narrows that to:

- **one collection** as the agent's visible universe (`vault_search`, `vault_get`);
- **no silent access** to anything else — personal items require an owner decision;
- **no delete primitives** — the MCP surface is six tools, none of which destroy data;
- **auditable grants** — every request, decision and redemption is a row in SQLite.

## Features

- MCP over Streamable HTTP (stateless JSON), works with any MCP client that can
  send a bearer token.
- Six tools: `vault_search`, `vault_get`, `vault_request`, `vault_request_status`,
  `vault_redeem`, `vault_store`.
- One-time grants and clone-into-collection grants, with a state machine that
  refuses replays.
- Web Push (VAPID) to an installable PWA, plus ntfy as a second channel.
- Signed approval links: `HMAC_SHA256(APPROVE_SECRET, "rid|mode|exp")`, single use,
  refused after the first decision (HTTP 409).
- Zero external services at runtime: SQLite for state, plain HTTP to the upstream
  MCP, VAPID keys you generate yourself.
- Ships with a Dockerfile, a compose file, an nginx snippet and smoke tests.

## Quick start

```bash
git clone https://github.com/keliveshd/warden-gate.git
cd warden-gate
cp .env.example .env          # fill in ORG_ID / COLLECTION_ID / UI_PASS ...
python3 broker/gen-vapid.py >> .env
docker compose up -d --build
curl -s localhost:3200/healthz
```

You also need a running `warden-mcp` instance that the broker can reach
(`UPSTREAM_URL`, default `http://warden-mcp:3005/sse`), and an nginx (or any
reverse proxy) that terminates TLS and gates `/mcp` behind your identity
provider. See [docs/deployment.md](docs/deployment.md).

Minimal `.env`:

```ini
ORG_ID=00000000-0000-0000-0000-000000000000
COLLECTION_ID=00000000-0000-0000-0000-000000000000
UPSTREAM_URL=http://warden-mcp:3005/sse
UI_USER=owner
UI_PASS=change-me
PUBLIC_BASE=https://broker.example.com
APPROVE_SECRET=change-me-too
```

## The approval flow

1. Agent calls `vault_get { "term": "prod-db" }`.
2. Item found in the collection → returned immediately.
3. Not found, but present in the personal vault → the broker creates a request
   and returns `{ "status": "pending", "request_id": "…" }`, after pushing a
   notification.
4. Owner taps **use once** or **clone**, or opens `/ui` on the LAN.
5. Agent polls `vault_request_status` and, once `approved_once`, calls
   `vault_redeem` exactly once.

Grant states: `pending → approved_once → used` / `approved_clone` / `denied` /
`expired` / `clone_failed`. Grants are bound to the request id, not the term, so
a renamed item cannot inherit an old approval.

## Tools

| Tool | Purpose |
|---|---|
| `vault_search` | Search only the configured collection. Returns names, never secrets. |
| `vault_get` | Fetch an item by term. Collection hits return credentials; personal hits open a request. |
| `vault_request` | Explicitly file an approval request for a term. |
| `vault_request_status` | Poll a request (`pending`/`approved_once`/`used`/`denied`/…). |
| `vault_redeem` | Exchange an `approved_once` grant for credentials. Single use. |
| `vault_store` | Create an item directly in the collection (write path). |

Full request/response shapes: [docs/api.md](docs/api.md).

## Notifications

`/ui` is an installable PWA. On iPhone: open it in Safari, **Add to Home Screen**,
then tap *Enable notifications* from the home-screen icon (iOS 16.4+). On
desktop: install it from the address bar in Edge/Chrome.

Optional second channel: `docker compose --profile notify up -d` starts a
self-hosted ntfy; subscribe your phone to `NTFY_TOPIC`. Non-ASCII notification
titles are not supported by ntfy's HTTP headers, so titles are fixed English and
the item name travels in the body.

## Languages

Every user-facing string lives in [`broker/i18n.py`](broker/i18n.py); `app.py`
holds none. Two locales ship, `zh` (default) and `en`, selected with
`BROKER_LANG`. Agent-facing payloads — tool names, JSON keys, statuses — stay
English in both, because they are the machine contract.

Adding a locale is one dictionary in that file; missing keys fall back to
English, and `tests/test_i18n.py` fails if the tables drift apart, if a
placeholder is dropped from a translation, or if copy leaks back into `app.py`.

## Security posture

See [docs/security-model.md](docs/security-model.md) for the full threat model.
Short version:

- the broker assumes the network edge authenticates MCP callers (bearer token,
  mTLS, VPN — your call) and enforces collection scoping itself;
- `/ui` and `/push/*` must stay on a trusted network;
- `/approve` is intentionally reachable from the internet because the signature
  *is* the credential — 10-minute expiry, single use, replay returns 409;
- the SQLite database stores request metadata only — never plaintext secrets;
- rotating `APPROVE_SECRET` invalidates every outstanding approval link.

## Status

Pre-1.0. The MCP surface and the grant state machine are stable enough to run at
home; APIs may still change between minor versions. See
[CHANGELOG.md](CHANGELOG.md) and [docs/roadmap.md](docs/roadmap.md).

## License

MIT — see [LICENSE](LICENSE).
