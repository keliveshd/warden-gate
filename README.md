# warden-gate

**English** | [简体中文](README.zh-CN.md)

[![ci](https://github.com/keliveshd/warden-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/keliveshd/warden-gate/actions/workflows/ci.yml)

**A human-in-the-loop approval gateway for AI agents that need passwords.**

`warden-gate` is one Rust binary — one container, no `bw` CLI, no Node, no upstream
MCP server — that sits in front of a [Vaultwarden](https://github.com/dani-garcia/vaultwarden)
(or Bitwarden) vault and speaks the Bitwarden HTTP API directly.

Agents never see the vault. They see **one organization collection**. When an agent
asks for something that only exists in your personal vault, the gate does not hand
it over — it files an **approval request**, and you decide:

- **use once** — a single-use grant (10 min by default) the agent redeems exactly once;
- **clone into the collection** — the login is copied in, and every later call hits it
  automatically, no more asking;
- **deny**.

Decisions travel as **HMAC-signed links** (`/approve?id=…&mode=…&exp=…&sig=…`), so no
login state ever rides along in a notification.

```
        ┌───────────┐   MCP/JSON   ┌──────────────────────┐   HTTPS   ┌──────────────┐
agent ─►│ warden-gate│ ───────────► │ Rust: crypto + client │ ────────► │  Vaultwarden │
        │            │              │  (this repo, 1 proc)  │           │  (bw API)    │
        └─────┬──────┘              └──────────────────────┘           └──────────────┘
              │ approval request
              ├────────► Web Push / signed /approve link / /ui console
              └────────► one-shot grant → vault_redeem
```

## Why gate the vault at all?

Because "give the agent my password manager" is not an acceptable blast radius. The
official Bitwarden MCP server is stdio-only and documented as never to be exposed on
a network; a general-purpose vault MCP exposes search, create, move and delete across
the whole account. This gate narrows that to:

- **one collection** as the agent's visible universe;
- **no silent access** to anything else — personal items need your decision;
- **six tools, no delete primitives** — destroying data stays a human job in the web vault;
- **an append-only ledger** — every request, decision and redemption is one JSON line.

---

## What it looks like

| Console `/ui` — what is waiting for you | Devices `/ui/devices` — one topic per phone | The link in the notification |
| --- | --- | --- |
| ![Console](docs/images/console.png) | ![Devices](docs/images/devices.png) | ![Approval page on a phone](docs/images/approve.png) |

Every screenshot is synthetic: hostnames are `*.example.com`, and the item names, agents
and devices are invented. Notice the last column of the console — each decided request
records *where* the answer came from (`ntfy:Pixel 9`, `web`), which is the audit trail you
get without standing up an IdP.

The right-most image is the point of the signed link: it renders on a phone that has no
VPN, no session and no console cookie — the URL carries its own proof, expires in 15
minutes and burns after one decision.

## Quick start (10 minutes)

### 0. Prerequisites

| You need | Where it comes from |
| --- | --- |
| A Vaultwarden/Bitwarden instance reachable over HTTP(S) | e.g. `http://10.0.0.10:21080` on the same host |
| An **organization** with one **collection** | Web vault → Organizations. Grab both UUIDs from the URL |
| Your account's **personal API key** | Web vault → Settings → Security → Keys → API key (`client_id` + `secret`) |
| Your **master password** | Used once at startup to derive the key. It never leaves the process |

The account must be an organization member with access to that collection — the gate
logs in as *you*, then filters down to that one collection.

### 1. Configure

```bash
git clone https://github.com/keliveshd/warden-gate.git
cd warden-gate
cp .env.example .env
```

Fill in the six values that matter first:

```ini
BW_HOST=http://10.0.0.10:21080          # your Vaultwarden, as seen from the container
BW_EMAIL=you@example.com
BW_PASSWORD=<master password>
BW_CLIENTID=user.<uuid>                 # from the API key page
BW_CLIENTSECRET=<api key secret>
ORG_ID=<organization uuid>
COLLECTION_ID=<collection uuid>
UI_PASS=<a password for the console>
APPROVE_SECRET=<openssl rand -base64 32>
PUBLIC_BASE=https://gate.example.com    # used in push payloads and links
```

Everything else is optional and documented inline in [`.env.example`](.env.example);
the full variable reference is in [`docs/rust-server.md`](docs/rust-server.md).

### 2. Run

```bash
docker compose up -d --build
curl -s localhost:3200/healthz | jq
```

```json
{
  "status": "ok",
  "upstream": "http://10.0.0.10:21080",
  "collection": "AgentSecrets",
  "collection_id": "0000…",
  "session": true,
  "pending": 0,
  "requests": 0,
  "listeners": { "public": 3200, "internal": 3201 },
  "auth": { "mode": "open", "note": "no bearer enforcement: the edge owns auth" },
  "push": { "enabled": false, "subs": 0 },
  "ntfy": { "enabled": false, "topic": "" }
}
```

`session: true` means the login worked and the collection key is unwrapped. If it is
`false`, check the logs — `login failed (will retry on first call)` in there names the
reason (wrong password, 2FA still on, API key not enabled).

### 3. Point an agent at it

The MCP endpoint is **stateless JSON-RPC over HTTP POST** at `/mcp` (`/sse` is an
alias, same handler). No session id, no SSE stream to keep alive.

**Claude Code**

```bash
claude mcp add --transport http warden-gate https://gate.example.com/mcp \
  --header "Authorization: Bearer <token>"
```

**DSH / generic JSON-configured clients** (the exact key names are the client's, not
ours — this is the common shape):

```json
{
  "mcpServers": {
    "warden-gate": {
      "type": "http",
      "url": "https://gate.example.com/mcp",
      "headers": { "Authorization": "Bearer <token>" }
    }
  }
}
```

**Cherry Studio**: Settings → MCP Servers → Add → Type `streamableHttp`, URL as above,
add the same `Authorization` header.

**Raw check** (no auth configured yet):

```bash
curl -s localhost:3200/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | jq '.result.tools[].name'
```

Where the `<token>` comes from depends on the auth mode — see
[Choosing an auth mode](#choosing-an-auth-mode). In short: `idp`/`token` modes both
serve one from the **internal** listener's `GET /token`, which is why a client only
needs network access to the LAN side, never the IdP's client secret.

---

## A full round trip

The agent asks for something that is not in the collection yet.

```jsonc
// → tools/call vault_get {"term": "staging-db", "reason": "run the migration"}
{
  "status": "pending",
  "request_id": "6b1f0c1e9a2d4f37",
  "expires_at": 1770000000,
  "candidates": 2,
  "message": "approval requested; poll vault_request_status"
}
```

Your phone buzzes (if push is on). Tapping it opens `/approve?id=…&mode=ask`, which
shows the item and three buttons — **用一次（10 分钟）**, **克隆进集合**, **拒绝** (the
console copy is Chinese-only for now). Each button is a freshly signed link; nothing is
reused.

```jsonc
// → tools/call vault_request_status {"request_id": "6b1f0c1e9a2d4f37"}
{ "request_id": "6b1f0c1e9a2d4f37", "status": "approved_once", "expires_at": 1770000600 }

// → tools/call vault_redeem {"request_id": "6b1f0c1e9a2d4f37"}
{ "status": "used", "item": { "id": "…", "name": "staging-db", "username": "ops", "password": "…" } }
```

Redeem once — the grant is burned, a second call answers
`{"status": "used", "message": "not redeemable in this state"}`. If you chose **clone**
instead, `vault_search` finds the item in the collection from then on and `vault_get`
returns it directly with `"source": "collection"` — no approval involved.

## Tools

| Tool | Parameters | Returns |
| --- | --- | --- |
| `vault_search` | `query?` (substring, omit for all) | `{collection, count, results[{id,name,username}]}` — never secrets |
| `vault_get` | `term` (name or substring), `reason?` | hit → `{source:"collection", item{…,password}}`; miss → `{status:"pending", request_id, candidates}`; nothing anywhere → `{status:"not_found"}` |
| `vault_request` | `term`, `reason?` | files a request without trying the collection first → `{status:"pending", request_id}` |
| `vault_request_status` | `request_id` | `{request_id, status, expires_at}` |
| `vault_redeem` | `request_id` | `approved_once` → `{status:"used", item{…}}`; `approved_clone` → `{status:"cloned"}` |
| `vault_store` | `name`, `password`, `username?`, `uri?`, `notes?` | `{status:"stored", id}` |

`status` is one of `pending`, `approved_once`, `approved_clone`, `used`, `cloned`,
`denied`, `expired`. There is no `delete` and no `move` — by design.

Notes that save time:

- `vault_get` with `reveal` semantics does not exist: a collection hit always returns
  the password, a personal hit never does until you approve.
- Ambiguous `term` is fine; the gate takes the first match inside the collection, and
  for personal items it stores the picked item id in the request, so what you approve
  is what gets redeemed.

## Approving: console, push, or link

**Console** — `http://<host>:3201/ui` (internal listener only), Basic auth with
`UI_USER`/`UI_PASS`. Pending requests, the candidate items, the agent's reason, and a
history table. Three buttons per request, same signed links the notifications use.

**Push** — one command, then one tap:

```bash
docker compose exec warden-gate warden-gate --gen-vapid
# put VAPID_PRIVATE_KEY + VAPID_SUBJECT in .env, restart
```

Open `/ui` over the LAN and install it as a PWA (iOS: Share → Add to Home Screen —
Web Push only works from an installed app), then press **Enable push**. From then on
every pending request produces `{title, body, request_id, url}` on all subscriptions.
Dead subscriptions (404/410) are dropped automatically; a failed push never blocks the
request — it still sits in `/ui`.

Encryption is implemented in-tree (RFC 8291 `aes128gcm` + ES256 VAPID), so the image
carries no OpenSSL bindings and the push service only ever sees ciphertext.

**ntfy** — the channel that works with **no VPN at all**. The gate publishes to an ntfy
topic; your phone's ntfy app receives it over cellular, and tapping opens the signed
link. Nothing inbound has to be reachable and no account is involved:

```bash
NTFY_URL=https://ntfy.sh          # or your own ntfy server
NTFY_TOPIC=warden-gate-<random>   # treat this as the credential
NTFY_TOKEN=                       # only for token-protected topics
```

Notifications carry the item name **and the agent's reason** (`mcp wants prod-db — 迁移前的
一致性校验`), plus three buttons (Use once / Clone / Deny) that are plain signed URLs — the
same `/approve` links as everything else, so a tapped button is a decision, not a login.
The reason is flattened to one line and cut at 60 characters (push) / 90 (ntfy), and the
same text is repeated on the phone's approval page, so you never have to approve blind.

**Signed link** — anything that can carry a URL works: a chat message, an ntfy topic,
a webhook. The link is valid for 15 minutes and dies after one use; a bad signature is
`403`, a replay is `409`.

> Reaching the gate from outside: `/approve` and the PWA files are already internet
> reachable on the public listener (the signature is the credential). If your phone is
> often off the VPN, publish them and let the **ntfy** channel do the waking — that path
> needs neither Netbird nor an open console.

### Binding a phone (one topic per device)

Open `/ui/devices` on the internal listener, give the phone a name and an
optional owner, and you get a topic plus a QR code. The QR encodes an
`ntfy://<host>/<topic>` deep link, so the ntfy app subscribes in one tap; the
same topic can be typed by hand.

Each request carries the device id it was sent to, so notifications go to that
phone only and `/ui` shows where the decision came from
(`decided_by = ntfy:<name>`). `Revoke` stops delivery for one device at once,
`rotate` issues a new topic and makes the old links useless, and deleting
`NTFY_TOPIC` disables the channel for everybody.

The console is Pico.css + Alpine.js, served from the binary under `/assets/*`:
no CDN, no build step, no JavaScript framework to maintain, and it still renders
on a phone that is off the VPN (the `/approve` pages are public and signed).

## Choosing an auth mode

The gate decides by what you configure, and `/healthz` reports the result:

| Mode | Trigger | Who authenticates `/mcp` |
| --- | --- | --- |
| `idp` | `OIDC_ISSUER` set (endpoints auto-discovered), or the two `OIDC_*` URLs pinned | the IdP, by introspection — verdict cached `AUTH_CACHE_SECONDS` (60 s), unknown token 401, IdP down 503 (fail-closed) |
| `token` | `GATE_TOKEN` set, no IdP | the gate, comparing the bearer token to the shared secret |
| `open` | neither | your reverse proxy — the gate trusts whoever reaches it |

In `idp` mode the gate also mints and caches a service token, refreshing once **80 %**
of the lifetime has elapsed, so a caller never gets a token that dies mid-request.
`GET /token?refresh=1` forces a new one.

**Any OIDC provider works.** With `OIDC_ISSUER` set, the gate reads
`<issuer>/.well-known/openid-configuration` and takes the token and introspection
endpoints from it, so Keycloak, Authentik, Zitadel, Kanidm, Auth0, Entra or Rauthy all
configure the same way: a confidential client with the client-credentials grant. Nothing
in the gate knows a provider by name. If discovery fails, `auth.mode` reports `broken`
and `/mcp` answers 503 instead of dropping to no auth.

**Two-container homelab, no OIDC provider:** set one long random `GATE_TOKEN`, hand the
same value to every agent, and let them boot from `GET /token`. Same client flow, one
environment variable.

## Two ports, one of them boring

| Listener | Default | Routes |
| --- | --- | --- |
| public `PORT` | `3200` | `/mcp`, `/sse`, `/approve`, `/healthz`, `/sw.js`, `/manifest.webmanifest`, `/icon.svg` |
| internal `GATE_INTERNAL_PORT` | `3201` | `/token`, `/ui`, `/ui/approve`, `/ui/push.js`, `/push/*`, `/healthz`, `/debug/*` (only with `GATE_DEBUG=1`) |

The public listener does not even define `/token` or `/ui` — they answer `404` there,
which is one less allow-list to get wrong. The internal listener should be bound to
loopback/private interfaces only.

`/healthz` on the **public** port is redacted: it reports `{"cached": true}` instead of
the service token. The internal one returns the full token, because that is how
clients bootstrap.

`GATE_INTERNAL_PORT=0` merges both routers into one listener for setups where the edge
already isolates everything. Note the merged mode is a single port: `/token` and `/ui`
become reachable there, so lock it down at the proxy.

## Reverse proxy

A ready-to-adapt nginx vhost is in
[`deploy/nginx/warden-gate.conf.example`](deploy/nginx/warden-gate.conf.example). The
shape that matters:

- `/mcp` and `/sse` — public, keep the `Authorization` header (the gate verifies it);
- `/approve`, `/sw.js`, `/manifest.webmanifest`, `/icon.svg` — public, no auth
  (the signature is the auth);
- `/ui`, `/token`, `/push/*` — **never** public; route them from the internal listener
  and allow only LAN/VPN ranges;
- `/healthz` — either port, unauthenticated, safe to expose.

Anything else should `return 404`.

## Operations

```bash
docker compose logs -f --tail=100 warden-gate   # startup: prelogin → login ok → listening
docker compose up -d --build                    # upgrade
docker compose down                             # stop (state lives in the volume)
```

- **State**: `GATE_DB` (`/data/requests.jsonl`) and `PUSH_SUBS_FILE`
  (`/data/push_subs.jsonl`). Both are append-only JSON lines — back them up, or delete
  the volume to reset.
- **Rotate** the API key or master password: edit `.env`, `docker compose up -d
  --force-recreate`. Rotate `APPROVE_SECRET` to invalidate every outstanding link.
- **Rotate** `GATE_TOKEN` to revoke every agent at once.
- **Health**: `curl -s localhost:3200/healthz` — `session`, `auth.mode`, `pending`,
  `push.enabled` are the four fields worth alerting on.
- **Upgrade from the Python broker**: the ledger format is unchanged; stop the old
  `vault-broker` container, keep its image for rollback.

## Troubleshooting (the short list)

| Symptom | Likely cause |
| --- | --- |
| `session: false`, container healthy | wrong `BW_PASSWORD`, or 2FA still enabled on the account — use the API key |
| `/mcp` → 401 for a valid token | token expired (idp) or `GATE_TOKEN` mismatch (token mode) |
| `/mcp` → 503 | IdP unreachable — the gate fails closed on purpose |
| `vault_store` → `Invalid user cipher` | `encryptedFor` not the account uuid (older builds); upgrade |
| stored item invisible to `vault_search` | collection membership missing — the gate attaches it with `collections_v2`, check the log line |
| push never arrives | PWA not installed as an app (iOS), or `VAPID_PRIVATE_KEY` empty |
| ntfy never arrives | `NTFY_TOPIC` empty, phone not subscribed to that exact topic, or the topic was rotated |
| container exits 139 immediately | duplicate route registration from a bad merge; upgrade, and check `docker logs` for `Overlapping method route` |
| `/ui` 404 on 3200 | by design — the console lives on the internal port |

Longer list with actual error strings: [`docs/troubleshooting.md`](docs/troubleshooting.md).

## Repo layout

```
rust/src/        the server: crypto, bw client, approval store, mcp, oauth, push
deploy/nginx/    vhost example + snippet
docs/            architecture, api, deployment, security-model, troubleshooting
legacy/          the Python broker, kept as the reference for the semantics
scripts/e2e.sh   end-to-end script against a live gate
tools/           dev helpers (fake IdP, push smoke test, source packaging)
```

## Build and test

```bash
make build     # cargo build (debug)
make test      # cargo test — 15 tests
make check     # cargo check --all-targets
make fmt       # cargo fmt
make image     # docker build, multi-stage, ~91 MB final image
make test-legacy
```

CI runs `fmt --check`, `clippy -D warnings`, `cargo test` on Linux/macOS/Windows, the
legacy Python suite on 3.11–3.13, a secret scan, and a container smoke test.

The legacy Python implementation lives in
[`legacy/python-broker/`](legacy/python-broker) — it is what the approval semantics and
the 27 original tests were written against. It needs
`pip install -r legacy/python-broker/broker/requirements-dev.txt`.

## Security model

- One collection is exposed; everything else is invisible to the MCP surface.
- Personal items are released only after an explicit owner decision.
- One-shot grants expire (600 s) and are burned on first redeem.
- Signed links expire (900 s), are single-use, and fail closed on a bad HMAC.
- No secret is written to disk; the ledger stores ids, names and status — never passwords.
- `/ui` is Basic auth + LAN-only by convention; `/mcp` belongs behind your IdP.
- No delete tools. Deleting is a human job in the web vault.

Trust boundaries and the threat list: [`docs/security-model.md`](docs/security-model.md).

## Status

`0.4.1` — the Rust server is the product. Approval push (RFC 8291 + VAPID), the console
PWA, a shared-token mode that needs no identity provider, and a hardened public
`/healthz` are in. Breaking changes are allowed until `1.0`.

Roadmap: [`docs/roadmap.md`](docs/roadmap.md).

## License

MIT — see [LICENSE](LICENSE).
