# warden-gate

**English** | [简体中文](README.zh-CN.md)

**A human-in-the-loop approval gateway for AI agents that need passwords.**

`warden-gate` is a single-binary MCP server that sits in front of a
[Vaultwarden](https://github.com/dani-garcia/vaultwarden) (or Bitwarden) vault
and speaks the Bitwarden HTTP API directly. No `bw` CLI, no Node, no upstream
MCP server to babysit.

Agents never see the whole vault. They see **one organization collection**. When
an agent asks for an item that only exists in the owner's personal vault, the
gate does not hand it over — it files an **approval request**. The owner picks:

- **use once** — a short-lived, single-use grant (default 10 min) the agent
  redeems exactly once;
- **clone into the collection** — the login is copied into the shared collection,
  after which the agent finds it automatically and never asks again;
- **deny**.

Decisions arrive as **HMAC-signed links** (`/approve?id=…&mode=…&exp=…&sig=…`),
so no login state ever travels inside a notification.

```
        ┌───────────┐   MCP/JSON   ┌──────────────────────┐   HTTPS   ┌──────────────┐
agent ─►│ warden-gate│ ───────────► │ Rust: crypto + client │ ────────► │  Vaultwarden │
        │            │              │  (this repo, 1 proc)  │           │  (bw API)    │
        └─────┬──────┘              └──────────────────────┘           └──────────────┘
              │ approval request
              ├────────► signed /approve link (or /ui console)
              └────────► one-shot grant → vault_redeem
```

## Why gate the vault at all?

Because "give the agent my password manager" is not an acceptable blast radius.
The official Bitwarden MCP server is stdio-only and documented as never to be
exposed on a network; a general-purpose vault MCP exposes search, create, move
and delete across the entire account. `warden-gate` narrows that to:

- **one collection** as the agent's visible universe (`vault_search`, `vault_get`);
- **no silent access** to anything else — personal items need an owner decision;
- **no delete primitives** — six tools, none of which destroy data;
- **auditable grants** — every request, decision and redemption is a line in an
  append-only ledger.

## Tools

| Tool | What it does |
| --- | --- |
| `vault_search` | list names/usernames in the collection (never secrets) |
| `vault_get` | return credentials from the collection, or file a request |
| `vault_request` | explicitly ask the owner to share a personal login |
| `vault_request_status` | poll one request |
| `vault_redeem` | collect the secret of an approved one-shot grant |
| `vault_store` | create a new login inside the collection |

## How it works

The server logs in once at startup with a **personal API key**
(`client_credentials`, so 2FA never blocks a headless container), derives the
master key from the master password *locally*, unwraps the organization key, and
keeps both in memory. Item fields are decrypted on demand with AES-256-CBC +
HMAC-SHA256; nothing is cached to disk except the approval ledger
(`requests.jsonl`).

Implementation notes that cost real debugging time, kept here on purpose:

- `POST /api/ciphers` requires `encryptedFor` to be the **calling account uuid**
  (Vaultwarden answers `Invalid user cipher` otherwise);
- Vaultwarden ignores `collectionIds` on create for org ciphers, so membership is
  attached straight after with `POST /api/ciphers/{id}/collections_v2`;
- an API key login still needs the master password to decrypt `Key` — the API key
  replaces the 2FA step, not the key derivation.

See [`docs/rust-server.md`](docs/rust-server.md) for the variable reference and
the crypto table.

## Two ports, one of them boring

`PORT` (3200) is the surface the internet is allowed to see: `/mcp`, `/sse`, the
signed `/approve` link and `/healthz`. `GATE_INTERNAL_PORT` (3201) carries
everything an attacker would love — `/token`, `/ui`, `/healthz` — and is bound
to loopback so only the reverse proxy can reach it. The public listener does not
even define `/token` and `/ui`: they answer `404` there, which is one less
allow-list to get wrong.

When `RAUTHY_TOKEN_URL` and `RAUTHY_INTROSPECT_URL` are set, the gate also
verifies bearer tokens itself:

- `GET /token` (internal) mints a `client_credentials` token and caches it.
  It refreshes once **80 %** of the lifetime has passed, so a caller never gets a
  token that dies mid-request; `?refresh=1` forces a new one.
- `/mcp` calls `POST …/introspect` and caches the verdict for
  `AUTH_CACHE_SECONDS` (60 s). Unknown token → 401, IdP unreachable → 503
  (fail-closed). With no IdP configured the gate stays in `edge` mode and leaves
  authentication to the proxy.

A client then looks like this: fetch a token from the LAN-only `/token`, keep it
in memory, call `/mcp` with `Authorization: Bearer …`, and re-fetch when it is
close to expiry — the agent never needs the IdP's client secret.

## Choosing an auth mode

The gate knows three states, decided by what you configure:

| Mode | Trigger | Who authenticates `/mcp` |
| --- | --- | --- |
| `idp` | `RAUTHY_TOKEN_URL` + `RAUTHY_INTROSPECT_URL` | the IdP, via introspection (cached 60 s, fail-closed 503) |
| `token` | `GATE_TOKEN` set, no IdP | the gate, by comparing a bearer token to the shared secret |
| `open` | neither | your reverse proxy — the gate trusts whoever reaches it |

`GET /healthz` reports the active mode, so a misconfigured deployment is one
curl away from being obvious. In `token` mode `GET /token` (internal listener)
returns the shared secret, which keeps the client flow identical to `idp` mode:
fetch a token from the LAN, then call `/mcp` with it. Replacing Rauthy with a
single environment variable is the whole point — a two-container homelab should
not need an OIDC provider to hand out one credential.

## Approval push

An approval nobody sees is a stalled agent, so `/approve` links can also arrive
as a Web Push notification:

- `warden-gate --gen-vapid` prints `VAPID_PRIVATE_KEY` / `VAPID_PUBLIC_KEY`.
- Open `/ui` over the LAN, install it as a PWA (iOS: Share → Add to Home
  Screen — Web Push only works from an installed app), then press **Enable
  push**. The service worker posts its subscription to `/push/subscribe`.
- When a tool call lands in `pending`, the gate sends `{title, body,
  request_id, url}` to every stored subscription. Tapping it opens
  `/approve?id=…&mode=ask`, which shows the three freshly signed buttons.
- Push is best-effort: a dead subscription (404/410) is dropped, and the
  request stays pending in `/ui` either way.

Encryption is implemented in-tree (RFC 8291 `aes128gcm` + ES256 VAPID) so the
image stays free of OpenSSL bindings; the payload never leaves the box in
plaintext, and the push service sees only ciphertext.

## Quick start

```bash
git clone https://github.com/keliveshd/warden-gate.git
cd warden-gate
cp .env.example .env      # BW_HOST, BW_EMAIL, BW_PASSWORD, BW_CLIENTID/SECRET,
                          # ORG_ID, COLLECTION_ID, UI_PASS, APPROVE_SECRET
docker compose up -d --build
curl -s localhost:3200/healthz
```

`/healthz` is unauthenticated but only reports collection metadata and whether a
session is live. Put your own auth (mTLS, an IdP, a VPN) in front of `/mcp` — the
gate assumes the edge authenticates callers, exactly like any other internal API.

```bash
curl -s localhost:3200/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

## Build and test

```bash
make build     # cargo build
make test      # cargo test
make image     # docker build (multi-stage, ~90 MB final image)
```

The legacy Python implementation (FastAPI-style stdlib server with Web Push and
ntfy) is preserved under [`legacy/python-broker/`](legacy/python-broker) as the
reference for the approval semantics and its 27 tests; it needs
`pip install -r legacy/python-broker/broker/requirements-dev.txt`.

## Security model

- One collection is exposed; everything else is invisible to the MCP surface.
- Personal items are only released after an explicit owner decision.
- One-shot grants expire (600 s default) and are burned on first redeem.
- Signed links expire (900 s), are single-use, and fail closed on a bad HMAC.
- No secret is written to disk; the ledger stores item ids and names, never
  passwords.
- `/ui` is Basic-auth + LAN-only by convention; `/mcp` should be behind your IdP.
- No delete tools. Deleting is a human job in the web vault.

Read [`docs/security-model.md`](docs/security-model.md) for the trust boundaries
and the threat list.

## Status

`0.4.0` — the Rust server is the product. Approval push (RFC 8291 + VAPID),
the console PWA and a shared-token mode that needs no identity provider are in.
Breaking changes are allowed until `1.0`.

## License

MIT — see [LICENSE](LICENSE).
