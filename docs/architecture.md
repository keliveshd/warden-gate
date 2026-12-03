# Architecture

```
┌──────────────┐   MCP/HTTP   ┌───────────────┐   MCP/HTTP   ┌──────────────┐
│  AI agent    │ ───────────► │  vault-broker │ ───────────► │  warden-mcp  │
│  (any client)│  Bearer tok  │  :3200        │  docker net  │  :3005       │
└──────────────┘              └───┬───────┬───┘              └──────┬───────┘
                                  │       │                          │
                        SQLite    │       │ signed links       bw CLI │
                     broker.db    │       │                          ▼
                                  ▼       ▼                  ┌──────────────┐
                          ┌──────────┐ ┌───────────────┐      │ Vaultwarden  │
                          │ requests │ │ push / ntfy   │      │ (org + users)│
                          │ push_subs│ │ PWA on phone  │      └──────────────┘
                          └──────────┘ └───────────────┘
```

## Components

| Piece | Responsibility |
|---|---|
| `broker/app.py` | HTTP server: MCP endpoint, owner console, approval links, push fan-out, SQLite state. Single file, stdlib + `pywebpush`. |
| warden-mcp | Upstream MCP server that owns the Bitwarden CLI session and talks to Vaultwarden. |
| Vaultwarden | Stores the organization (`AgentSecrets`) and the collection the agent may see. |
| PWA (`/ui`) | Installable console; also the push receiver. |
| ntfy | Optional second notification channel, self-hosted. |
| nginx/Caddy | TLS termination, identity gating for `/mcp`, LAN gating for `/ui` and `/push/*`. |

## Request lifecycle

1. `POST /mcp` → JSON-RPC `tools/call`.
2. `vault_get` / `vault_request` runs `keychain_search_items` scoped to
   `COLLECTION_ID` on the upstream.
3. Collection hit → `keychain_get_item(id, reveal=true)` → credentials returned.
4. Miss → the broker searches the personal vault (`personal_only_matches`), creates
   a row in `requests`, sends push + ntfy with three signed links
   (`once` / `clone` / `deny`).
5. Owner taps a link → `GET /approve?rid&mode&exp&sig` → HMAC verified → `decide()`.
6. `approved_once` → agent calls `vault_redeem` once → `used`.
   `approved_clone` → `do_clone()` copies the item into the collection via
   `keychain_create_login(organizationId, collectionIds)`.

## State machine

```
pending ──once──► approved_once ──redeem──► used
   │                  └── TTL expiry ──► expired
   ├──clone──► approved_clone
   │              └── upstream error ──► clone_failed
   ├──deny───► denied
   └── request TTL ──► pending (until expired on read)
```

Transitions are guarded: only `pending` may be decided, so a replayed link gets
HTTP 409 and a stale request cannot be re-approved into a longer window.

## Why a facade instead of direct vault access

- Blast radius: the upstream exposes search/create/move/delete over the whole
  account; the facade exposes six tools over one collection.
- Policy: "personal items require an explicit human decision" cannot be expressed
  as a token scope inside Vaultwarden.
- Audit: every decision is a row, so "which agent received which secret, when" is
  answerable without reading vault logs.

## Scaling notes

Single-process by design: SQLite + in-process push fan-out. For a household or a
small team this is sufficient; a multi-instance deployment would need Postgres and
a queue, which is out of scope before 1.0.
