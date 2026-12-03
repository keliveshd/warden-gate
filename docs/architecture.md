# Architecture

## Shape

```
            ┌──────────────────────────────────────────────┐
  agent ───►│  HTTP  :3200                                 │
            │  ├─ POST /mcp        JSON-RPC (MCP tools)    │
            │  ├─ GET  /ui         owner console (Basic)   │
            │  ├─ GET  /approve    signed decision link    │
            │  ├─ GET  /healthz    liveness + collection   │
            │  └─ GET  /debug/*    only when GATE_DEBUG=1  │
            └───────┬──────────────────────────┬───────────┘
                    │                          │
        ┌───────────▼─────────┐     ┌──────────▼─────────┐
        │ Bitwarden client    │     │ Approval ledger    │
        │ (ureq + native-tls) │     │ requests.jsonl     │
        │ crypto in-process   │     │ (append-only)      │
        └───────────┬─────────┘     └────────────────────┘
                    │ HTTPS/HTTP
            ┌───────▼────────┐
            │  Vaultwarden   │
            │   /api/sync    │
            │   /api/ciphers │
            └────────────────┘
```

One process, one container, one volume. There is no second MCP hop: the same
process owns the crypto, the collection filter, the state machine and the HTTP
surface.

## Modules

| File | Responsibility |
| --- | --- |
| `rust/src/crypto.rs` | KDF (PBKDF2 / Argon2id), HKDF stretching, `EncString` encode/decode, RSA-OAEP unwrap, AES-256-CBC + HMAC-SHA256 |
| `rust/src/bw.rs` | Bitwarden REST client: prelogin, API-key login, sync, collection/personal lookup, create + collection attach, delete (maintenance) |
| `rust/src/store.rs` | `Request` record + JSONL ledger with in-memory mirror |
| `rust/src/mcp.rs` | tool schemas and dispatch |
| `rust/src/main.rs` | config from env, axum routes, HMAC signing, Basic auth, decision handler |

## Two listeners

`main` builds two `Router`s over the same `AppState`:

| Router | Bind | Routes |
|---|---|---|
| public | `PORT` (3200) | `POST /mcp`, `POST /sse` (bearer middleware), `GET /approve`, `GET /healthz` |
| internal | `GATE_INTERNAL_PORT` (3201) | `GET /token`, `GET /ui`, `GET /ui/approve`, `GET /approve`, `GET /healthz`, `/debug/*` |

`require_bearer` is a `middleware::from_fn_with_state` layer applied to the MCP
routes only. It extracts `Authorization: Bearer …`, asks
`oauth::Oauth::introspect`, caches the verdict for `AUTH_CACHE_SECONDS`, and
returns 401 on a negative verdict or 503 when the IdP is unreachable
(fail-closed). With no IdP configured the layer is a pass-through and `/healthz`
reports `auth.mode = "edge"`.

`oauth::Oauth` also owns the service-token cache used by `GET /token`:
`service_token()` hands out the cached token until **80 %** of its lifetime has
elapsed, then mints a new one; `forget_service_token()` drops the cache for
`?refresh=1`. The token never leaves the process except in that JSON response,
which is why the route lives on the internal listener.

## Request lifecycle

1. `vault_get(term)` → the collection is scanned first (`items_in_collection`).
2. Hit → fields decrypted with the org key → returned immediately.
3. Miss → the personal vault is scanned for a name/username match.
4. Match → a `Request` row is written (`status=pending`, TTL 1 h) and the caller
   gets `{status: pending, request_id, candidates}`.
5. Owner opens a signed link (`mode=once|clone|deny`), or the `/ui` console.
6. `once` → `status=approved_once`, TTL 10 min; `vault_redeem` flips it to `used`
   and returns the secret exactly once. `clone` → the login is created in the
   collection and `status=cloned`, so later `vault_get` hits step 2.

State transitions are validated server-side; a second decision on the same
request is refused with `409` rather than silently refreshing the grant.

## Why not the official Bitwarden MCP

- stdio only, documented as not to be networked;
- session-token auth (needs an interactive `unlock`);
- exposes delete/restore/Sends/organization administration — the blast radius we
  are trying to remove.

`legacy/python-broker/` (the previous implementation) solved the same problem by
proxying to a third-party MCP server; it remains the reference for the approval
semantics and the Web Push path.
