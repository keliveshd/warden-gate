# MCP API

Transport: **Streamable HTTP, stateless JSON** on `POST /mcp`.
The broker does not issue session ids; each request is independent, which makes it
easy to put behind a reverse proxy and an identity provider.

```
POST /mcp HTTP/1.1
Content-Type: application/json
Accept: application/json, text/event-stream
Authorization: Bearer <token issued by your IdP>
```

Supported JSON-RPC methods: `initialize`, `notifications/initialized`,
`tools/list`, `tools/call`. Unknown methods return `-32601`.

## Tools

### `vault_search`

Search the collection. Never returns secrets.

```json
{ "query": "prod", "collection": "team", "limit": 20 }
```

`collection` is a label or (case-insensitively) an id; it defaults to the first
configured collection. With several collections the MCP tool description names
them, so `tools/list` doubles as discovery.

```json
{
  "collection": "team",
  "count": 1,
  "results": [{ "id": "…", "name": "prod-db", "username": "app" }]
}
```

`vault_search` sees one collection and nothing else: ciphers are filtered by
`collectionIds` server-side, and the gate holds no key for anybody's personal
vault. What it *can* reach personally depends on which account the gate runs as —
see `vault_get` below.

### Which account the gate runs as

The gate always syncs as **one** Bitwarden account, and `/sync` only ever returns
that account's own ciphers: its personal items plus the org ciphers in the
collections it was granted.

| `GATE_AUTH_MODE` | the account | what "personal vault" means here |
| --- | --- | --- |
| `account` / `key` | your own account | your personal items — the fallback in `vault_get` can read their **names** and file an approval for one; the gate process itself handles that metadata |
| `manual` | whatever you lend at `/ui/authorize` | the same trade-off, but only for the length of that run |
| dedicated gate account | a separate, read-only member | that account's own (normally empty) vault — your personal items stay invisible to it, names included |

With a dedicated gate account the gate cannot enumerate your personal vault at
all: another user's ciphers are never part of its `/sync`, and no key in the
process decrypts them. That is the whole point of the mode, and the cost is that
sharing something with the agent means moving it into the collection first.

### `vault_get`

Fetch an item by term.

```json
{ "term": "prod-db", "reveal": true }
```

Collection hit:

```json
{
  "status": "ok",
  "source": "collection",
  "id": "…",
  "name": "prod-db",
  "username": "app",
  "password": "…",
  "uris": ["https://db.internal"],
  "notes": null
}
```

Miss (approval opened):

```json
{
  "status": "needs_approval",
  "request_id": "9f2c1a77b3de",
  "personal_matches": [{ "id": "…", "name": "prod-db", "username": "app" }],
  "hint": "Ask the owner to approve one-time use or clone into the collection, then poll vault_request_status."
}
```

`reveal` defaults to `false`: the item is located and its metadata returned, but
`password` stays `null`. Agents should pass `reveal: true` only when they actually
need the secret.

### `vault_request`

Open an approval request explicitly (same behaviour as a `vault_get` miss).

```json
{ "term": "prod-db", "reason": "deploy step needs DB superuser" }
```

```json
{ "status": "pending", "request_id": "9f2c1a77b3de", "found_in_personal": true }
```

If the item is already in the collection the broker answers
`{"status": "already_available", "id": "…"}` and files nothing.

### `vault_request_status`

```json
{ "request_id": "9f2c1a77b3de" }
```

```json
{ "request_id": "…", "status": "approved_once", "mode": "once", "expires_at": 1770000000 }
```

States: `pending`, `approved_once`, `used`, `approved_clone`, `clone_failed`,
`denied`, `expired`.

### `vault_redeem`

Exchange an `approved_once` grant for the secret. Single use.

```json
{ "request_id": "9f2c1a77b3de" }
```

Any other state returns `{"status": "<state>", "error": "not redeemable"}` with
`isError: true`. An `approved_once` grant past its `expires_at` is expired and
answers `{"status": "expired", "message": "the redemption window has closed; call vault_request again"}`.

### `vault_store`

Create a login directly in the collection (write path, no approval needed by
default). When the TTL file sets a positive `store` window, a write is allowed
only while a human approved a request for that collection within the last N
seconds; otherwise the call is refused with a `store window:` message and the
agent has to file a request first.

```json
{
  "name": "new-service",
  "collection": "team",
  "username": "svc",
  "password": "…",
  "uris": ["https://new-service.internal"],
  "notes": "created by agent"
}
```

```json
{ "status": "stored", "id": "…", "name": "new-service" }
```

## Error shape

Tool failures use the MCP convention: the payload sits in `content[0].text` and
`isError` is `true`; a successful call also fills `structuredContent`.

## Owner console (not MCP)

Two listeners: `PORT` (public) and `GATE_INTERNAL_PORT` (LAN/VPN only, `0`
disables it). Routes marked **internal** do not exist on the public listener.

| Route | Listener | Auth | Purpose |
|---|---|---|---|
| `POST /mcp`, `POST /sse` | public | Bearer (introspected) or edge | MCP endpoint |
| `GET /approve?id=&mode=&exp=&sig=` | both | signed link | Decisions from a notification; `mode=ask` renders a confirm page |
| `GET /healthz` | both | none | `{status, session, collections[{label,default}], pending, requests, upstream, listeners, auth}` |
| `GET /token[?refresh=1]` | internal | LAN/VPN + optional `X-Gate-Token` | Mints a `client_credentials` token; cached and refreshed at 80 % of its lifetime |
| `GET /ui` | internal | signed session cookie, or HTTP Basic | Pending requests, history, decision buttons, signed links |
| `GET /ui/init` | internal | open while the console account is unset | create the console account, then a session cookie |
| `GET /ui/authorize` | internal | session cookie | `manual` auth mode: lend vault credentials until restart |
| `GET /setup` | internal | LAN, or `?t=<setup token>` | first-run wizard (vault auth mode, prove login, restart) |
| `GET /ui/approve?id=&mode=` | internal | HTTP Basic | Query-string actions: `once`, `clone`, `deny` |
| `GET /debug/sync` | internal | Basic + `GATE_DEBUG=1` | Sync dump for debugging |
| `GET /debug/delete?id=` | internal | Basic + `GATE_DEBUG=1` | Maintenance delete; never expose this |

`GET /token` returns `{"access_token", "token_type", "expires_in",
"expires_at_unix"}`; the same JSON is embedded in `healthz.auth.service_token` so
an operator can confirm the cache without calling it. That is true only on the
internal listener: the public `/healthz` reports `{"cached": true}`, because the
token is a full credential and the public port is reachable by every agent host.

The signature is `HMAC_SHA256(APPROVE_SECRET, "<rid>|<mode>|<exp>")` in hex. An
expired signature returns `403`, a second decision on the same request `409`, and
a redeemed one-shot grant `409` with `status: used`.

## Status values

| Status | Meaning |
|---|---|
| `pending` | waiting for the owner |
| `approved_once` | grant issued, redeemable until `expires_at` |
| `used` | one-shot grant already spent |
| `cloned` | item copied into the collection; later gets hit the collection path |
| `denied` | owner refused |
| `expired` | TTL passed before a decision |
| `clone_failed` | copy attempted but the vault rejected it (see logs) |
