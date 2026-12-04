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
{ "query": "prod", "limit": 20 }
```

```json
{
  "collection": "AgentSecrets",
  "results": [{ "id": "…", "name": "prod-db", "username": "app" }],
  "personal_only_matches": 3
}
```

`personal_only_matches > 0` means the owner has matching items the agent cannot
see — the cue to call `vault_request`.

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
`isError: true`.

### `vault_store`

Create a login directly in the collection (write path, no approval needed).

```json
{
  "name": "new-service",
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
| `GET /healthz` | both | none | `{status, session, collection, collection_id, pending, requests, upstream, listeners, auth}` |
| `GET /token[?refresh=1]` | internal | LAN/VPN + optional `X-Gate-Token` | Mints a `client_credentials` token; cached and refreshed at 80 % of its lifetime |
| `GET /ui` | internal | HTTP Basic (`UI_USER`/`UI_PASS`) | Pending requests, history, decision buttons, signed links |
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
