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

Tool failures use the MCP convention: `content[0].text` carries the JSON payload
and `isError` is `true`.

## Typed-argument helpers

| Helper | Returns | Purpose |
|---|---|---|
| `vault_search` | `results[]` | Name-level discovery inside the collection. |
| `vault_get` | `password`, `uris` | Credential retrieval, collection-first. |
| `vault_request_status` | `status` | Poll without touching secrets. |
| `vault_redeem` | `password` | One-shot retrieval after a human decision. |

## Owner console (not MCP)

| Route | Auth | Purpose |
|---|---|---|
| `GET /ui` | HTTP Basic | Pending requests, history, decision buttons, *Enable notifications*. |
| `POST /ui/approve` | HTTP Basic | `id=<rid>&mode=once\|clone\|deny`. |
| `GET /approve` | signed link | Same decisions, from a notification. `mode=ask` renders a confirm page. |
| `GET /healthz` | none | `{status, org, collection, push:{vapid,subs}, ntfy}`. |
| `POST /push/subscribe` · `/push/unsubscribe` · `/push/test` | HTTP Basic | Web Push subscription lifecycle. |
| `GET /sw.js`, `/manifest.webmanifest`, `/icon.svg` | none | PWA assets. |
