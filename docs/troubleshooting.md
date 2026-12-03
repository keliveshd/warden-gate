# Troubleshooting

Symptom → cause → fix. Everything here was hit in practice.

## HTTP 400 `No valid session ID provided` from the upstream

The MCP streamable-HTTP handshake is being skipped. The broker does it for you, but
if you point `UPSTREAM_URL` at an MCP server yourself (curl, Postman), you must:

1. `POST` `initialize` and read the `mcp-session-id` response header;
2. `POST` `notifications/initialized` with that header;
3. send every `tools/call` with the same header.

## `vault_get` returns `needs_approval` even though the item exists

The item lives in the personal vault, not in the configured collection. That is the
feature. Approve *clone into collection* once and it will be found automatically
afterwards. Check the collection id — a typo makes every item look personal.

## Approval link says "链接无效或已过期"

- `APPROVE_SECRET` changed since the link was minted (rotation invalidates links);
- the link is older than `APPROVE_TTL_SECONDS`;
- the URL was truncated by a chat app — copy the whole `?rid=…&sig=…` query.

## Approval returns HTTP 409

The request already left `pending`. Decisions are single-use by design; a fresh
`vault_get` opens a new request if the item is still missing from the collection.

## Push notifications never arrive

Checklist, in order:

1. `curl -s <broker>/healthz` → `push.vapid` must be `true`.
2. `/ui` → *Enable notifications* must have produced a subscription;
   `push.subs` increments to 1.
3. iOS: the PWA must be **installed on the home screen** and opened from there.
   Safari tabs cannot receive push on iOS 16.4–17.x.
4. Desktop: the site must be served over HTTPS (localhost excepted).
5. Server logs: `notify failed for <rid>: …` — usually `pywebpush` raising on an
   expired subscription. The broker prunes 404/410 automatically.
6. iOS Focus / notification summary can defer delivery; test with the phone unlocked.

## ntfy notification shows `?` or fails with `'latin-1' codec can't encode`

ntfy carries `Title` and `Actions` in HTTP headers, which are ASCII-only. Keep
titles English and put the item name in the body. The broker already does this; a
custom title with CJK characters will reproduce the error.

## `docker compose up -d` did not pick up code changes

A bind-mounted file is not a rebuild. `docker restart vault-broker` restarts the
process; `docker compose up -d --build` rebuilds the image.

## `/ui` returns 500 and the log says `Permission denied` on an auth file

A reverse proxy reading an htpasswd/auth file needs read access for its worker user
(`chmod 644`). Not applicable when the broker does the Basic auth itself.

## `nginx -t` fails with `no imports defined for "js_content"`

With nginx njs you must import the module before using `js_content` in a location:

```nginx
js_import rauthy from /etc/nginx/njs/rauthy_auth.js;
js_content rauthy.introspect;
```

Also confirm the njs module itself is loaded:
`load_module /usr/lib/nginx/modules/ngx_http_js_module.so;`

## Broker starts then exits with `KeyError: 'ORG_ID'`

`ORG_ID` and `COLLECTION_ID` are mandatory and read at import time. Compose passes
them via `env_file: .env` — check the file exists next to `docker-compose.yaml` and
that the keys are not commented out.

## `vault_redeem` says `not redeemable`

The grant is not `approved_once`: it may be `used` (already redeemed), `expired`
(10-minute window passed), or still `pending`. Poll `vault_request_status` first.

## Clone fails with an upstream error

`clone_failed` means `keychain_create_login` rejected the payload — most often a
missing `organizationId`/`collectionIds` on the upstream side, or an item whose
name already exists inside the collection. The request row keeps the error state so
you can retry from `/ui` with a new request.

## Everything 429s after a burst of exploratory requests

Do not probe unknown paths on an IdP or a vault. If you are behind a WAF or an IdP
with a suspicious-request blacklist, a burst can lock the source IP for hours. Test
one documented endpoint at a time.
