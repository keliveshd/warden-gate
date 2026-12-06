# Troubleshooting

Symptom → cause → fix. Everything here was hit in practice on a real install.

## `Unknown Scheme: cannot make HTTPS request because no TLS backend is configured`

The HTTP client was built without a TLS connector. The gate always installs one; if
you are writing a test harness, add
`native_tls::TlsConnector` and call `.tls_connector(...)` on the agent, or switch
`BW_HOST` to `http://` on a private network.

## Login fails with `{"error":"invalid_grant","error_description":"Two factor required."}`

You are using the password grant. Accounts with 2FA must log in with the personal
API key instead: `BW_CLIENTID=user.<uuid>` + `BW_CLIENTSECRET=<64 chars>` and
`grant_type=client_credentials`. The master password is still required — it derives
the key that decrypts the encrypted `Key` field from `/sync`.

## `/healthz` shows `session: false`

Login or key unwrap failed. The log should show either `login failed: …` or
`unwrap org key: …`. Common causes: wrong API key, `ORG_ID` pointing at an
organization the account is not a member of, or a master password typo (the API key
logs in happily and only the decrypt step fails).

## `POST /api/ciphers` returns 422 `missing field 'encryptedFor'`

This Vaultwarden build validates the field. Send the **caller's user uuid** — not
the organization id. The gate caches it from `profile.id` during sync.

## A new organization item never shows up in the collection

Creating an org cipher does not attach it to a collection on every Vaultwarden
branch. The gate follows the create with
`POST /api/ciphers/<id>/collections_v2` and `{"collectionIds":["<collection>"]}`.
If items stay invisible, check that call's status in the logs; a warning there is
enough to explain an empty collection.

## `vault_get` returns `needs_approval` even though the item exists

The item lives in the personal vault, not in the configured collection. That is the
feature. Approve *clone* once and later calls hit the collection path directly.
Double-check `COLLECTION_ID` — a typo makes every item look personal.

## `POST /ui/approve` returns 400

The handler reads a query string, so the console uses `GET /ui/approve?id=…&mode=…`.
Form bodies are ignored; use the links rendered in `/ui` or the signed `/approve`
URL from a notification.

## Approval link says the signature is invalid

- `APPROVE_SECRET` changed since the link was minted;
- the link is older than `APPROVE_TTL_SECONDS` (15 minutes by default);
- the URL was truncated by a chat client — copy the whole `?id=…&sig=…` query.

## A decision returns 409

The request already left `pending`. Decisions are single-use by design, and a
redeemed one-shot grant cannot be redeemed twice. A fresh `vault_get` opens a new
request if the item is still missing from the collection.

## `nginx -t` fails with `no imports defined for "js_content"`

Import the njs module before using `js_content`:

```nginx
load_module /usr/lib/nginx/modules/ngx_http_js_module.so;

location = /_the IdP_auth {
    internal;
    js_import the IdP from /etc/nginx/njs/the IdP_auth.js;
    js_content the IdP.auth;      # the export is named `auth`, not `introspect`
}
```

A wrong export name is not caught by `nginx -t`; you only see `500` on `/mcp`.

## `curl https://127.0.0.1:443/healthz` fails with `TLS alert unrecognized name`

You are hitting a name-based virtual host by IP, so SNI is a dotted quad. Either
use the hostname or pin it:

```bash
curl --resolve gate.example.com:443:127.0.0.1 https://gate.example.com:443/healthz
```

## A `sed` edit of the vhost silently did nothing

Shell expansion ate the `$variable`. Write the whole server block from a file
instead of patching it with an inline `sed`/`-Command` one-liner, and verify with
`grep` afterwards — `nginx -s reload` prints `RELOADED` even when the file never
changed.

## `docker compose up -d` did not pick up code changes

A bind-mounted file is not a rebuild. `docker compose restart` restarts the process;
`docker compose up -d --build` rebuilds the image.

## `/ui` returns 401 with the right password

The console account is stored in `setup.json` and applied the moment you save it in
`/ui/init`, so a restart is not the fix — check that the wizard actually finished, and
that `UI_PASS` in `.env` is not an old value that never reached the file. If a reverse
proxy terminates Basic auth in front of the gate, the gate still checks its own pair,
so pass the credentials through or disable one of the two layers.

## `/ui` answers 503 with 「还差一步」

That is the wizard gate, not an outage: `/setup` has not bound a vault yet, so `/mcp`
answers 503 on purpose. Finish `/setup`, or check `/healthz` for `setup.needed`.

## Everything 429s after a burst of exploratory requests

Do not probe unknown paths on an IdP or a vault. Behind a suspicious-request
blacklist, a burst can lock the source IP for hours (Vaultwarden's own limiter and
IdP blacklists both behave this way). Test one documented endpoint at a time.

## The container exits with code 139 right after start

`docker logs` ends with:

```
Overlapping method route. Handler for `GET /manifest.webmanifest` already exists
thread 'main' panicked at axum-0.7.9/src/routing/path_router.rs:70
```

With `GATE_INTERNAL_PORT=0` both surfaces are merged into one router, so every
path may only be registered once. Before 0.4.1 `/healthz`, `/approve` and the PWA
files were registered on both, which panicked at startup — and because the
release profile uses `panic = "abort"`, the container died with 139 instead of a
readable backtrace.

If you touch the routers, keep `internal_router(st, standalone)` with
`standalone = false` whenever the two are merged.
