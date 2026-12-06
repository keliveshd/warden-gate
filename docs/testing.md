# Testing

Three layers, cheapest first. Each one covers something the others cannot.

| layer | command | covers | needs |
| --- | --- | --- | --- |
| unit + integration | `make test` | crypto vectors, store, devices, push, console sessions, setup policy, MCP framing | nothing (pure Rust) |
| black-box flows | `make flows` | every console/wizard/approval route end to end, over HTTP | docker |
| manual | this file, "Hands-on checks" | a real vault, a real phone, Apple's push service | a Vaultwarden account |

`make test` is the gate for a change to logic; `make flows` is the gate for a
change to a route, a form field, a cookie or a page. The flow suite is
deliberately dependency-free: `curl`, `grep`, `sed` and `docker`, no `jq`, no
`python`, so it runs on the NAS itself as well as in CI.

## What `make flows` sets up

`scripts/flows.sh` starts four containers from `IMAGE` (default
`warden-gate:local`) on ports 18300+, each with its own bind-mounted `/data`:

| box | state | what it proves |
| --- | --- | --- |
| `fresh` | no `setup.json` | the first-run path: wizard on the LAN (collection checklist, no token), no console account yet, MCP answering 503 |
| `conf` | `setup.json` in `manual` mode + a seeded `requests.jsonl` | the steady state: login, cards, approvals, devices, push, reset |
| `gated` | `conf` + `GATE_LOGIN_PROBE=127.0.0.1:1` | the login gate refusing to hand out a session when the identity provider is unreachable |
| `multi` | `setup.json` with `collections: [team, db]` | several collections: healthz labels, `tools/list` naming them, unknown label refused, `vault_store` requiring a choice, the console header and manifest carrying every label |

The suite ends with a summary like `98 passed, 0 failed`. The `conf` ledger is
seeded with two pending requests, one expired one and one already denied, so the
"already expired" and "already handled" pages are exercised without waiting.

Useful knobs:

```sh
IMAGE=wgtest:flows KEEP=1 ./scripts/flows.sh   # leave the boxes running
BASE_PORT=19400 ./scripts/flows.sh             # avoid a busy port range
```

`KEEP=1` prints the container names; `docker exec -it <name> sh` gets you
inside, and the fixtures are in the directory the script printed at the top.
The script reaps any `flow-*` container from an aborted run before allocating
ports, because a half-started container keeps the published port and turns every
later `docker run` into a "Created" no-op.

### Gotchas the suite already encodes

These cost real debugging time; keep them in mind when editing it.

- The container runs as `10001:999`. A root-owned bind mount is readable but not
  writable, which looks exactly like "the wizard did not run" (503 on `/ui`) and
  like a 500 on `POST /ui/init`. Fixtures must be `chown 10001:999`, and on fnOS
  root cannot write into a directory owned by that uid — so chown **after**
  writing the fixtures.
- The image `ENTRYPOINT` is the gate binary. `docker run --rm IMAGE chown …`
  starts a second gate instead of chowning; use `--entrypoint chown`.
- bash 5.2 has `patsub_replacement` on: `${url//&amp;/&}` is a no-op because the
  `&` in the replacement means "the match". Unescape HTML entities with `sed`.
- `curl` with no ceiling can hang the whole run on one wedged endpoint; the
  suite wraps it with `--max-time 15`.

## What it does not cover

- **A live vault.** `manual` mode never logs in, so no Vaultwarden is needed.
  The wizard's save path still performs a real login when it is handed
  credentials — that branch is only exercised by hand.
- **Apple's push service.** The suite subscribes a fake endpoint and asserts
  that `sent` is reported honestly (0, with the error), not that a phone buzzed.
- **MCP tool calls that touch the vault.** `tools/list` and the JSON-RPC error
  shapes are checked; `vault_search` returning items is not.
- **TLS and the reverse proxy.** Everything is plain HTTP on loopback.

## Hands-on checks

### 1. Wizard against a real Vaultwarden

```sh
docker run -d --name wg-try -p 3200:3200 -p 3201:3201 \
  -v /tmp/wg-try:/data -e GATE_INTERNAL_PORT=3201 warden-gate:local
# open http://<host>:3200/setup  (LAN: no token; remote: see /tmp/wg-try/setup-token.txt)
```

Fill in `BW_HOST`, the account email, the master password (or an API key), the
organisation id and the collection id. Save. Expected: `303 /ui/init`, then
`/healthz` shows `"setup":{"needed":false}` and the collection label you chose.

Failure messages are meant to be actionable: `mac mismatch` means the master
password is wrong for that account (or the KDF parameters moved),
`2fa: …` means the account has two-factor on and the runtime needs an API key,
`400 …` means the upstream rejected the credentials outright.

### 2. Console account

1. `GET /ui` → redirected to `/ui/init`.
2. Set a user and a password of 8+ characters. Now `/ui` renders the board.
3. Wrong password on `/ui/login` → 401, still on the login page.
4. `GET /ui/reset`, tick `console`, type the current password and `重置` →
   back to `/ui/init`, and the old session no longer works.

### 3. Approvals from a phone

1. Bind a topic on `/ui/devices`, scan the QR with the ntfy app.
2. From an agent, call `vault_list` / `vault_get` and wait for the push.
3. Approve once from the phone; the same link must answer 409 the second time.
4. On iOS: Safari → share → "Add to Home Screen" → open from the icon → tap
   "开启推送" (the button only works from the installed app, iOS 16.4+).

### 4. Login gate

Set `GATE_LOGIN_PROBE` to a host that is only reachable from the LAN (the OIDC
issuer by default), then try to log in from outside. Expected: a 403 page naming
the probe target and **no** `Set-Cookie`. Once a session exists, the cookie keeps
working from anywhere until `GATE_SESSION_HOURS` expires — that is the intended
split: prove you are inside once, then carry the session.

### 5. Push delivery

`POST /push/test` with a console session returns
`{"subscriptions":n,"sent":m,"dropped":d,"errors":[…]}`. `sent: 0` with an
`https://web.push.apple.com/…` error usually means the endpoint expired (reinstall
of the PWA) — the console shows the device as `已订阅` but the send fails; ask the
user to tap "开启推送" again.
