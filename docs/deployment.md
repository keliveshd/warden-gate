# Deployment

Reference topology: one host running Vaultwarden and `warden-gate`, plus a
reverse proxy (nginx + njs, Caddy, Traefik — any of them) that owns TLS and the
caller authentication.

## 1. Prerequisites

- Vaultwarden with an organization and one collection for agents
  (`AgentSecrets` in the reference setup) — note both UUIDs.
- The owner account's **personal API key** (Web vault → Settings → Security →
  Keys → API key): `BW_CLIENTID=user.<uuid>`, `BW_CLIENTSECRET=<64 chars>`.
- Docker (or a Rust toolchain if you run the binary directly).

## 2. Configure

```bash
cp .env.example .env
chmod 600 .env
```

Fill in `BW_HOST`, `ORG_ID`, `COLLECTION_ID`, `APPROVE_SECRET`, `PUBLIC_BASE` — then open
`/setup` on the internal listener and let the wizard collect the account (`BW_EMAIL`,
`BW_PASSWORD`, API key, console password). Accounts with 2FA need `BW_CLIENTID` /
`BW_CLIENTSECRET`; `BW_EMAIL`/`BW_PASSWORD` alone cannot log in unattended.

Optional but recommended: `GATE_INTERNAL_PORT=3201` plus the four `OIDC_*`
values. With both set the gate checks bearer tokens itself and mints them on the
internal listener; without them it stays in `edge` mode (the proxy authenticates).

`PUBLIC_BASE` must be the externally reachable origin — the approval links are
built from it. `APPROVE_SECRET` should be random (`openssl rand -hex 24`); the console
password is chosen at `/ui/init` and stored hashed-proof in `setup.json` (0600), so it
never needs to live in `.env`.

## 3. Run

```bash
docker compose up -d --build
docker compose logs -f --tail=50
curl -s localhost:3200/healthz
```

```json
{ "status": "ok", "session": true,
  "collection": "AgentSecrets",
  "collection_id": "…", "upstream": "http://10.0.0.10:21080",
  "listeners": { "public": 3200, "internal": 3201 },
  "auth": { "mode": "idp", "token_url": "…", "introspect_url": "…",
            "service_token": { "expires_in": 71320 } } }
```

`session: true` means the API-key login succeeded and the org key is unwrapped.
If it stays `false`, check the logs: `prelogin: kdf=0 iterations=600000` then
`login ok` should appear at startup.

## 4. Expose it safely

The gate has two listeners:

| Listener | Routes | Who may reach it |
|---|---|---|
| `PORT` = 3200 | `/mcp`, `/sse`, `/approve`, `/healthz` | the internet (via the proxy) |
| `GATE_INTERNAL_PORT` = 3201 | `/token`, `/ui`, `/healthz`, `/approve`, `/debug/*` | LAN/VPN only |

`/token` and `/ui` **do not exist** on 3200 — asking for them there is a plain
404 — so a mis-scoped proxy cannot accidentally publish them.

### Option A — the gate authenticates (recommended)

Set `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` (the endpoints come from
discovery) and keep the internal listener on its own port. The proxy then has one job:
route, and keep the internal port off the internet.

Two server blocks, one name, two ports — the public one carries `/mcp` and the signed
`/approve` links, the internal one carries the console and token minting:

```nginx
# Public surface. Safe to expose: /mcp verifies a bearer token, /approve a signature.
server {
    listen 443 ssl;
    server_name warden-gate.example.com;

    resolver 127.0.0.11 valid=10s ipv6=off;
    set $gate_public http://warden-gate:3200;

    location /mcp {
        proxy_pass $gate_public;      # the gate introspects the bearer token
        proxy_set_header Authorization $http_authorization;   # do not strip it
        proxy_buffering off;
        proxy_read_timeout 300s;
    }

    location = /approve { proxy_pass $gate_public; }
    location /assets/   { proxy_pass $gate_public; }

    location / { return 404; }        # nothing else lives here
}

# Internal surface. Reachable over LAN or VPN only; the allow list is the belt,
# the separate port is the braces.
server {
    listen 8443 ssl;
    server_name warden-gate.example.com;

    resolver 127.0.0.11 valid=10s ipv6=off;
    set $gate_internal http://warden-gate:3201;

    allow 127.0.0.1; allow 10.0.0.0/8; allow 172.16.0.0/12;
    allow 100.64.0.0/10; allow fd00::/8;
    deny all;

    location / { proxy_pass $gate_internal; }   # /ui, /ui/devices, /token, /healthz
}
```

Keep the inbound `Authorization` header: the gate needs it. Clients fetch a token from
`https://…/token` on the internal port (or from the container network) and send
`Authorization: Bearer <token>` to `/mcp` on the public one.

### Option B — the edge authenticates

Without the `OIDC_*` values the gate answers `auth.mode = "open"` in
`/healthz` and accepts every request that reaches it. Then the proxy must do the
work (`auth_request` against your IdP), and you should strip the `Authorization`
header before proxying — the gate does not consume it.

Leave `proxy_buffering off` in either option so streamed MCP frames are not held.

## 5. First run checklist

1. `curl -s localhost:3200/healthz` → `session: true`.
2. Create a throwaway login in the collection with `vault_store`, read it back
   with `vault_search` + `vault_get`, then delete it in the web vault.
3. Trigger a personal-vault request, open `/ui` (first visit creates the account), approve
   **use once**, then `vault_redeem` and confirm the second redeem is refused.
4. Approve **clone** for another item and confirm `vault_search` now finds it.
5. Tail the ledger: `tail -f data/requests.jsonl` — ids and names only, no secrets.

## Rotating secrets

Both bearer-style secrets are rotated from the console — no `docker-compose`
edit, no restart:

1. Log in to `/ui`, open **安全 · 密钥轮换**.
2. Pick `APPROVE_SECRET`(审批/签名密钥) or bearer token (`GATE_TOKEN`),
   then type `轮换` and press the button.

What happens:

| | effect |
|---|---|
| approval secret | every outstanding `/approve` link signed with the old value now answers **410 密钥已经轮换**; the pending requests themselves stay in the ledger and can be re-issued from `/ui` |
| bearer token | old value is rejected immediately; the new one is shown **once** in the response and written to `setup.json` — copy it into the MCP client now |
| console session | the first rotation mints `session_secret`, so that first one logs you out (`relogin:true`). Later rotations keep you signed in. |
| disk | `setup.json` is rewritten atomically with a `.bak-<epoch>` copy; the last three approval secrets are kept in `retired_approve` so a stale link still gets the honest 410 after a restart |

Guardrails: the endpoint requires a console session, a JSON body (a plain form
post is refused with 400 so nothing on the network can trigger it by accident),
`what` ∈ {`approve`, `token`} and the typed word `轮换`. The approval secret is
never echoed back — the response carries only a `fingerprint`.

If you rotate while agents hold approvals: they will see 410 on those links. Re-open
them in the console, don't re-send the email/ntfy message.

## Upgrade / rollback

- Upgrade: `git pull && docker compose up -d --build`.
- Rollback: `docker compose down && git checkout <tag> && docker compose up -d --build`;
  the ledger volume is forward-compatible (one JSON object per line).
- Reset the ledger: stop the container, truncate `requests.jsonl`, start again.

## Backup, restore and retention

Everything the gate remembers lives in five files under the data volume:

| file | holds | loses |
| --- | --- | --- |
| `setup.json` | wizard output incl. console password hash and (in `key` mode) the vault user key, 0600 | re-run `/setup`; every browser has to re-enrol |
| `devices.jsonl` | bound devices: ntfy topics, push endpoints, PWA public keys | every phone re-binds by hand |
| `requests.jsonl` | the approval ledger | the audit trail |
| `push_subs.jsonl` | Web Push subscriptions | notifications stop silently |
| `setup.json.bak-*` | the wizard's last one or two writes | nothing important |

`VAPID_PRIVATE_KEY`, `APPROVE_SECRET`, `GATE_TOKEN` and the Bitwarden API key are
**not** in the volume — they live in `.env`. A backup that only covers `/data`
is therefore not a full restore, and a backup that also contains `.env` is a
credential: keep the two apart on purpose.

### What the console can do

`/ui` → **备份与恢复**:

- **下载备份** — one JSON file (`warden-gate-backup/1`): devices, ledger, push
  subscriptions and the *non-secret* half of the configuration. It never
  contains a password, the user key, the client secret, `APPROVE_SECRET`, the
  gate token or the console password. The panel says so, and `flows.sh`
  asserts it by grepping those names out of the response.
- **恢复** — pick that file, type `恢复`, submit. Import is additive by id:
  rows that already exist are skipped, never overwritten, so a restore cannot
  silently re-point a live device or rewrite a settled decision. The report
  prints `added / skipped` per section.

A restore into a **fresh** volume is the case that matters: it brings back the
device rows and the ledger, and every phone that was already bound keeps
working because `vapid.json`/`VAPID_*` in `.env` is unchanged. Restoring into a
volume that already has rows is safe but mostly a no-op.

### Scheduled snapshots

`scripts/backup-data.sh` tars the data directory and prunes two families
separately, because the usual failure is a backups directory full of 350 MB
source tarballs and no state snapshot at all:

```bash
DATADIR=/vol1/1000/docker/warden-gate/data \
BACKUPDIR=/vol1/1000/docker/warden-gate/backups \
KEEP=14 KEEP_SRC=3 ./scripts/backup-data.sh
```

Run it from a NAS task scheduler or cron. It keeps the newest `KEEP` state
snapshots and `KEEP_SRC` source snapshots, prints what it pruned, and exits
non-zero if tar produced nothing.

### Deny-list: the names an agent may never ask for

`/data/deny.txt` is read once at boot. It lives in the data volume, so it
survives `docker compose up -d` and travels with a volume backup — which also
means the agent cannot see it, because it never gets a shell.

```bash
# write the file through the running container (uid 10001 owns /data)
docker exec -i warden-gate sh -c 'cat > /data/deny.txt <<EOF
# one pattern per line; whole-name, case-insensitive, * and ? only
prod-db-root
infra-*
"#hashtag-item"
EOF'
docker compose restart warden-gate      # it is read at boot, not per request
curl -s 127.0.0.1:3201/ui -b "wg_session=<cookie>" | grep -A3 denylist
```

A rule that fires is refused inside `vault_get` / `vault_request` before any
lookup, so the approval page never sees it and `/data/requests.jsonl` does not
grow. Two things the file does **not** do, on purpose:

* it does not match substrings — `prod-db-root` leaves `prod-db-root-backup`
  alone; write `prod-db-root*` if you mean the family;
* it is not applied to `vault_store` — an agent that stores a name it may not
  read would be a stranger loop than the one it closes.

If the file exists but cannot be read, `/ui` says so instead of pretending the
list is empty; a policy that silently loads nothing is worse than no policy.

### Restore drill — the one that has to be run, not read

The point of a drill is the *count* afterwards, so the steps end in a number you
can compare, not in "it started fine". Run it on the NAS, keep the container
alive for inspection, and delete it when done.

```bash
# 0) what production has right now — this is the number you will compare against
docker exec warden-gate sh -c 'wc -l /data/devices.jsonl /data/requests.jsonl /data/push_subs.jsonl'

# 1) take the console export (devices + ledger + push subs + non-secret config)
curl -s -b "wg_session=<your cookie>" http://127.0.0.1:3201/ui/backup > /tmp/bk.json
python3 -c 'import json;d=json.load(open("/tmp/bk.json"));
print(len(d["devices"]), len(d["requests"]), len(d["push_subs"]))'

# 2) an empty box, same image, its own volume and port
mkdir -p /tmp/drill && chmod 777 /tmp/drill
docker run -d --name drill --user 1000:1001 -p 127.0.0.1:13901:3201 \
  -e GATE_INTERNAL_PORT=3201 -e SETUP_FILE=/tmp/drill/setup.json \
  -v /tmp/drill:/data warden-gate:local

# 3) claim the console on the throwaway box, then restore through the UI
#    http://127.0.0.1:13901/ui → 备份与恢复 → 选择备份文件… → 打「恢复」
#    (or: POST /ui/backup/import {"confirm":"恢复","data":<bk.json>})

# 4) compare — all three numbers must match step 0
docker exec drill sh -c 'wc -l /data/devices.jsonl /data/requests.jsonl /data/push_subs.jsonl'

docker rm -f drill && rm -rf /tmp/drill
```

**What counts as a pass**, in this order — a drill that stops at "the page said
已导入" has proved nothing:

1. The three line counts in step 4 equal step 0. Devices and ledger are the two
   that matter; `push_subs` is 0 on a box that never subscribed.
   **One exception, and it bit the first drill:** a ledger row the live box has
   already dropped from memory (an unparseable line — written by a newer build,
   or caught mid-append) cannot come back, because the next append rewrites
   `requests.jsonl` from memory. The import reports those ids in
   `report.refused` and the console prints "另有 N 条记录这台机器已经不认". A
   non-empty `refused` means the archive holds history the gate cannot re-own —
   keep the file, that is where that history now lives.
2. A second restore of the same file reports `added 0` for every section and an
   empty `refused` — the merge is by id, so a replayed bundle is a no-op, not a
   duplicate and not a refusal. A duplicate id only ever means "already here".
3. A bound phone still receives a push **only if** `VAPID_*` moved with the data
   (it lives in `.env`, not in `/data`) — and it needs the device row's
   `p256dh`/`auth`, which is why those two fields are in the backup while the
   signing key is not. Restoring a volume under a new `VAPID_PRIVATE_KEY`
   silently kills every existing subscription.
4. The bundle contains none of `bw_password`, `user_key_b64`,
   `bw_client_secret`, `ui_pass`, `approve_secret`, `gate_token`.

Restoring into the **live** volume is safe but mostly a no-op: rows that already
exist are skipped, never overwritten, so a restore can't re-point a live device
or rewrite a settled decision.

Audit export (`/ui/audit.csv`) is the sibling of this: the CSV is what you hand
to someone else, the bundle is what you keep. Do not send the bundle out — it
carries device tokens and push endpoints.

Restore drill (quick version, for a throwaway container — it takes a minute):

```bash
docker run -d --name drill --user 1000:1001 -p 13901:3201 \
  -v /tmp/drill:/data -e SETUP_FILE=/data/setup.json \
  -e GATE_INTERNAL_PORT=3201 warden-gate:local
# log in, then /ui → 备份与恢复 → pick the archive → 打「恢复」
```

## Publishing your own image

The published image is the same multi-stage build you run locally — the runtime
stage copies one binary and nothing else, so there is no state to leak. Two ways
to ship it:

**Locally (a registry login is all you need):**

```bash
docker compose build
REPO=yourname/warden-gate ./scripts/publish.sh --dry-run   # shows the checks
REPO=yourname/warden-gate ./scripts/publish.sh             # tags + pushes
```

`scripts/publish.sh` refuses to push when the image would embarrass you:

| check | why |
| --- | --- |
| `/data` must be empty inside the image | a `docker commit` of a running gate bakes in `setup.json` (master password in `account` mode) and the request ledger |
| no `APPROVE_SECRET` / `BW_PASSWORD` / `UI_PASS` / `GATE_USER_KEY` in the image config | `ENV` is visible in every registry page |
| no `setup.json` / `*.jsonl` / `.env` anywhere in the filesystem | belt and braces against a bad COPY |
| the image must run as a non-root user | otherwise the volume needs root and the publish is a liability |

**In CI:** `.github/workflows/docker.yml` builds `linux/amd64` + `linux/arm64`
on a `v*` tag and pushes to Docker Hub, then pulls the pushed image back and
waits for `/healthz` before calling it done. Set `DOCKERHUB_USERNAME` and
`DOCKERHUB_TOKEN` (an access token with read/write scope, not the password) as
repository secrets; without them the workflow still builds both platforms but
does not push.

Tag semantics: `v0.5.0` must equal `version` in `rust/Cargo.toml` (the workflow
fails otherwise), and `latest` follows the newest tag. Pullers should pin the
version — `latest` moves.

## Running without Docker

```bash
cd rust && cargo build --release
./target/release/warden-gate    # reads the same environment variables
```

The binary needs no runtime files and stores the ledger at `GATE_DB`.

## Approval push

```bash
docker compose run --rm --no-deps warden-gate --gen-vapid
# or, locally: cargo run -- --gen-vapid
```

Paste both lines into `.env`, then `docker compose up -d`. Open
`https://<your-host>/ui`, sign in, install the console as a PWA (iOS requires
the installed app for Web Push), and press **Enable push**. `/push/test`
sends a dummy notification so you can verify permissions without waiting for a
real request.

Subscriptions are stored in `PUSH_SUBS_FILE` (default `/data/push_subs.jsonl`)
next to the request ledger. Deleting that file only unsubscribes devices; it
does not touch pending requests.

`GET /push/vapid` serves the public key, which is why the console never embeds
it. If `VAPID_PRIVATE_KEY` is missing the endpoints answer `501` and the console
shows "push not configured" — everything else keeps working.

## Auth modes at a glance

| Mode | Required variables | Use when |
| --- | --- | --- |
| `token` | `GATE_TOKEN` | one credential, no IdP, clients fetch it from the internal `/token` |
| `idp` | `OIDC_TOKEN_URL`, `OIDC_INTROSPECT_URL`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | you already run the IdP/Keycloak and want per-client revocation |
| `open` | none | the reverse proxy already authenticates (mTLS, OIDC proxy, VPN only) |

`/healthz` echoes the active mode, and `/token` only exists on the internal
listener — the public port answers `404` for it in every mode.
