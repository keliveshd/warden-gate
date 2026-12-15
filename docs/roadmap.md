# Roadmap

Priorities are ordered; nothing here is a promise. **What already shipped lives in
[CHANGELOG.md](../CHANGELOG.md)** — this file is only about what happens next, so
every line below is either open work or an explicit decision not to do it.

Effort: `S` ≈ under a day, `M` ≈ a few days, `L` ≈ a week or more. "Done when"
is the acceptance criterion; if it cannot be written that way, the item is not
ready to be scheduled.

## 0.5 — the next four, in this order

The order is not aesthetic. Each of the four is something that **breaks** in
production today, and none of them is a new feature.

### 1. Multi-collection support — ✅ shipped in 0.5.0

`COLLECTIONS="<id>:<label>,…"` (first entry default), MCP `collection` argument
accepted as label or id and named in the tool descriptions, `vault_store`
requires it once there are several, requests and clones remember their
collection, the wizard exposes a checklist. See
[CHANGELOG.md](../CHANGELOG.md) and [the design](design/multi-collection.md).

Still open: per-collection policy (which collection accepts `vault_store`, which
needs a second approver) — that was always 0.6, and it is now the *only*
collection-shaped item left.

### 1b. PWA-held vault key — ✅ shipped in 0.5.0

`auth_mode="pwa"`: the key lives in the browser (IndexedDB, non-extractable signing
key) and is lent to the process for `GATE_UNLOCK_MINUTES` through a one-shot
challenge (ECDSA P-256 signature; ECDH → HKDF → AES-GCM wrap to a per-process key).
`/ui/lock` clears it; recovery is `/setup` on the LAN with the master password.
B3 shipped too: `/ui/unlock` can wrap the stored key with a WebAuthn PRF secret, so
the key cannot be unwrapped without a fingerprint/face/PIN check. It is opt-in per
browser because PRF support is uneven (Chrome Android ok, Safari only from 18); the
page says so when it is unavailable.

### 2. Backup and restore of gate state — `M`

Everything worth keeping is a file in `/data`: `setup.json` (secrets),
`devices.jsonl`, `requests.jsonl`, `push_subs.jsonl`, `vapid.json`. Today the only
way out is `tar`. Losing `devices.jsonl` means every phone has to be re-bound, and
`vapid.json` loss silently invalidates every subscription.

- `GET /ui/export` — one archive: the ledger, devices, push subscriptions and the
  *non-secret* half of `setup.json` (host, email, ids, modes, labels). Secrets are
  never in the export.
- `GET /ui/export?secrets=1` — same archive with `setup.json` (password or user
  key) and `vapid.json`, encrypted with a passphrase the operator types; refuse
  unencrypted secrets.
- `POST /ui/import` — restore behind the console password plus the typed word
  `恢复`; imports are additive by id, never overwrite a live device silently.
- `vapid.json` and `setup.json` writes stay atomic; both are listed in the
  operations section of both READMEs.

**Done when:** export → wipe `/data` → import restores devices, ledger and
subscriptions, a previously bound phone still receives a push, and a secrets
export without a passphrase is rejected.

### 3. Login rate limiting — `S`

`/ui/login` and `/ui/init` accept unlimited attempts; `/approve` accepts unlimited
bad signatures. The password is checked before anything throttles it, so the
console is guessable at network speed.

- Per-IP and per-user counters with exponential backoff: 5 failures → 30 s, 10 →
  5 min, 20 → 1 h; a success clears the counter.
- Applies to `/ui/login`, `/ui/init`, `/ui/authorize`, `/ui/reset` and bad
  `/approve` signatures. `/healthz` is untouched.
- Failures are logged with the source IP and the counter value (never the secret).
- In-memory only; a restart clears it (documented, not a bug).

**Done when:** `flows.sh` proves 5 bad passwords → 429, the 6th correct password
still refused while the window is open, and a different IP is unaffected.

### 4. Rotation of the gate's own keys — `S/M` · shipped

`APPROVE_SECRET` signs every approval link; the gate token (`GATE_TOKEN`) is a
bearer credential. Rotating either today means editing `.env` and restarting, with
no way to see what breaks.

- ✅ `/ui/rotate` — done, see below. Was: rotate `APPROVE_SECRET` or the gate token, behind the console
  password and a typed `轮换`.
- Before rotating, list what becomes invalid: N pending links, N issued gate
  tokens, N devices.
- Pending links after rotation answer `410 Gone` with a page that says the key was
  rotated (not "invalid signature"), and a new request can be filed immediately.
- Console sessions survive a rotation (they are signed with the same secret but
  carry their own expiry — if that is not separable, document that rotation logs
  everyone out, and make the page say so before it happens).

**Done when:** rotate → old approval link 410 with the rotation wording, new
request works, `/healthz` still 200, and the console session behaviour matches
whatever the page warned about.

**Shipped (0.5.x).** `POST /ui/rotate` + the 安全 · 密钥轮换 panel; `flows.sh`
scenario 8 drives it end to end (168 assertions). Two behaviours differ from the
sketch above, on purpose:

- Sessions: the first rotation mints `session_secret`, so rotating the approval
  secret no longer signs out every console. The *first* rotation still asks for a
  relogin (`relogin:true`) because sessions were riding on the old secret; later
  ones return `relogin:false` and keep the session alive.
- 410 vs 403: a link signed with a retired secret answers 410 only while its
  request is still `pending`. Anything else gets the plain 403 — otherwise an
  attacker could probe which ids exist by reading the status code.
- Not done: the pre-rotation warning list (how many links/devices break). The
  page states the effects in prose instead; counting them needs the ledger query
  the console already has, so it is cheap to add.

## 0.6 — policy and reach, after 0.5

- [x] Per-term policy: `prefix:*` → `once | clone | deny`, from a file, shown on
      `/ui` as "生效规则". `M` · shipped, see CHANGELOG. `GATE_POLICY_FILE`
      (default `/data/policy.txt`), `<glob> <action>` per line with the deny-list's
      whole-name matcher and **first match wins**. `once`/`clone` are enforced in
      `decide_as` — an approval link minted before the file was tightened is
      refused — and the approval page only offers the allowed shapes; `deny`
      refuses inside `vault_get`/`vault_request` before a request row exists.
      Denying is never restricted by a rule about approving.
- [x] TTL per request type: `GATE_TTL_FILE` (default `/data/ttl.txt`),
      `<request|redeem|store> <seconds>` per line, overrides `REQUEST_TTL_SECONDS`
      and `ONCE_TTL_SECONDS` per kind and adds the `vault_store` bypass window
      (`store`; `0`/absent keeps writes open). `vault_redeem` now enforces the
      grant's `expires_at` — an expired `approved_once` is no longer redeemable.
      `S` · shipped, see CHANGELOG.
- [ ] Optional second approver for high-value items. `M`
- [x] Deny-list of item names the agent may never request. `S` · shipped, see
      CHANGELOG. `GATE_DENY_FILE` (default `/data/deny.txt`), one case-insensitive
      glob per line, matched against the **whole** item name; `*`/`?` only, so
      `prod-db-root` does not catch `prod-db-root-backup`. Refused in `vault_get`
      and `vault_request` *before* a request row exists or a human is paged, and
      the rule in force is listed on `/ui`. Still open: it does not cover
      `vault_store` (an agent storing a name it then cannot read would be a
      stranger loop than the one it closes — see the next item).
- [x] Structured audit export (`GET /ui/audit.csv`): one row per decision with
      id, four UTC timestamps, status, item, collection, agent, deciding channel
      and whether the grant was used. No secrets — columns are picked off named
      fields, so `reason` never ships. `S` · shipped, see CHANGELOG
- [ ] Structured logs (one JSON line per request: route, status, duration,
      request id; secrets never logged). `M`

## Blocked upstream — device mode (passwordless)

Design in [passwordless.md](passwordless.md); `auth_mode = "device"`. The
capability probe already ships: `/healthz` reports `passwordless.supported`, so an
operator learns *why* device mode is unavailable instead of getting a generic
login error.

Waiting on [vaultwarden#7034](https://github.com/dani-garcia/vaultwarden/pull/7034)
(trusted device verification) and [#7534](https://github.com/dani-garcia/vaultwarden/pull/7534)
(SSO trusted-device encryption), both open.

- [ ] Local device keypair (`device.key`, 0600) + register/approve flow reusing
      the push channel (`kind: "device"` in the ledger). `L`
- [ ] `KeySource::DeviceUnseal` runtime path, falling back to the three shipped
      modes when the endpoint is missing. `M`
- [ ] Revocation and rotation of the device key on `/ui/devices`. `S`

**Review date: 2026-09-01.** If #7034 has not merged by then, this section moves
to "not planned" and `auth_mode = "manual"` is declared the terminal answer: the
run is authorized from the console, the master password never touches disk, and
the operator types it once per restart.

## Not now (with the trigger that would change it)

| item | why not now | trigger |
| --- | --- | --- |
| Postgres backend | single-writer JSONL is enough for one operator; a database adds a migration surface and a failure mode | a second instance, or >10k requests/week, or concurrent writers |
| Helm chart | one compose file is the supported deployment | someone runs k8s |
| `token-agent` companion | minting short-lived gateway tokens presumes an IdP that already does it | IdP tokens shorter than a day |
| WebAuthn for the console | password + HMAC cookie + login gate is the current bar | a phishing attempt, or an enterprise ask |
| Telegram / Home Assistant channels | ntfy + Web Push already cover phone and desktop | a user who cannot install either |
| Rich push with the item's favicon | cosmetic; touching push again is the only reason to do it | next change to `push.rs` |
| Windows toast helper | Web Push + PWA covers Windows too | a desktop-only install with no browser session |

## Debt worth naming

- `scripts/e2e.sh` (live gate) and `scripts/flows.sh` (three containers) overlap;
  fold the first into the second. `S`
- The flow suite needs docker. A `tests/` crate with `reqwest` would run on
  Windows without it. `M`
- `setup.json` has no `schema_version`; the `*_reset` booleans are self-describing
  only to whoever last read the code. Add a version field and a migration note at
  the top of the file. `S`
- No upgrade guide: `docker compose pull && up -d` is what people do, and it is
  right, but the `setup.json`/ledger compatibility promise is unwritten. `S`
- `docs/images/*` predates the current design system. `S`

## Explicitly out of scope

- Any delete operation on the vault.
- Exposing the personal vault to agents, even behind approval.
- Storing secrets in the broker's database.
- Sending the master password to the browser for derivation (the rejected "B2"
  option): it makes the console a second place that sees the secret. The supported
  answers are `auth_mode = "manual"` with a per-run authorization, and device mode
  once upstream supports it.
- Multi-tenant hosting: one deployment serves one operator, one Vaultwarden
  account. Use separate deployments and separate collections (0.5) instead.
