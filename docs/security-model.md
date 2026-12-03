# Security model

## Assets

| Asset | Where it lives | Exposure if the broker is compromised |
|---|---|---|
| Collection credentials | Vaultwarden (encrypted at rest, decrypted by warden-mcp) | Everything in that one collection. The personal vault stays behind the approval gate. |
| Approval HMAC key | `APPROVE_SECRET` env | Ability to mint approval links — but only for *existing* pending request ids. |
| Push subscription keys | `push_subs` table | Ability to send notifications to the owner's devices. |
| Request metadata | `requests` table | Item names and reasons, never plaintext secrets. |

The broker never persists a secret: `vault_redeem` fetches from the upstream on
demand and returns it over the MCP response.

## Trust boundaries

1. **Agent ↔ broker** — authenticated by whatever terminates TLS in front of
   `/mcp` (bearer token, client certificate, VPN). The broker trusts that layer and
   scopes access by collection id only.
2. **broker ↔ upstream** — plain HTTP on a private docker network. Do not publish
   `3005` to a host interface; the broker addresses `warden-mcp:3005` directly.
3. **Owner ↔ broker** — `/ui`, `/push/*` must be reachable only from a trusted
   network. `/approve` is deliberately internet-reachable: the signature *is* the
   credential.
4. **broker ↔ ntfy** — plain HTTP to a service you host yourself.

## Approval link design

```
sig = base64url(HMAC_SHA256(APPROVE_SECRET, "{rid}|{mode}|{exp}"))
/approve?rid=…&mode=once|clone|deny&exp=…&sig=…
```

- Bound to `rid`, so a link cannot be retargeted to another request.
- Bound to `mode`, so a "use once" link cannot be escalated to "clone".
- `exp` is absolute and checked against the server clock (default 600 s).
- Single use: the first successful decision flips the row out of `pending`; any
  further attempt returns 409.
- Rotation: changing `APPROVE_SECRET` invalidates every link instantly.

Residual risk: anyone who can read the notification (shoulder-surfing, a
compromised push endpoint) can approve. Mitigations: short TTL, single use, and an
audit row that records what was granted.

## Hardening checklist

- [ ] `/mcp` behind your IdP; verify a token issued to a different client is rejected.
- [ ] `/ui` and `/push/*` restricted to LAN/VPN (`allow`/`deny` in nginx).
- [ ] `3005` not published on the host; only the internal docker network.
- [ ] `UI_PASS` and `APPROVE_SECRET` are long random strings; `.env` is `chmod 600`.
- [ ] VAPID private key generated locally, never committed.
- [ ] ntfy topic is long and random; enable access control if exposed.
- [ ] Rate-limit `/approve` (the broker's signature check is cheap, but log noise is not).
- [ ] Back up `broker.db` if the audit trail matters; it contains metadata only.

## Threats considered

| Threat | Mitigation |
|---|---|
| Agent enumerates the whole vault | Only the configured collection is queried; personal hits require a request. |
| Agent fabricates an approval | Signature requires `APPROVE_SECRET`; the agent never sees it. |
| Replayed notification | 409 after the first decision. |
| Link leaked from a notification preview | 10-minute TTL, single use, audited. |
| Stolen `broker.db` | Metadata only — no secrets, no session tokens. |
| ntfy header injection / encoding bugs | Titles and action labels are fixed ASCII; item names travel in the body. |
| Push endpoint hijack | `aes128gcm` + VAPID; 404/410 subscriptions are pruned automatically. |

## Out of scope

- Protecting against a compromised `warden-mcp` or Vaultwarden host — at that point
  the secrets are already readable.
- Multi-tenant isolation (one broker serves one owner and one collection).
- Device attestation for the PWA.
