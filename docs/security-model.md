# Security model

## Assets

| Asset | Where it lives | Exposure if the gate is compromised |
|---|---|---|
| Collection credentials | Vaultwarden (encrypted at rest, decrypted in-process by the gate) | Everything in that one collection. The personal vault stays behind the approval gate. |
| Approval HMAC key | `APPROVE_SECRET` env | Ability to mint approval links — but only for *existing* pending request ids. |
| Master password | `BW_PASSWORD` env (container only) | Rewrites the vault. Keep it out of your shell history and out of the repo. |
| Request metadata | `requests.jsonl` ledger | Item ids, names and reasons — never plaintext secrets. |

The gate never persists a secret: decrypted values live in the response that
returns them and nowhere else. Only `requests.jsonl` is written, and it stores ids
and names.

## Trust boundaries

There are two listeners, and the trust level differs:

- **public (`PORT`)** — the internet reaches it through the proxy. Only the MCP
  endpoint, the signed approval link and `/healthz` exist here.
- **internal (`GATE_INTERNAL_PORT`)** — bound to loopback and published by the
  proxy on a LAN/VPN-only path. `/token` and the console live here; on the
  public listener they are not routed at all.

Token handling: the gate never stores bearer tokens, only a 60 s introspection
verdict cache. The service token it mints for `/token` stays in memory and is
refreshed at 80 % of its lifetime; rotating `OIDC_CLIENT_SECRET` invalidates
it on the next mint.

1. **Agent ↔ broker** — authenticated by whatever terminates TLS in front of
   `/mcp` (bearer token, client certificate, VPN). The gate trusts that layer and
   scopes access by collection id only.
2. **gate ↔ Vaultwarden** — the API key plus the master password, over whatever
   scheme `BW_HOST` uses. Keep `BW_HOST` on a private network, or give it an
   internal TLS name; `GATE_TLS_INSECURE=1` exists for lab installs only.
3. **Owner ↔ gate** — `/ui` and `/healthz` must be reachable only from a trusted
   network. `/approve` is deliberately internet-reachable: the signature *is* the
   credential.
4. **Ledger ↔ container** — `/data/requests.jsonl` is the only writable state. It
   holds no secrets, so a volume backup is safe to keep.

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
- [ ] `APPROVE_SECRET` is a long random string and `.env` is `chmod 600`; the console
      password lives in `setup.json` (0600) and is set at `/ui/init`.
- [ ] `GATE_LOGIN_REQUIRE_INTERNAL=1` (the default) so a stolen console password still
      needs a network path to the IdP host.
- [ ] `GATE_SESSION_HOURS` is short enough for your taste; rotate `APPROVE_SECRET` to
      invalidate every outstanding session and approval link at once.
- [ ] VAPID private key generated locally, never committed.
- [ ] Rotate `APPROVE_SECRET` on a schedule; old links die with it.
- [ ] Rate-limit `/approve` (the gate's signature check is cheap, but log noise is not).
- [ ] Back up `requests.jsonl` if the audit trail matters; it contains metadata only.

## Threats considered

| Threat | Mitigation |
|---|---|
| Agent enumerates the whole vault | Only the configured collection is queried; personal hits require a request. |
| Agent fabricates an approval | Signature requires `APPROVE_SECRET`; the agent never sees it. |
| Replayed notification | 409 after the first decision. |
| Link leaked from a notification preview | 10-minute TTL, single use, audited. |
| Stolen `requests.jsonl` | Metadata only — no secrets, no session tokens. |
| Header injection in notification channels (legacy channel only) | Titles and action labels are fixed ASCII; item names travel in the body. |
| Push endpoint hijack | `aes128gcm` + VAPID; 404/410 subscriptions are pruned automatically. |

## Out of scope

- Protecting against a compromised Vaultwarden host — at that point
  the secrets are already readable.
- Multi-tenant isolation (one broker serves one owner and one collection).
- Device attestation for the PWA.
