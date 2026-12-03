# Roadmap

Priorities are ordered; nothing here is a promise.

## 0.2 — ergonomics

- [ ] `vault_list_collections` so an operator can discover ids without the web vault.
- [ ] Structured audit export (`GET /ui/audit.csv`) for external logging.
- [ ] Per-agent identity: parse the forwarded token subject and store it in
      `requests.agent` instead of a client-supplied string.

## 0.3 — policy

_(0.2 shipped a configurable `COLLECTION_LABEL`.)_

- [ ] Per-term policy rules: always-once vs auto-clone, by name prefix.
- [ ] TTL per request type (`vault_store` bypass, `vault_redeem` window).
- [ ] Optional second approver (two-person rule) for high-value items.
- [ ] Deny-list of item names the agent may never request.

## 0.4 — notifications

- [ ] Home Assistant / Telegram / Matrix channels behind one `notify()` interface.
- [ ] Rich push with the item's URL favicon.
- [ ] Windows toast helper for desktop-only setups.

## Later

- [ ] Postgres backend for multi-instance deployments.
- [ ] Rust `token-agent` companion (periodic credential refresh against an IdP) —
      prototyped, not part of this repo yet.
- [ ] Helm chart.

## Explicitly out of scope

- Any delete operation on the vault.
- Exposing the personal vault to agents, even behind approval.
- Storing secrets in the broker's database.
