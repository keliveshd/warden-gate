import pathlib

p = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\docs\roadmap.md")
s = p.read_text(encoding="utf-8")

old = """## 0.4 — notifications

- [ ] Home Assistant / Telegram / Matrix channels behind one `notify()` interface.
- [ ] Rich push with the item's URL favicon.
- [ ] Windows toast helper for desktop-only setups."""

new = """## 0.4 — notifications (shipped)

`src/push.rs` implements Web Push (RFC 8291 `aes128gcm` + ES256 VAPID) in-tree,
the console installs as a PWA, and `GATE_TOKEN` covers deployments that have no
identity provider.

- [x] Web Push approvals with per-request signing.
- [x] Console PWA (`/sw.js`, `/manifest.webmanifest`, `/ui/push.js`).
- [x] Shared-token auth mode (`/healthz` reports `idp` / `token` / `open`).
- [ ] Rich push with the item's URL favicon.
- [ ] Home Assistant / Telegram / Matrix channels behind one `notify()` interface.
- [ ] Windows toast helper for desktop-only setups."""

assert s.count(old) == 1
s = s.replace(old, new)

old_later = """- [ ] Rust `token-agent` companion (periodic credential refresh against an IdP) —
      prototyped, not part of this repo yet."""
new_later = """- [ ] `token-agent` companion (periodic credential refresh against an IdP) —
      prototyped as a separate crate, not part of this repo yet."""
assert s.count(old_later) == 1
s = s.replace(old_later, new_later)

p.write_text(s, encoding="utf-8")
print("roadmap updated")
