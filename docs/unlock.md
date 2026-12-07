# Holding the vault key in the browser

`auth_mode="pwa"` moves the one secret this gate cannot work without — the 64-byte
user key — out of the container and into the browser, where it is handed over only
for the minutes you are actually using the vault.

```
        first run                          every unlock
  ┌──────────────────┐              ┌──────────────────────────────┐
  │ paste 88-char key│              │ GET /ui/unlock/challenge     │
  │ generate P-256   │              │  → nonce + ephemeral pubkey  │
  │ register pubkey  │              │ ECDH → HKDF → AES-GCM(key)   │
  └──────────────────┘              │ ECDSA sign nonce|device|ts   │
                                    │ POST /ui/unlock              │
                                    └──────────────────────────────┘
```

## Why it is shaped like this

The gate must hold the plaintext key while it decrypts items for an agent; there is
no way around that short of moving decryption into the client. What this mode
removes is **persistence**: a stolen disk, backup, or container image contains no
key material, and the running process forgets the key on a timer.

Sending the key as plain JSON over TLS would work but leaves it replayable in logs
and proxies. So the hand-over is bound to a **single-use challenge** and **encrypted
to a per-process key pair**:

| Step | Value |
| --- | --- |
| challenge | 32 hex chars, 60 s, one attempt |
| signature | ECDSA P-256 / SHA-256 over `unlock\|device\|nonce\|ts` |
| key wrap | ECDH(P-256) → HKDF-SHA256(salt=nonce, info=`wg-unlock-v1`) → AES-256-GCM, AAD=nonce |
| server key | regenerated at boot, never written down |
| memory TTL | `GATE_UNLOCK_MINUTES` (default 15) |

## Setting it up

1. `GATE_AUTH_MODE=pwa`, plus the usual `BW_HOST`, `ORG_ID`, `COLLECTIONS`,
   `APPROVE_SECRET`. No `BW_PASSWORD`, no `GATE_USER_KEY` on disk.
2. Produce the user key once, from a machine that can reach the vault:
   `/setup` in `key` mode prints it after the API key check, or copy it from
   an existing `setup.json`.
3. Open `/ui/unlock`, paste the key, click **在这台设备上登记并解锁**. The key
   stays in IndexedDB; the private signing half is non-extractable. In `key` mode
   the gate still has the key in its own `setup.json`, so the page offers
   **从这台 gate 取已保存的密钥，一步登记** — one tap fills it and registers. In
   `pwa` mode that button is absent because the server keeps no copy.
4. Approve agents as usual. The console shows `vault.unlocked` in `/healthz`.

## Recovery

A browser that lost its storage (iOS evicts PWA data, “clear site data”, new phone)
cannot unlock on its own. That is intentional: the recovery path is
**connect to the LAN, open `/setup`, derive again with the master password**, which
mints a new user key and a new device. Keep the master password in your own
password manager — this mode is designed so the gate never needs it.

## Fingerprint / face wrapping (B3)

The browser already keeps the key in IndexedDB, but IndexedDB is only as safe as the
unlocked phone. Press **启用系统认证保护本机密钥** on `/ui/unlock` and the key is
re-wrapped with a WebAuthn PRF secret:

1. `navigator.credentials.create` with `extensions.prf.eval.first = "warden-gate|unlock|v1"`
   makes a platform credential (fingerprint, face, or system PIN).
2. The authenticator returns a stable 32-byte secret *only after* that user check.
3. HKDF-SHA256(secret, salt = credential id, info = `['wg','keywrap','v1'].join('-')`) becomes an
   AES-256-GCM key; the stored `user_key` is replaced by `{iv, ct, credId}`.
4. Every later unlock runs `navigator.credentials.get` with the same PRF salt, so the
   key cannot be unwrapped without the system check.

If the browser has no PRF implementation the button reports it and the key stays in
the clear, which is what the page already warns about. Known-good: Chrome on Android
(14+) and Chrome/Edge on Windows and macOS with a platform authenticator. Safari
supports PRF from 18 — older versions fall back.

The device's ECDSA key is **not** the same credential: PRF wrapping protects the key
at rest, the signature is what the server verifies. Losing the credential means
re-running `/setup` on the LAN, same as losing the browser profile.

## What it does not protect against

- **Same-origin script injection.** If an attacker can run JS on the console
  origin, they can ask the browser for the key. Hence: no inline script, no CDN,
  `script-src 'self'`, askama auto-escaping.
- **An unlocked phone in someone else's hand.** WebAuthn wrapping is the next step
  (B3); it raises the bar to a local biometric check.
- **Agent misuse.** A valid MCP session can read whatever the collection allows
  while the vault is unlocked. That is policy work (0.6), not key storage.

## Verifying it

`scripts/unlock-e2e.mjs` plays the browser with Node's webcrypto: register → challenge
→ ECDH/HKDF/AES-GCM → ECDSA → unlock → replay (must fail) → healthz → lock.

```bash
BASE=http://127.0.0.1:18391 USER_NAME=admin USER_PASS=… USER_KEY=… \
  node scripts/unlock-e2e.mjs
```
