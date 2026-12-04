import pathlib
import re

root = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate")


def patch(rel: str, old: str, new: str, count: int = 1) -> None:
    p = root / rel
    s = p.read_text(encoding="utf-8")
    assert s.count(old) == count, (rel, s.count(old), old[:60])
    p.write_text(s.replace(old, new), encoding="utf-8")


# ── .env.example ────────────────────────────────────────────────────────
patch(
    ".env.example",
    "RAUTHY_TOKEN_URL=https://auth.example.com/auth/v1/oidc/token",
    "RAUTHY_TOKEN_URL=https://auth.example.com/auth/v1/oidc/token",
)
patch(
    ".env.example",
    "# ── Token endpoint (optional) ──────────────────────────────────────────",
    """# ── Authentication: pick one of three ──────────────────────────────────
# 1) Shared token, no identity provider. Set GATE_TOKEN to a long random
#    string and hand the same value to every agent; GET /token returns it so
#    clients bootstrap the same way they would against an IdP.
GATE_TOKEN=
# 2) Rauthy/OIDC introspection (below): tokens are issued by the IdP and the
#    gate only verifies them.
# 3) Neither: the gate answers without auth and the reverse proxy is
#    responsible for authenticating callers.

# ── Approval push (optional) ────────────────────────────────────────────
# Run `warden-gate --gen-vapid` once and paste the two lines here. The public
# key is served at /push/vapid so the console PWA can subscribe.
VAPID_PRIVATE_KEY=
VAPID_SUBJECT=mailto:you@example.com
PUSH_TTL_SECONDS=300
PUSH_SUBS_FILE=/data/push_subs.jsonl

# ── Token endpoint (optional) ──────────────────────────────────────────""",
)

# ── compose: pass the new files through, nothing else changes ───────────
patch(
    "compose.yaml",
    '      - "127.0.0.1:3201:3201"',
    '      - "127.0.0.1:3201:3201"\n    # Push subscriptions live next to the request ledger in the same volume.\n    environment:\n      - PUSH_SUBS_FILE=/data/push_subs.jsonl',
)

# ── README.md ───────────────────────────────────────────────────────────
readme_en = """## Choosing an auth mode

The gate knows three states, decided by what you configure:

| Mode | Trigger | Who authenticates `/mcp` |
| --- | --- | --- |
| `idp` | `RAUTHY_TOKEN_URL` + `RAUTHY_INTROSPECT_URL` | the IdP, via introspection (cached 60 s, fail-closed 503) |
| `token` | `GATE_TOKEN` set, no IdP | the gate, by comparing a bearer token to the shared secret |
| `open` | neither | your reverse proxy — the gate trusts whoever reaches it |

`GET /healthz` reports the active mode, so a misconfigured deployment is one
curl away from being obvious. In `token` mode `GET /token` (internal listener)
returns the shared secret, which keeps the client flow identical to `idp` mode:
fetch a token from the LAN, then call `/mcp` with it. Replacing Rauthy with a
single environment variable is the whole point — a two-container homelab should
not need an OIDC provider to hand out one credential.

## Approval push

An approval nobody sees is a stalled agent, so `/approve` links can also arrive
as a Web Push notification:

- `warden-gate --gen-vapid` prints `VAPID_PRIVATE_KEY` / `VAPID_PUBLIC_KEY`.
- Open `/ui` over the LAN, install it as a PWA (iOS: Share → Add to Home
  Screen — Web Push only works from an installed app), then press **Enable
  push**. The service worker posts its subscription to `/push/subscribe`.
- When a tool call lands in `pending`, the gate sends `{title, body,
  request_id, url}` to every stored subscription. Tapping it opens
  `/approve?id=…&mode=ask`, which shows the three freshly signed buttons.
- Push is best-effort: a dead subscription (404/410) is dropped, and the
  request stays pending in `/ui` either way.

Encryption is implemented in-tree (RFC 8291 `aes128gcm` + ES256 VAPID) so the
image stays free of OpenSSL bindings; the payload never leaves the box in
plaintext, and the push service sees only ciphertext.

## Quick start"""

patch(
    "README.md",
    "## Quick start",
    readme_en,
)

patch(
    "README.md",
    """`0.3.0` — the Rust server is the product; push notifications and the PWA from the
Python era are on the [roadmap](docs/roadmap.md). Breaking changes are allowed
until `1.0`.""",
    """`0.4.0` — the Rust server is the product. Approval push (RFC 8291 + VAPID),
the console PWA and a shared-token mode that needs no identity provider are in.
Breaking changes are allowed until `1.0`.""",
)

# ── README.zh-CN.md ─────────────────────────────────────────────────────
readme_zh = """## 三种鉴权模式

门面有三种状态，取决于你配了什么：

| 模式 | 触发条件 | 谁校验 `/mcp` |
| --- | --- | --- |
| `idp` | 配了 `RAUTHY_TOKEN_URL` + `RAUTHY_INTROSPECT_URL` | IdP，走 introspection（缓存 60 秒，IdP 不可达即 503 拒绝） |
| `token` | 只配了 `GATE_TOKEN` | 门面自己比对 Bearer 与共享密钥 |
| `open` | 两个都没配 | 反代负责，门面信任任何到达的请求 |

`GET /healthz` 会报出当前模式，配错了 curl 一下就知道。`token` 模式下
`GET /token`（内网端口）直接返回那个共享密钥，客户端流程和 `idp` 模式完全一致：
先在内网取 token，再带它调 `/mcp`。把 Rauthy 换成一个环境变量正是这套设计的
目的——两台容器的家用环境不该为了发一个凭据而架一套 OIDC。

## 审批推送

没人看到的审批等于 agent 卡死，所以 `/approve` 链接也可以走 Web Push：

- `warden-gate --gen-vapid` 打印 `VAPID_PRIVATE_KEY` / `VAPID_PUBLIC_KEY`。
- 在内网打开 `/ui`，装成 PWA（iOS：分享 → 添加到主屏幕，未安装的应用收不到
  推送），点**开启推送**，service worker 会把订阅 POST 到 `/push/subscribe`。
- 有工具调用落到 `pending` 时，门面把 `{title, body, request_id, url}` 发给
  所有已存订阅。点通知打开 `/approve?id=…&mode=ask`，页面上是三个**重新签名**
  的按钮。
- 推送是尽力而为：订阅失效（404/410）会被剔除，请求本身仍然留在 `/ui` 里等。

加密在进程内实现（RFC 8291 `aes128gcm` + ES256 VAPID），镜像不需要 OpenSSL
绑定；载荷离开本机前就是密文，推送服务只看到一堆字节。

## 快速开始"""

patch(
    "README.zh-CN.md",
    "## 快速开始",
    readme_zh,
)

patch(
    "README.zh-CN.md",
    """`0.3.0`：Rust 服务是主线；推送与 PWA 保留在
[路线图](docs/roadmap.md)。`1.0` 之前允许破坏性变更。""",
    """`0.4.0`：Rust 服务是主线，审批推送（RFC 8291 + VAPID）、控制台 PWA 和不依赖
IdP 的共享密钥模式已经落地。`1.0` 之前允许破坏性变更。""",
)

# ── docs/deployment.md ──────────────────────────────────────────────────
dep = (root / "docs" / "deployment.md").read_text(encoding="utf-8")
dep += """
## Approval push

```bash
docker compose run --rm warden-gate /usr/local/bin/warden-gate --gen-vapid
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
| `idp` | `RAUTHY_TOKEN_URL`, `RAUTHY_INTROSPECT_URL`, `RAUTHY_CLIENT_ID`, `RAUTHY_CLIENT_SECRET` | you already run Rauthy/Keycloak and want per-client revocation |
| `open` | none | the reverse proxy already authenticates (mTLS, OIDC proxy, VPN only) |

`/healthz` echoes the active mode, and `/token` only exists on the internal
listener — the public port answers `404` for it in every mode.
"""
(root / "docs" / "deployment.md").write_text(dep, encoding="utf-8")

# ── CHANGELOG ───────────────────────────────────────────────────────────
ch = (root / "CHANGELOG.md").read_text(encoding="utf-8")
entry = """## [0.4.0] — 2026-12-03

### Added
- Web Push approvals: RFC 8291 `aes128gcm` encryption and ES256 VAPID are
  implemented in-tree (`src/push.rs`), so the image needs no OpenSSL bindings.
  `--gen-vapid` prints a key pair; `/push/*` manages subscriptions; a pending
  request notifies every device with a link to `/approve?mode=ask`.
- Console PWA: `/manifest.webmanifest`, `/sw.js`, `/icon.svg` and
  `/ui/push.js`, so the console installs to a home screen and can subscribe.
- Shared-token auth mode (`GATE_TOKEN`): `/mcp` verifies a bearer token without
  any identity provider, and `/token` serves the same value on the internal
  listener. `/healthz` reports `idp`, `token` or `open`.
- `PUSH_SUBS_FILE`, `PUSH_TTL_SECONDS`, `VAPID_PRIVATE_KEY`, `VAPID_SUBJECT`,
  `GATE_TOKEN` configuration, documented in `.env.example`.

### Changed
- `/token` answers `404` on the public listener in every mode; it is a LAN-only
  route by design.
- Startup log prints the resolved auth mode instead of only "edge".

"""
ch = ch.replace("# Changelog\n", "# Changelog\n\n" + entry, 1)
(root / "CHANGELOG.md").write_text(ch, encoding="utf-8")

# ── version bump ────────────────────────────────────────────────────────
patch("rust/Cargo.toml", 'version = "0.3.0"', 'version = "0.4.0"')

print("docs, env, compose, changelog, version updated")
