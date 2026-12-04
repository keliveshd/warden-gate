import pathlib

root = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate")

# ---------- English README ----------
p = root / "README.md"
s = p.read_text(encoding="utf-8")

old = """**Signed link** — anything that can carry a URL works: a chat message, an ntfy topic,
a webhook. The link is valid for 15 minutes and dies after one use; a bad signature is
`403`, a replay is `409`.
"""
new = """**ntfy** — the channel that works with **no VPN at all**. The gate publishes to an ntfy
topic; your phone's ntfy app receives it over cellular, and tapping opens the signed
link. Nothing inbound has to be reachable and no account is involved:

```bash
NTFY_URL=https://ntfy.sh          # or your own ntfy server
NTFY_TOPIC=warden-gate-<random>   # treat this as the credential
NTFY_TOKEN=                       # only for token-protected topics
```

Notifications carry the item name plus three buttons (Use once / Clone / Deny) that are
plain signed URLs — the same `/approve` links as everything else, so a tapped button is
a decision, not a login.

**Signed link** — anything that can carry a URL works: a chat message, an ntfy topic,
a webhook. The link is valid for 15 minutes and dies after one use; a bad signature is
`403`, a replay is `409`.

> Reaching the gate from outside: `/approve` and the PWA files are already internet
> reachable on the public listener (the signature is the credential). If your phone is
> often off the VPN, publish them and let the **ntfy** channel do the waking — that path
> needs neither Netbird nor an open console.
"""
assert s.count(old) == 1
s = s.replace(old, new, 1)

old2 = '  "push": { "enabled": false, "subs": 0 }'
assert s.count(old2) == 1
s = s.replace(old2, '  "push": { "enabled": false, "subs": 0 },\n  "ntfy": { "enabled": false, "topic": "" }', 1)

s = s.replace(
    "| push never arrives | PWA not installed as an app (iOS), or `VAPID_PRIVATE_KEY` empty |",
    "| push never arrives | PWA not installed as an app (iOS), or `VAPID_PRIVATE_KEY` empty |\n| ntfy never arrives | `NTFY_TOPIC` empty, phone not subscribed to that exact topic, or the topic was rotated |",
    1,
)
p.write_text(s, encoding="utf-8")

# ---------- Chinese README ----------
p = root / "README.zh-CN.md"
t = p.read_text(encoding="utf-8")

oldc = """**签名链接** —— 任何能带 URL 的通道都行：聊天消息、ntfy 主题、webhook。链接 15 分钟
"""
i = t.find(oldc)
assert i > 0
# find the paragraph end (next blank line)
j = t.find("\n\n", i)
head = t[:i]
tail = t[j:]

newc = """**ntfy** —— 唯一**完全不需要 VPN** 的通道。闸门把请求发到 ntfy 主题，手机上的 ntfy App
走蜂窝网络收到，点开就是签名链接。不需要任何入站可达，也不需要账号：

```bash
NTFY_URL=https://ntfy.sh          # 或自建 ntfy
NTFY_TOPIC=warden-gate-<随机串>    # 把它当作凭据看待
NTFY_TOKEN=                       # 仅当主题开了 token 保护
```

通知里带条目名和三个按钮（用一次 / 克隆 / 拒绝），本质都是签名 URL —— 和其他通道
同一套 `/approve` 链接，所以点按钮是"做决定"，不是"登录"。

"""
t = head + newc + tail.lstrip("\n")

t = t.replace(
    '  "push": { "enabled": false, "subs": 0 }',
    '  "push": { "enabled": false, "subs": 0 },\n  "ntfy": { "enabled": false, "topic": "" }',
    1,
)
p.write_text(t, encoding="utf-8")
print("READMEs updated")
