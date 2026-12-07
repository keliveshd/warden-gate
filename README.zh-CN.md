# warden-gate

[English](README.md) | **简体中文**

[![ci](https://github.com/keliveshd/warden-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/keliveshd/warden-gate/actions/workflows/ci.yml)

**给需要密码的 AI agent 加一道人工审批闸门。**

`warden-gate` 是一个 Rust 单二进制服务（一个容器，不依赖 `bw` CLI、Node 或任何上游
MCP server），直接讲 Bitwarden HTTP API，挡在
[Vaultwarden](https://github.com/dani-garcia/vaultwarden)（或 Bitwarden）与 agent 之间。

agent 看不见整个库，只能看见**一个组织集合**。当它索要的条目只存在于你的个人库里，
闸门不会交出去，而是生成一条**审批请求**，由你决定：

- **用一次** —— 一次性授权（默认 10 分钟），agent 只能兑换一次；
- **克隆进集合** —— 复制一份进共享集合，之后 agent 自动命中，不再询问；
- **拒绝**。

决定通过 **HMAC 签名链接**（`/approve?id=…&mode=…&exp=…&sig=…`）传递，通知里永远不会
携带登录态。

```
        ┌───────────┐   MCP/JSON   ┌──────────────────────┐   HTTPS   ┌──────────────┐
agent ─►│ warden-gate│ ───────────► │ Rust：加密 + 客户端   │ ────────► │  Vaultwarden │
        │            │              │  （本仓库，单进程）    │           │  (bw API)    │
        └─────┬──────┘              └──────────────────────┘           └──────────────┘
              │ 审批请求
              ├────────► Web Push / 签名链接 / /ui 控制台
              └────────► 一次性授权 → vault_redeem
```

## 为什么要设这道闸

因为"把密码库交给 agent"不是一个可以接受的爆炸半径。官方 Bitwarden MCP server 只支持
stdio，且文档明确写了不要暴露到网络；通用的密码库 MCP 则把整个账号的搜索、创建、移动、
删除全开。这道闸把它收窄成：

- **一个集合**就是 agent 的可见宇宙；
- **其余条目没有任何静默通道** —— 个人库里的东西必须你点头；
- **六个工具，没有删除原语** —— 销毁数据仍然是人去 Web 库里操作；
- **只追加的账本** —— 每次请求、决定、兑换各占一行 JSON。

---

## 界面预览

| 审批台 `/ui` —— 有哪些在等你 | 设备绑定 `/ui/devices` —— 一台手机一个 topic | 通知里那条链接 |
| --- | --- | --- |
| ![审批台](docs/images/console.png) | ![设备绑定](docs/images/devices.png) | ![手机上的审批页](docs/images/approve.png) |

三张截图全部是合成数据：域名一律 `*.example.com`，条目、agent、设备都是编的。截图早于
现在这套设计系统，实际界面会比截图更紧凑——布局和流程没变。注意审批台
最后一列——每条已处理的请求都记着*决定从哪来*（`ntfy:Pixel 9`、`web`），这是不搭 IdP 也能
拿到的审计线索。

最右边那张是签名链接的意义所在：它在一台没有 VPN、没有会话、没有控制台 Cookie 的手机上
照常打开——凭证就写在 URL 里，15 分钟过期，做完一次决定即作废。

## 快速开始（10 分钟）

### 0. 前置条件

| 需要的 | 从哪里来 |
| --- | --- |
| 可访问的 Vaultwarden / Bitwarden | 例如同机 `http://10.0.0.10:21080` |
| 一个**组织**加一个**集合** | Web 库 → 组织；两个 UUID 都能从地址栏拿到 |
| 账号的**个人 API 密钥** | Web 库 → 设置 → 安全 → 密钥 → API 密钥（`client_id` + `secret`） |
| 你的**主密码** | 只在启动时用一次，用于派生密钥，不出进程 |

账号必须是该组织的成员且有该集合的访问权——闸门以*你*的身份登录，然后收窄到那一个集合。

### 1. 配置

```bash
git clone https://github.com/keliveshd/warden-gate.git
cd warden-gate
cp .env.example .env
```

`.env` 里只填上游和集合，账号相关的东西交给首启向导问，不再写进 `.env`：

```ini
BW_HOST=http://10.0.0.10:21080          # 容器视角下的 Vaultwarden
ORG_ID=<组织 uuid>
COLLECTION_ID=<集合 uuid>               # 单个集合；或者用下一行
# COLLECTIONS=<uuid>:team,<uuid2>:db    # 多个集合，第一个是默认
APPROVE_SECRET=<openssl rand -base64 32>
PUBLIC_BASE=https://gate.example.com    # 推送载荷与链接里用的地址
```

然后打开 `http://<host>:3201/setup`。从内网访问不需要 token（这台机器本来就在信任边界
内）；从外网访问时，token 在 `/data/setup-token.txt` 里，也在启动日志里。向导会问你要用
哪种方式接 Vault：

| 模式 | 你交出什么 | 闸门留下什么 |
| --- | --- | --- |
| `account` | Vaultwarden 账号 + 主密码 | 主密码，写在 `setup.json`（0600） |
| `key` | 只有派生出的 `user_key` | 密钥，不存密码 |
| `pwa` | 浏览器里保存的 88 字符 `user_key`（只粘一次） | 磁盘上什么都不存；密钥在浏览器里，按需借给进程 `GATE_UNLOCK_MINUTES` 分钟 |

最后一行就是「服务器上没有密钥」的模式：密钥在 IndexedDB 里，每次解锁都签一个一次性挑战，
再用进程临时公钥加密回传（ECDH → HKDF → AES-GCM）。锁定、重启或超时即清零。清过浏览器数据后
的唯一恢复路径是连内网重走 `/setup`、用主口令重新派生。详见 [`docs/unlock.md`](docs/unlock.md)。

| `manual` | 什么都不交，需要时在 `/ui/authorize` 临时借 | 什么都不留，重启即忘 |

开着两步验证的账号没法无人值守登录：用它的**个人 API 密钥**（`client_id` + `secret`），
向导会连口令一起收。向导会先真登一次再落盘，然后自己重启进程——被拒时错误信息会指名原因
（`mac mismatch` = 主密码不对，`2fa` = 需要动态码，`400` = API 密钥被拒）。

其余都是可选项，[`.env.example`](.env.example) 内有逐项注释；完整变量表见
[`docs/rust-server.md`](docs/rust-server.md)。

### 2. 启动

```bash
docker compose up -d --build
curl -s localhost:3200/healthz | jq
```

```json
{
  "status": "ok",
  "upstream": "http://10.0.0.10:21080",
  "collections": [{ "label": "team", "default": true }, { "label": "db", "default": false }],
  "session": true,
  "pending": 0,
  "requests": 0,
  "listeners": { "public": 3200, "internal": 3201 },
  "auth": { "mode": "open", "note": "no bearer enforcement: the edge owns auth" },
  "push": { "enabled": false, "subs": 0 },
  "ntfy": { "enabled": false, "topic": "" },
  "devices": { "active": 0, "total": 0, "source": "GATE_DEVICES_FILE" },
  "passwordless": { "supported": [] },
  "setup": { "needed": false }
}
```

`session: true` 表示登录成功、集合密钥已解包。若是 `false`，看日志里
`login failed (will retry on first call)` 后面那句——通常是密码不对、账号还开着二次验证，
或者 API 密钥没生成。`setup.needed: true` 表示向导还没跑：`/mcp` 会故意回 503；
`passwordless.supported` 在上游可信设备 PR 合并前会一直是空数组，见
[`docs/passwordless.md`](docs/passwordless.md)。

### 3. 让 agent 连上来

MCP 端点是**无状态 JSON-RPC over HTTP POST**，路径 `/mcp`（`/sse` 是别名，同一个
handler）。没有 session id，也不需要维持 SSE 长连接。

**Claude Code**

```bash
claude mcp add --transport http warden-gate https://gate.example.com/mcp \
  --header "Authorization: Bearer <token>"
```

**DSH / 任何用 JSON 配置的客户端**

```json
{
  "mcpServers": {
    "warden-gate": {
      "type": "http",
      "url": "https://gate.example.com/mcp",
      "headers": { "Authorization": "Bearer <token>" }
    }
  }
}
```

**Cherry Studio**：设置 → MCP 服务器 → 添加 → 类型选 `streamableHttp`，URL 同上，
再加同一个 `Authorization` 头。

**裸测**（还没配鉴权时）：

```bash
curl -s localhost:3200/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | jq '.result.tools[].name'
```

那个 `<token>` 从哪来取决于鉴权模式，见[选择鉴权模式](#选择鉴权模式)。简单说：`idp`
与 `token` 两种模式都由**内网监听器**的 `GET /token` 发，所以客户端只需要能访问内网，
永远拿不到 IdP 的 client secret。

---

## 一次完整的往返

agent 要一个还不在集合里的条目。

```jsonc
// → tools/call vault_get {"term": "staging-db", "reason": "跑迁移"}
{
  "status": "pending",
  "request_id": "6b1f0c1e9a2d4f37",
  "expires_at": 1770000000,
  "candidates": 2,
  "message": "approval requested; poll vault_request_status"
}
```

手机响了（如果开了推送）。点开是 `/approve?id=…&mode=ask`，显示条目和三个按钮：
**用一次**、**克隆进集合**、**拒绝**。每个按钮都是当场新签的链接，不复用。

```jsonc
// → tools/call vault_request_status {"request_id": "6b1f0c1e9a2d4f37"}
{ "request_id": "6b1f0c1e9a2d4f37", "status": "approved_once", "expires_at": 1770000600 }

// → tools/call vault_redeem {"request_id": "6b1f0c1e9a2d4f37"}
{ "status": "used", "item": { "id": "…", "name": "staging-db", "username": "ops", "password": "…" } }
```

只能兑换一次——授权当场烧掉，再调返回
`{"status": "used", "message": "not redeemable in this state"}`。如果当时选的是**克隆**，
此后 `vault_search` 就能在集合里找到它，`vault_get` 直接返回并带
`"source": "collection"`，不再走审批。

## 工具

| 工具 | 参数 | 返回 |
| --- | --- | --- |
| `vault_search` | `query?`（子串，省略则列全部）、`collection?` | `{collection, count, results[{id,name,username}]}`，不含密码 |
| `vault_get` | `term`（名称或子串）、`collection?`、`reason?` | 命中 → `{source:"collection", item{…,password}}`；未命中 → `{status:"pending", request_id, candidates}`；两处都没有 → `{status:"not_found"}` |
| `vault_request` | `term`、`collection?`、`reason?` | 不先查集合，直接提申请 → `{status:"pending", request_id}` |
| `vault_request_status` | `request_id` | `{request_id, status, expires_at}` |
| `vault_redeem` | `request_id` | `approved_once` → `{status:"used", item{…}}`；`approved_clone` → `{status:"cloned"}` |
| `vault_store` | `name`、`password`、`username?`、`uri?`、`notes?`、`collection?` | `{status:"stored", id, collection}` |

`status` 取值：`pending`、`approved_once`、`approved_clone`、`used`、`cloned`、
`denied`、`expired`。没有 `delete`，也没有 `move`——这是设计，不是遗漏。

### 多个集合

同一组织下的多个集合可以一起读。工具描述会长成
`Collections: team (default), db. Pass \`collection\` to pick one.`，agent 一次
`tools/list` 就知道有哪些集合，不必额外往返。

- `collection` 接标签或 id，大小写不敏感；第一项是只读工具的默认值。
- 配置了多个之后，`vault_store` **必须**指定集合：写错集合是静默且昂贵的错误。
- 审批台每条记录都带集合标签，克隆落在申请原本所属的集合里。
- 这不是隔离：所有集合共用闸门持有的那一对凭据。要按集合最小权限，就得每个集合
  单独开一个闸门账号。

几个省时间的细节：

- 不存在 `reveal` 开关：集合命中一定给密码，个人库命中在批准前一定不给。
- `term` 模糊没关系：集合内取第一个匹配；个人库则在请求里记住你批准的那条 item id，
  批准哪条就兑换哪条。

## 审批：控制台、推送、链接

**控制台** —— `http://<host>:3201/ui`（仅内网监听器）。第一次访问会让你创建控制台账号
（`/ui/init`），之后用签名 cookie 会话登录，不再是浏览器 Basic 弹窗。忘了口令？
`/ui/reset` 需要当前口令加确认词「重置」，在那儿换掉，而不是去改文件。待批请求、候选条目、
agent 给的理由、实时倒计时、历史表都在这一页；每条的三个按钮就是通知里那三个签名链接。

**推送** —— 一条命令，一次点击：

```bash
docker compose exec warden-gate warden-gate --gen-vapid
# 把 VAPID_PRIVATE_KEY 与 VAPID_SUBJECT 写进 .env，重启
```

用手机在内网打开 `/ui` 并把它装成 PWA（iOS：分享 → 添加到主屏幕——Web Push 只在
已安装的应用里生效），然后点 **开启推送**。推送面板首次访问会自动展开，那个按钮就在眼前；
页面不是以已安装应用运行时，它也会直接说明。此后每条待批请求都会向所有订阅推送
`{title, body, request_id, url}`，`/ui/devices` 里的测试按钮会告诉你 Apple/Google 到底收没
收（`sent: 0` 加一条错误不是成功，界面不再假装成功）。失效订阅（404/410）会自动剔除；
推送失败不影响请求本身，它照样躺在 `/ui` 里。

加密在进程内实现（RFC 8291 `aes128gcm` + ES256 VAPID），镜像因此不带 OpenSSL 绑定，
推送服务只能看到密文。

**ntfy** —— 唯一**完全不需要 VPN** 的通道。闸门把请求发到 ntfy 主题，手机上的 ntfy App
走蜂窝网络收到，点开就是签名链接。不需要任何入站可达，也不需要账号：

```bash
NTFY_URL=https://ntfy.sh          # 或自建 ntfy
NTFY_TOPIC=warden-gate-<随机串>    # 把它当作凭据看待
NTFY_TOKEN=                       # 仅当主题开了 token 保护
```

通知里带条目名**和 agent 的申请理由**（`mcp wants prod-db — 迁移前的一致性校验`），
外加三个按钮（用一次 / 克隆 / 拒绝），本质都是签名 URL —— 和其他通道同一套 `/approve`
链接，所以点按钮是"做决定"，不是"登录"。理由会被压成一行并截断（推送 60 字、ntfy 90 字），
同样的文字也印在手机审批页上，不必在不知情的情况下点头。

### 绑定一台手机（每台设备一个 topic）

在内网端口的 `/ui/devices` 填个名字（主人可留空），就会得到 topic 和二维码。
二维码内容是 `ntfy://<host>/<topic>` 深链，用 ntfy 应用扫一下即可订阅，也可以手抄。

请求会带上发往的设备 id，所以通知只推给那台手机，`/ui` 的「来源」列会写明
`decided_by = ntfy:<名称>`。「吊销」立刻停发，「换 topic」让旧链接作废，清空
`NTFY_TOPIC` 则整条通道关闭。

控制台是一套手写的设计系统：样式在 `rust/static/app.css`（design token、深浅色、
44px 触控目标、`prefers-reduced-motion`），行为在 `app.js`/`theme.js`，页面是
`rust/templates/` 下的 askama 模板，`cargo build` 时编译进二进制。没有 CDN、没有框架、
没有前端构建步骤——改 `.html`、`make build` 即可。`/ui/kit` 是组件画廊，所有 class
都在那里出现一次；模板用了样式表里没有的 class 时，单测会让构建失败。
手机不开 VPN 也能渲染 `/approve`，因为那些页面公开且自带签名。详见 [docs/ui.md](docs/ui.md)。

## 选择鉴权模式

闸门按你配置了什么来决定，`/healthz` 会如实报告：

| 模式 | 触发条件 | `/mcp` 由谁鉴权 |
| --- | --- | --- |
| `idp` | 设了 `OIDC_ISSUER`（端点自动发现），或把两个 `OIDC_*` 端点写死 | IdP，走 introspection——判定缓存 `AUTH_CACHE_SECONDS`（60 秒），未知 token 401，IdP 不可达 503（fail-closed） |
| `token` | 设了 `GATE_TOKEN`，没配 IdP | 闸门自己比对共享密钥 |
| `open` | 两者都没有 | 你的反向代理——闸门信任任何能连到它的人 |

`idp` 模式下闸门还会铸造并缓存一个服务 token，用量到生命周期 **80%** 时才换新，调用方
不会拿到一个中途失效的 token；`GET /token?refresh=1` 强制换新。

**任何 OIDC 服务都行。** 设了 `OIDC_ISSUER` 后，闸门会读
`<issuer>/.well-known/openid-configuration`，从里面取 token 与 introspection 两个端点，
于是 Keycloak、Authentik、Zitadel、Kanidm、Auth0、Entra 还是 Rauthy，配法都一样：一个开了
client-credentials 的保密客户端。代码里没有任何按厂商分支的判断。发现失败时 `auth.mode`
报 `broken`，`/mcp` 返回 503，而不是悄悄退化成不鉴权。

**两个容器的家用环境、不想上 OIDC**：设一个足够长的随机 `GATE_TOKEN`，同一份值发给每个
agent，让它们照旧从 `GET /token` 引导。客户端流程完全一致，只多一个环境变量。

## 两个端口，其中一个很无聊

| 监听器 | 默认 | 路由 |
| --- | --- | --- |
| 公共 `PORT` | `3200` | `/mcp`、`/sse`、`/approve`、`/healthz`、`/sw.js`、`/manifest.webmanifest`、`/icon.svg` |
| 内网 `GATE_INTERNAL_PORT` | `3201` | `/setup`、`/token`、`/ui`、`/ui/init`、`/ui/reset`、`/ui/authorize`、`/ui/devices`、`/ui/approve`、`/ui/push.js`、`/push/*`、`/healthz`、`/debug/*`（需 `GATE_DEBUG=1`） |

公共监听器上根本没有 `/token` 与 `/ui`——它们在那里返回 `404`，这就少了一张要维护的
白名单。内网监听器应当只绑回环或私有地址。

**公共**端口的 `/healthz` 是脱敏的：`service_token` 只会输出 `{"cached": true}`；内网
那份才返回完整 token，因为客户端要靠它引导。

`GATE_INTERNAL_PORT=0` 会把两个路由表合并到单监听器，适合边缘已经隔离好端口的部署。
注意合并模式是一个端口：`/token` 与 `/ui` 会出现在这个端口上，必须在代理侧锁死。

## 反向代理

可直接改的 nginx vhost 在
[`deploy/nginx/warden-gate.conf.example`](deploy/nginx/warden-gate.conf.example)。要点：

- `/mcp` 与 `/sse` —— 对外，**保留** `Authorization` 头（闸门自己验）；
- `/approve`、`/sw.js`、`/manifest.webmanifest`、`/icon.svg` —— 对外，不加鉴权
  （签名本身就是鉴权）；
- `/ui`、`/token`、`/push/*` —— **绝不**对外，只从内网监听器转发，且只放行 LAN/VPN 网段；
- `/healthz` —— 任一端口皆可，无鉴权，暴露安全。

其余路径一律 `return 404`。

## 运维

```bash
docker compose logs -f --tail=100 warden-gate   # 启动三行：prelogin → login ok → listening
docker compose up -d --build                    # 升级
docker compose down                             # 停止（状态在卷里）
```

- **状态**：`GATE_DB`（`/data/requests.jsonl`）与 `PUSH_SUBS_FILE`
  （`/data/push_subs.jsonl`）都是只追加的 JSON 行；`/data/devices.jsonl` 是设备表，
  `/data/setup.json`（0600）存向导收的东西。备份它们，或者删卷重置。`/ui/reset` 用界面
  做同样的事，并保留一份 `setup.json.bak-<时间戳>`。
- **轮换** API 密钥/主密码：改 `.env`，`docker compose up -d --force-recreate`。
  轮换 `APPROVE_SECRET` 会让所有在途链接立刻失效。
- **吊销**所有 agent：换 `GATE_TOKEN` 即可。
- **健康度**：`curl -s localhost:3200/healthz`，值得报警的四个字段是 `session`、
  `auth.mode`、`pending`、`push.enabled`。
- **从 Python 版升级**：账本格式没变；停掉旧的 `vault-broker` 容器，镜像留着好回滚。

## 排障（短清单）

| 现象 | 多半是 |
| --- | --- |
| `session: false`，容器却健康 | `BW_PASSWORD` 错，或账号还开着二次验证——改用 API 密钥 |
| 有效 token 也 `/mcp` 401 | token 过期（idp）或 `GATE_TOKEN` 不一致（token 模式） |
| `/mcp` 503 | IdP 连不上——闸门故意 fail-closed |
| `vault_store` 报 `Invalid user cipher` | `encryptedFor` 不是账号 uuid（旧构建），升级 |
| 存进去了但 `vault_search` 看不到 | 集合成员关系缺失——闸门用 `collections_v2` 补挂，查日志那一行 |
| 收不到推送 | PWA 没装成应用（iOS），或 `VAPID_PRIVATE_KEY` 是空的 |
| 容器启动即退出 139 | 路由重复注册的合并 bug；升级，并在 `docker logs` 里找 `Overlapping method route` |
| 3200 上 `/ui` 404 | 设计如此——控制台在内网端口 |
| `/ui` 503 且显示「还差一步」 | 向导还没绑定 Vault——打开 `/setup` |
| 向导报 `mac mismatch` | 主密码不对（或首尾带了空格） |
| 向导报 `2fa` | 账号开着两步验证——改用它的 API 密钥 |
| 向导说 `/setup` 需要 token | 你是从内网之外访问的；token 在 `/data/setup-token.txt` |
| `409 这条审批已经过期` | 15 分钟的链接过期了；让 agent 重新提一次 |
| 推送测试显示 `sent: 0` | 订阅已失效（404/410）——在手机上重新开启推送 |

带真实报错原文的长清单：[`docs/troubleshooting.md`](docs/troubleshooting.md)。

## 仓库结构

```
rust/src/        服务本体：加密、bw 客户端、审批账本、mcp、oauth、push
rust/templates/  askama 页面（layout、login、init、reset、notice、console、devices、setup、kit）
rust/static/     app.css、app.js、theme.js、PWA 图标，由二进制提供
deploy/nginx/    vhost 示例与片段
docs/            架构、API、部署、安全模型、UI、排障
legacy/          Python 版 broker，作为语义参考保留
scripts/e2e.sh   对活体服务的端到端脚本
scripts/flows.sh 控制台/向导/审批黑盒流程套件（make flows，99 条断言）
tools/           开发辅助（假 IdP、推送冒烟、源码打包）
```

## 构建与测试

```bash
make build     # cargo build（debug）
make test      # cargo test，66 个测试
make flows     # 控制台/向导/审批黑盒流程套件（需要 docker）
make check     # cargo check --all-targets
make fmt       # cargo fmt
make image     # docker build，多阶段，成品约 91 MB
make publish   # REPO=you/warden-gate — 带检查的推送（DRY=1 只预览）
make test-legacy
```

镜像可以直接公开：运行时阶段只有一个二进制，跑在 `debian-slim` 上，uid 10001，
不含任何状态。`scripts/publish.sh` 在打 tag 前会验证这点（`/data` 必须为空、
镜像 `ENV` 里没有凭据、文件系统里没有 `setup.json`/`*.jsonl`）——见
[发布自己的镜像](docs/deployment.md#publishing-your-own-image)。`docker` workflow
在 `v*` tag 上构建 `amd64`+`arm64` 并对推上去的镜像做健康检查。

CI 跑 `fmt --check`、`clippy -D warnings`、`cargo test`（Linux/macOS/Windows），
legacy Python 套件（3.11–3.13），密钥扫描，以及容器冒烟。

Python 版实现保留在 [`legacy/python-broker/`](legacy/python-broker)——审批语义和最早的
27 个测试就是照着它写的。它需要
`pip install -r legacy/python-broker/broker/requirements-dev.txt`。

## 安全模型

- 只暴露一个集合；其余条目对 MCP 面完全不可见。
- 个人库条目只在主人明确决定后才放出。
- 一次性授权 600 秒过期，首次兑换即烧毁。
- 签名链接 900 秒过期、单次有效，HMAC 不对就 fail-closed。
- 任何秘密都不落盘；账本只存 id、名称与状态，从不存密码。
- 控制台会话是一枚 HMAC 签名的 cookie（默认 12 小时，`GATE_SESSION_HOURS` 可改）；
  脚本仍可用 Basic。登出清 cookie，要吊销全部会话就轮换 `APPROVE_SECRET`。
- `/setup` 在内网免 token，其他来源一律要 token；控制台账号、Vault 凭据与复位开关都住在
  `setup.json`（0600）里。
- `/ui/reset` 需要当前控制台口令**和**确认词，会留带时间戳的备份，没有会话根本进不去；
  其中只有 Vault 复位会碰 `/data`。
- `/mcp` 应当放在你的 IdP 后面。
- 没有删除工具。删除是人在 Web 库里做的事。

信任边界与威胁清单：[`docs/security-model.md`](docs/security-model.md)。

## 状态

`0.5.0`——Rust 版就是产品本体。审批推送（RFC 8291 + VAPID）、带自助账号与首启向导的
控制台 PWA、三种 Vault 接入模式（`account` / `key` / `manual`）、不需要身份提供方的共享
token 模式、以及脱敏后的公共 `/healthz` 都已就位。`1.0` 之前允许破坏性变更。

`auth_mode = "device"`（闸门自己变成 Vaultwarden 的可信设备、完全不持长期秘密）已设计并
接好探测，但卡在两个未合并的上游 PR——`/healthz` 会报告 `passwordless.supported`，
方案在 `docs/passwordless.md`。

路线图：[`docs/roadmap.md`](docs/roadmap.md)。

## 许可

MIT——见 [LICENSE](LICENSE)。
