# warden-gate

[English](README.md) | **简体中文**

**给 AI agent 发密码之前，先让你点一下头。**

`warden-gate` 是一个单二进制的 MCP 服务：它挡在
[Vaultwarden](https://github.com/dani-garcia/vaultwarden)（或 Bitwarden）之前，
直接说 Bitwarden 的 HTTP API —— 不需要 `bw` CLI，不需要 Node，也没有第二个
MCP 容器要维护。

Agent 永远看不到整个库。它能看到的只有**一个组织集合**。当 agent 要的东西只
存在你**个人库**里时，门面不会直接交付，而是生成一条**申请**，由你决定：

- **只用一次**：一条限时（默认 10 分钟）、只能用一次的凭证，agent 兑换一次就作废；
- **克隆进集合**：把这条登录项复制进共享集合，此后 agent 自动命中，不再来问你；
- **拒绝**。

审批动作通过 **HMAC 签名链接**完成
（`/approve?id=…&mode=…&exp=…&sig=…`），通知里不含任何登录态。

```
        ┌───────────┐  MCP/JSON   ┌──────────────────────┐   HTTPS   ┌──────────────┐
agent ─►│ warden-gate│ ──────────► │ Rust：加解密 + 客户端 │ ────────► │  Vaultwarden │
        │            │             │  （本仓库，单进程）   │           │  (bw API)    │
        └─────┬──────┘             └──────────────────────┘           └──────────────┘
              │ 审批申请
              ├────────► 签名 /approve 链接（或 /ui 控制台）
              └────────► 一次性授权 → vault_redeem
```

## 为什么要在中间加一道门

因为“把密码管理器直接交给 agent”是个不可接受的爆炸半径。官方 Bitwarden MCP
只支持 stdio，文档明确写着不要暴露到网络上；而通用型 vault MCP 会把整个账号的
搜索、创建、移动、删除都暴露出去。`warden-gate` 把它收窄成：

- **一个集合**就是 agent 能看到的全部宇宙（`vault_search`、`vault_get`）；
- 其余条目**没有静默访问**——想用个人库的东西，得你点头；
- **没有删除能力**——六个工具，没有任何一个能销毁数据；
- **授权可追溯**——每次申请、决定、兑换都是追加账本里的一行。

## 六个工具

| 工具 | 作用 |
| --- | --- |
| `vault_search` | 列出集合里的名字与用户名（永不返回密码） |
| `vault_get` | 集合命中直接返回；个人库命中转成一条申请 |
| `vault_request` | 显式请求主人把某条个人登录共享进来 |
| `vault_request_status` | 查询单条申请的状态 |
| `vault_redeem` | 兑换“只用一次”的授权，拿回秘密 |
| `vault_store` | 往集合里写一条新的登录项 |

## 实现要点

服务启动时用**个人 API Key** 登录（`client_credentials`，所以 2FA 不会卡住无人值
守的容器），主密码只在本机用于派生主密钥，随后解开组织密钥，两者都只留在内存里。
条目字段按需用 AES-256-CBC + HMAC-SHA256 解密，落盘的只有审批账本
`requests.jsonl`。

几个踩过的坑，留在文档里省你时间：

- `POST /api/ciphers` 里的 `encryptedFor` 必须填**调用者自己的账号 uuid**，否则
  Vaultwarden 回 `Invalid user cipher`；
- 创建组织条目时 Vaultwarden 会**忽略** `collectionIds`，要紧接着用
  `POST /api/ciphers/{id}/collections_v2` 把条目挂进集合；
- API Key 只是绕开 2FA，`Key` 字段仍要用主密码派生的密钥解，两者缺一不可。

变量清单与加密细节见 [`docs/rust-server.md`](docs/rust-server.md)。

## 两个端口，其中一个只对内

`PORT`（3200）是允许对外的门面：`/mcp`、`/sse`、签名版 `/approve` 链接和
`/healthz`。`GATE_INTERNAL_PORT`（3201）承载攻击者最想要的东西——`/token`、
`/ui`、`/healthz`——只绑本机回环，除反代外无人可达。公开监听上根本不注册
`/token` 与 `/ui`，在那里访问直接 404，等于少了一份容易写错的放行名单。

只要设了 `RAUTHY_TOKEN_URL` 与 `RAUTHY_INTROSPECT_URL`，门就会自己验 token：

- `GET /token`（内网）签发一个 `client_credentials` token 并缓存，**用到生命周期的
  80%** 时自动换新，调用方永远拿不到"中途过期"的 token；`?refresh=1` 可强制换新。
- `/mcp` 会调 `POST …/introspect`，判定结果按 `AUTH_CACHE_SECONDS`（默认 60 秒）
  缓存。token 无效 → 401，IdP 不可达 → 503（fail-closed）。没配 IdP 时留在
  `edge` 模式，鉴权交给反代。

客户端因此这样用：从只对内网开放的 `/token` 取 token，放内存里，调 `/mcp` 时带
`Authorization: Bearer …`，将过期前再取——agent 手上不需要 IdP 的 client secret。

## 三种鉴权模式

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

## 快速开始

```bash
git clone https://github.com/keliveshd/warden-gate.git
cd warden-gate
cp .env.example .env      # 填 BW_HOST / BW_EMAIL / BW_PASSWORD / BW_CLIENTID,SECRET
                          # ORG_ID / COLLECTION_ID / UI_PASS / APPROVE_SECRET
docker compose up -d --build
curl -s localhost:3200/healthz
```

`/healthz` 不需要鉴权，只暴露集合元信息与会话状态。`/mcp` 请放在你自己的鉴权层后
面（mTLS、IdP、VPN 都行），门面假设调用方身份由边缘负责。

```bash
curl -s localhost:3200/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

## 构建与测试

```bash
make build     # cargo build
make test      # cargo test
make image     # 多阶段构建，最终镜像约 90 MB
```

早期的 Python 实现（带 Web Push 与 ntfy 的审批台）保留在
[`legacy/python-broker/`](legacy/python-broker)，作为审批语义的参考实现，附带 27
条测试。

## 安全模型

- 只暴露一个集合，MCP 面上看不到别的；
- 个人库条目必须经过你的一次明确决定；
- 一次性授权会过期（默认 600 秒），兑换即作废；
- 签名链接 900 秒过期、只能决策一次、HMAC 不对直接拒绝；
- 秘密不落盘，账本只记条目 id 与名称；
- 没有删除工具——要删去 Web 库里删。

## 状态

`0.4.0`：Rust 服务是主线，审批推送（RFC 8291 + VAPID）、控制台 PWA 和不依赖
IdP 的共享密钥模式已经落地。`1.0` 之前允许破坏性变更。

## 许可

MIT，见 [LICENSE](LICENSE)。
