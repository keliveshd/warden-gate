# warden-gate

[English](README.md) | **简体中文**

**给 AI agent 发密码之前，先让你点一下头。**

`warden-gate` 是一个小型 MCP 服务，站在
[warden-mcp](https://github.com/icoretech/warden-mcp) 和
[Vaultwarden](https://github.com/dani-garcia/vaultwarden) / Bitwarden 之间。

Agent 看不到你整个密码库，它只能看见**一个组织集合**。当它要的东西只存在于你的
个人库里时，守卫不会直接给，而是生成一条**审批请求**并推到你手机上。你三选一：

- **只用一次** —— 默认 10 分钟有效的一次性授权，agent 只能兑换一次；
- **克隆进集合** —— 条目被复制进共享集合，之后 agent 自动命中，不再来问你；
- **拒绝**。

请求通过 **Web Push** 推给可安装的 PWA（iPhone 与桌面），并以**自托管 ntfy** 作为
第二条通道。每次同意/拒绝都走**短期 HMAC 签名链接**——通知里从不携带登录态。

```
         ┌────────────┐   MCP    ┌──────────────┐  MCP   ┌──────────────┐
 agent ──►      │ warden-gate │ ──────► │  warden-mcp  │ ─────►│ Vaultwarden  │
         │  （本仓库）  │         │   （上游）    │        │  （bw API）  │
         └──────┬───────┘         └──────────────┘        └──────────────┘
                │  审批请求
                ├──────────────► Web Push（PWA） ── 主人点按钮
                └──────────────► ntfy 主题        ── 主人点按钮
                                       │
                             签名 /approve 链接 ──► 守卫裁决
```

## 为什么不直接把密码库 MCP 暴露出去？

因为"把整个密码管理器交给 agent"这个爆炸半径不可接受。官方 Bitwarden MCP 只支持
stdio，文档里明写不得暴露到网络；通用的密码库 MCP 会对整个账号开放搜索、创建、
移动、删除。`warden-gate` 把它收敛成：

- **一个集合**就是 agent 的可见宇宙（`vault_search`、`vault_get`）；
- 其余条目**没有静默访问**——个人库里的东西必须由你决定；
- **没有删除原语**——对外只有六个工具，没有一个会销毁数据；
- **可审计的授权**——每次请求、裁决、兑换都是 SQLite 里的一行。

## 特性

- MCP over Streamable HTTP（无状态 JSON），任何能发 bearer token 的 MCP 客户端都能接。
- 六个工具：`vault_search`、`vault_get`、`vault_request`、`vault_request_status`、
  `vault_redeem`、`vault_store`。
- 一次性授权与克隆入集合授权，状态机拒绝重放。
- Web Push（VAPID）推送可安装 PWA，ntfy 作为第二通道。
- 签名审批链接：`HMAC_SHA256(APPROVE_SECRET, "rid|mode|exp")`，单次有效，首次裁决后
  重放返回 HTTP 409。
- 运行期零外部依赖：SQLite 存状态，纯 HTTP 连上游 MCP，VAPID 密钥自己生成。
- 自带 Dockerfile、compose 文件、nginx 片段与冒烟测试。

## 快速开始

```bash
git clone https://github.com/keliveshd/warden-gate.git
cd warden-gate
cp .env.example .env          # 填 ORG_ID / COLLECTION_ID / UI_PASS ...
python3 broker/gen-vapid.py >> .env
docker compose up -d --build
curl -s localhost:3200/healthz
```

你还需要一个守卫能访问到的 `warden-mcp` 实例（`UPSTREAM_URL`，默认
`http://warden-mcp:3005/sse`），以及一个终止 TLS、并把 `/mcp` 挡在你身份提供方之后
的 nginx（或任意反代）。详见 [docs/deployment.md](docs/deployment.md)。

最小 `.env`：

```ini
ORG_ID=00000000-0000-0000-0000-000000000000
COLLECTION_ID=00000000-0000-0000-0000-000000000000
UPSTREAM_URL=http://warden-mcp:3005/sse
UI_USER=owner
UI_PASS=change-me
PUBLIC_BASE=https://broker.example.com
APPROVE_SECRET=change-me-too
```

## 审批流程

1. Agent 调用 `vault_get { "term": "prod-db" }`。
2. 集合里命中 → 立即返回。
3. 集合里没有、但个人库里有 → 守卫创建请求、推送通知，并返回
   `{ "status": "pending", "request_id": "…" }`。
4. 你点**只用一次**或**克隆**，或者在内网打开 `/ui` 操作。
5. Agent 轮询 `vault_request_status`，状态变成 `approved_once` 后调用一次
   `vault_redeem`。

授权状态：`pending → approved_once → used` / `approved_clone` / `denied` /
`expired` / `clone_failed`。授权绑定的是请求 id 而不是词条名，因此改名后的条目
无法继承旧授权。

## 工具

| 工具 | 用途 |
|---|---|
| `vault_search` | 只在配置的集合内搜索。返回值只有条目名，不含秘密。 |
| `vault_get` | 按词条取用。集合命中直接给凭据；个人库命中则开启一条请求。 |
| `vault_request` | 显式为某个词条发起审批请求。 |
| `vault_request_status` | 轮询请求状态（`pending`/`approved_once`/`used`/`denied`/…）。 |
| `vault_redeem` | 用 `approved_once` 授权换取凭据，仅一次。 |
| `vault_store` | 直接往集合里创建条目（写入路径）。 |

完整的请求/响应结构：[docs/api.md](docs/api.md)。

## 通知

`/ui` 是可安装的 PWA。iPhone：用 Safari 打开，**添加到主屏幕**，再从主屏图标里点
*启用通知*（iOS 16.4+）。桌面：在 Edge/Chrome 地址栏里安装。

可选第二通道：`docker compose --profile notify up -d` 会起一个自托管 ntfy，手机订阅
`NTFY_TOPIC` 即可。ntfy 的 HTTP 头不支持非 ASCII，所以标题固定英文，条目名放在正文。

## 多语言

所有面向用户的字符串都在 [`broker/i18n.py`](broker/i18n.py)，`app.py` 里一个都没有。
内置 `zh`（默认）与 `en`，用 `BROKER_LANG` 切换。面向 agent 的载荷——工具名、JSON
键、状态值——两种语言下都保持英文，因为那是机器契约。

新增语言就是那个文件里加一张字典；缺键回落英文。`tests/test_i18n.py` 会在键表漂移、
翻译漏掉占位符、或文案重新写回 `app.py` 时失败。

## 安全姿态

完整威胁模型见 [docs/security-model.md](docs/security-model.md)。简述：

- 守卫假定网络边缘已经认证了 MCP 调用方（bearer token、mTLS、VPN——由你决定），
  它自己只负责集合作用域；
- `/ui` 与 `/push/*` 必须留在可信网络内；
- `/approve` 故意允许公网可达，因为签名**就是**凭证——10 分钟过期、单次有效、重放
  返回 409；
- SQLite 只存请求元数据，从不存明文秘密；
- 轮换 `APPROVE_SECRET` 会让所有在途审批链接立即失效。

## 状态

Pre-1.0。MCP 接口与授权状态机已经足够稳定，可以在家里长期跑；小版本之间 API 仍可能
变化。见 [CHANGELOG.md](CHANGELOG.md) 与 [docs/roadmap.md](docs/roadmap.md)。

## 许可证

MIT —— 见 [LICENSE](LICENSE)。
