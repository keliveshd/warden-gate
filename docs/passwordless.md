# 免口令方案规划（device-bound unlock）

状态：**待观察**。取决于 Vaultwarden 两个未合并 PR 的上游形态，本文只定设计与
接入点，不写死协议细节。落地前必须先读 PR 的最终 diff。

- [dani-garcia/vaultwarden#7034](https://github.com/dani-garcia/vaultwarden/pull/7034) — trusted device verification（新设备由已解锁设备批准）
- [dani-garcia/vaultwarden#7534](https://github.com/dani-garcia/vaultwarden/pull/7534) — SSO 登录的 trusted-device 加密（服务端保存 device-encrypted user key）

## 为什么现在的三种方案还不够

`account` / `key` / `manual`（见 `docs/deployment.md`）都要在某个时刻让一台机器
**持有能解开 userKey 的秘密**：口令派生密钥、user key 本身，或每次人工授权。
共同短板：

| 方案 | 谁持有密钥材料 | 代价 |
|---|---|---|
| `account` | SETUP_FILE 里的 gate 账号口令 | 口令落盘；轮换口令要重跑向导 |
| `key` | SETUP_FILE 里的 user key | 密钥副本无过期，一处泄露全泄 |
| `manual` | 只在内存，重启即失效 | 每次同步都要人；2FA 账号还要动态码 |

两个 PR 合并后，多出第四条路：**gate 成为一台受信设备**，密钥材料由服务器按设备
公钥加密下发，gate 只用「设备私钥」解封。设备私钥可以单独撤销、单独轮换，且
主口令从不出现在 gate 侧。

## 目标态

新增 `auth_mode = "device"`：

```
gate 首次启动
  ├─ 生成本地设备密钥对（X25519 用于解封，Ed25519 用于签名；存 0600）
  ├─ 注册设备：POST /devices（或 PR 定名的端点）带上公钥 + device_id
  ├─ 打印/推送一条「批准这台设备」的链接（复用现有审批台与 Web Push 通道）
  └─ 用户在一台已解锁的设备上点一次「批准」
        → 服务器把 userKey 用 gate 的公钥加密后交给它
        → gate 解封、落盘为 device-bound key，之后完全自动
运行期
  ├─ token：client_credentials（API key）或 device grant（PR 若提供）
  ├─ 解密：设备私钥解出 userKey → 现有 org key / item 解密路径不变
  └─ userKey 轮换：手机端改主口令会让旧 userKey 失效，gate 收到 401/mac mismatch 后
     自动回到「等待批准」状态，而不是默默失败
撤销
  ├─ 手机上「移除设备」→ 服务器标记 device 撤销 → gate 的请求被拒
  └─ gate 侧 `GATE_DEVICE_RESET=1` 删除本地私钥，重新走注册
```

关键点：**审批面完全复用现有链路**——推送订阅、签名审批链接、`/ui` 待审批列表
都已在位，不需要新的通知基础设施，只是把「批准一次访问」扩成「批准一台设备」。

## 与 #7534（SSO）的关系

SSO 版本里身份由 IdP 负责，服务器只保存 device-encrypted userKey。对 gate 而言
协议差异集中在一处：**从哪里拿 token**（OIDC device flow 或 client credentials）。
因此实现时把 `bw::Client` 的登录拆成两个可替换部件：

- `TokenSource`：`ApiKey` / `DeviceGrant` / `OidcDeviceFlow`
- `KeySource`：`Password` / `UserKey`（现有）/ `DeviceUnseal`（新）

`auth_mode` 只决定这两个部件的组合。这样 #7034 先合并（Vaultwarden 自托管可用）
和 #7534 后合并（需要 IdP）都能渐进接入，不会互相阻塞。

## 分阶段计划

1. **能力探测**（半天）：`bw::Client::capabilities()` 试打 PR 新端点，404 即视为
   未支持；`/healthz` 增加 `passwordless: {supported: bool}`。没有这一步，后续分支
   在生产上会以「神秘 404」告终。
2. **设备密钥与存储**（一天）：`device.key`（0600，与 SETUP_FILE 同目录），
   `~` 结构体 + 单测；不引入新依赖优先用 `x25519-dalek`/`ed25519-dalek`，否则用
   `rsa`（已在依赖里）。
3. **注册 + 批准回传**（两天）：注册端点、批准链接（`/approve?kind=device&id=…`）、
   把 device 批准并入 `Store` 的请求类型（现有 `Request` 加 `kind` 字段）。
4. **运行期解封**（一天）：`KeySource::DeviceUnseal`，失败路径回落到现有三方案并写
   一条审计（`device unseal failed → manual`）。
5. **撤销与轮换**（半天）：撤销检测（401/403 特征）、自动回到待批准、控制台
   `/ui/devices` 增加「本机设备」行（显示 device_id、批准时间、撤销按钮）。
6. **文档与向导**（半天）：向导第四张卡（`device`）；`docs/deployment.md` 补一节。

## 测试矩阵（做到可回归）

- 单测：密钥对序列化、解封失败（错公钥/篡改密文）、`capabilities()` 的 404 降级。
- 集成（scratch Vaultwarden + 打补丁镜像）：注册 → 批准 → 自动登录 → 撤销 → 拒绝。
- 回归：三方案在 device 能力缺失时必须逐字保持不变（`auth_mode` 不认识就报错，
  不猜测）。

## 风险与未知

- PR 可能改协议或只实现一部分（比如只做 SSO、不做自托管）；先探测再实现。
- 设备私钥是新的“长期秘密”，必须有撤销路径与轮换路径，否则安全性不如 `key` 模式。
- 用户改主口令会让 userKey 失效；需要明确的 UX（横幅提示“重新批准设备”）。
- SSO 路径要求 IdP 支持 device flow / device id 绑定，部署门槛高于当前 API key。

## 盯什么

- 两个 PR 的 diff 与 Vaultwarden release notes；
- `bitwarden/sdk` 的 `device_key.rs` 语义变化（它是协议事实来源）；
- Vaultwarden 是否把 device 批准限制在企业版特性下（若是，只能等社区实现）。
