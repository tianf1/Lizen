# Lizen 功能说明

本文档说明 Lizen `v0.1` 已落地的功能模块与策略行为。关于 `v0.2` 和 `v1.0` 规划内容，见 [docs/roadmap.md](./roadmap.md)。

---

## 1. 四种授权模式

每个应用可独立配置 `auth_mode`：

| 模式 | 终端用户认证方式 | 适用场景 |
|---|---|---|
| `license_key` | 直接使用卡密激活（无需注册账号）。 | 桌面工具、CLI 工具、插件、单卡密软件。 |
| `account` | 账号密码注册/登录，使用卡密为账号充值续费或增加次数。 | 会员制桌面软件、多卡密叠加续费工具。 |
| `hybrid` | 同一应用同时允许“直接卡密激活”和“账号登录/充值”。 | 从纯卡密平滑过渡到账号体系，或面向不同用户分层。 |
| `offline_lease` | 使用服务端签发的 `LIZEN-LEASE-V1` 离线租约在本地零联网验签。 | 内网软件、离线环境、政企私有化交付。 |

---

## 2. 卡密与权益体系

### 四种权益类型

批量铸造卡密时可按业务选择：

- **`duration`（时长卡）**：激活或充值后增加指定有效时长（`grant_duration_sec`）。
- **`usage_count`（次数卡）**：授予固定可用次数（`grant_uses`），客户端通过 `consume_usage` 原子扣减。
- **`permanent`（永久卡）**：不过期的永久权益。
- **`subscription`（订阅计划）**：按计划标识（`plan_code`）与周期管理时长权益。

### 卡密铸造与生命周期

- **批量铸造**：支持自定义前缀（`prefix`）、数量（`quantity`）、计划码（`plan_code`）、最大绑定设备数（`max_devices`）与最大并发在线数（`max_concurrent`）。
- **明文仅显一次**：卡密明文只在铸造完成时返回一次（控制台支持一键复制与导出 `.txt`），数据库仅保存加密哈希，无法逆向恢复。
- **状态管理**：支持 `unused` / `redeemed` / `frozen` / `revoked` 状态流转；冻结或吊销已兑换卡密时，可勾选同步吊销对应权益。

---

## 3. 设备绑定（HWID）与换绑策略

客户端 SDK 在本地采集跨平台硬件因子（macOS / Linux / Windows）并哈希后上报：

- **严格匹配（`strict`）**：要求硬件指纹因子完全一致。
- **容错模糊匹配（`fuzzy`）**：按权重与 `threshold_pct`（默认 `70%`）比对，避免用户更换网卡或硬盘等轻微硬件变动导致误拦。
- **设备上限与换绑扣时**：按权益限制 `max_devices`，按应用配置允许解绑次数上限（`unbind_max_count`）与每次解绑扣除时长（`unbind_deduct_sec`），抑制一码多人轮换共享；管理员也可在后台手动查看和解绑单个设备。

---

## 4. 在线会话与并发控制

### 心跳与长连接模式（`heartbeat_mode`）

- **`http_heartbeat`**：按 `heartbeat_interval_sec` 定时发送加密心跳。
- **`websocket`**：维持加密 WebSocket 长连接（`/v1/ws`），支持服务端即时下发指令。
- **`hybrid`**：同时支持 HTTP 心跳与 WebSocket 长连接。

### 多端并发策略（`concurrency_policy`）

当同一权益在线会话数达到 `max_concurrent` 上限时：

- **`reject_new`（拒新）**：拒绝新设备登录/激活，直到已有会话登出或过期。
- **`evict_oldest`（顶号）**：自动踢出最早的在线会话并放行新登录。

### 实时控制

- **一键踢下线**：管理员可在会话页直接踢掉任意在线连接，或在封禁用户时勾选同步踢出全部会话。WebSocket 客户端即时收到带签名的 `kick` 推送，HTTP 客户端在下次心跳收到 `SESSION_KICKED`。
- **令牌滚动轮换**：每次心跳原子轮换会话令牌，被截获或重放的旧令牌会立即失效。

---

## 5. 离线租约（`LIZEN-LEASE-V1`）

离线租约允许软件在完全断网环境下仅凭内置的应用 Ed25519 公钥完成授权校验：

- **两种签发方式**：
  1. 在线激活时由客户端顺带申请（`request_offline_lease=true`），有效期受应用 `offline_lease_max_sec` 限制。
  2. 管理员在后台为指定权益手动签发，可自定义绑定的 HWID 因子、有效时长（或永久租约 `allow_perpetual`）及功能标签（`features`）。
- **本地防篡改校验**：SDK 自动校验 Ed25519 签名、过期时间、HWID 匹配度以及单调时钟回拨（`high_water_ts` + `max_rollback_jitter_secs`），防止用户改系统时间绕过到期限制。

---

## 6. 应用版本与公告

每个应用支持配置基础运营元数据：

- `latest_version` 与 `min_supported_version`：用于客户端更新提示或最低版本强更判断。
- `download_url`：新版下载地址。
- `announcement_md`：支持 Markdown 的应用公告内容。

---

## 7. 安全与密码学

- **Wire v1 加密网关（`/v1/rpc`、`/v1/ws`）**：每次会话使用 X25519 临时密钥协商 + HKDF-SHA256 派生会话密钥 + ChaCha20-Poly1305 AEAD 加密载荷 + Ed25519 响应验签，内置时间戳/Nonce 防重放与带签名 `CLOCK_SKEW` 自动校时。详见 [docs/protocol.md](./protocol.md)。
- **TLS SPKI 证书锁定**：客户端 SDK 支持配置主/备 SPKI 哈希，防范中间人抓包。
- **静态私钥保护**：每个应用的签名与协商私钥均由 `LIZEN_MASTER_KEY` 进行信封加密存储，支持通过 `LIZEN_PREVIOUS_MASTER_KEYS` 平滑轮换主密钥。
- **管理员安全**：Argon2id 密码哈希、首次登录强制绑定 RFC 6238 TOTP 2FA（本地生成离线二维码）、`HttpOnly` 会话 Cookie 与登录限流。
- **客户端纵深加固**：防通用补丁与 DLL 劫持实践见 [docs/client-hardening.md](./client-hardening.md)，威胁模型边界见 [SECURITY.md](../SECURITY.md)。

---

## 8. 内嵌控制台与 CLI

### 管理后台页面

前端已通过 `rust-embed` 静态打包进单二进制中，无需单独部署 Nginx 托管前端：

- **总览（Overview）**：应用数、在线会话数、未用/已用卡密数、用户数、应用列表与近期审计动态。
- **应用（Apps）**：创建应用、复制 Ed25519/X25519 公钥，以及修改授权模式、心跳、HWID、并发、换绑、离线租约、版本与公告策略。
- **卡密（Keys）**：按应用/批次/状态筛选，批量铸造卡密（仅显一次明文 + 导出 TXT），冻结或吊销卡密。
- **用户（Users）**：查看注册账号与匿名卡密主体，查看权益与绑定设备、解绑设备、手动签发离线租约、冻结或封禁账号（可选同步踢下线）。
- **会话（Sessions）**：查看在线会话详情（传输模式、IP、客户端版本、轮换序号、最后心跳时间）并一键踢下线。
- **黑名单（Blacklist）**：配置全局或应用级黑名单，支持 `ip`、`cidr`、`hwid_factor`、`subject` 四种维度及过期时间与封禁原因。
- **审计（Audit）**：按时间倒序查看只增审计日志，支持按应用筛选。
- **外观与交互（Appearance）**：浅色/深色/跟随系统主题、`⌘K` 全局快捷搜索、中英双语切换。

### 单文件 CLI 命令

- `lizen keygen`：生成密码学随机主密钥（`LIZEN_MASTER_KEY`）。
- `lizen init --email <email>`：执行数据库迁移并初始化管理员账号（密码仅通过 `LIZEN_INIT_PASSWORD` 环境变量读取）。
- `lizen migrate`：执行待应用的 SeaORM 数据库迁移。
- `lizen doctor`：一键体检数据库连接、迁移状态、主密钥加解密自检、管理员初始化状态与内嵌前端完整性。
- `lizen serve`：启动 HTTP/WebSocket 网关与内嵌控制台。

---

## 9. 数据库与客户端 SDK

- **数据库**：默认 SQLite（WAL 模式，零外部依赖），同时兼容 PostgreSQL 16 与 MySQL 8.4，共用同一套 SeaORM 迁移脚本（[docs/data-model.md](./data-model.md)）。
- **多语言 SDK**：统一零 `tokio`、零 OpenSSL 的 Rust 核心（`lizen-sdk-core`），暴露 16 个 C ABI 函数，薄封装覆盖 **C11 / C++17**、**Python 3.9+**、**C# / .NET 8** 与 **易语言（EPL）**（[sdks/README.md](../sdks/README.md)）。
