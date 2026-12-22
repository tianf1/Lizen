# Lizen 系统整体架构（System Architecture）

本文档定义 Lizen 的总体技术架构、模块依赖边界、单机/集群运行模式以及自托管/多租户平台双模式设计。

---

## 1. 设计优先级与工程指标

Lizen 严格遵循 **安全 > 轻 > 全** 的设计顺序：

| 指标维度 | 目标基线 |
|---|---|
| **交付产物** | 单一静态可执行文件（含内嵌 React 仪表盘与 SQLite 引擎），Linux 发行版体积目标 **25–45 MB** |
| **空载内存** | 单机 SQLite + 内存状态模式 **< 30 MB** |
| **启动时间** | 冷启动并完成数据库自动迁移 **< 500 ms** |
| **加密基线** | Ed25519 + X25519 + ChaCha20-Poly1305 + Argon2id + 信封加密（零弱算法历史包袱） |
| **数据库兼容** | 同一套 SeaORM 实体与迁移脚本原生支持 **SQLite / PostgreSQL / MySQL** |

---

## 2. 总体拓扑图

```mermaid
flowchart TD
    subgraph Clients["客户端与多语言 SDK"]
        App["C/C++ · C# · Python · 易语言应用"]
        SDK["lizen-sdk-core (Rust C-ABI 静态/动态库)"]
        App --> SDK
    end

    subgraph WebClients["浏览器端"]
        Admin["作者 / 平台 / 代理仪表盘"]
        Store["极简内置商品页 (可选)"]
    end

    subgraph Server["lizen 单文件服务端 (Axum + Tokio)"]
        Router["路由层：Client 加密网关 (HTTP/WS) · Admin REST · OpenAPI · Storefront"]
        Embed["rust-embed 静态前端资源 (Brotli/Gzip)"]
        Domain["lizen-domain (主体/权益/HWID/风控/复式账本)"]
        Proto["lizen-proto (加解密/验签/离线租约)"]
        CloudFn["lizen-cloudfn (QuickJS 有界线程池沙箱)"]
        Payments["lizen-payments (PaymentProvider Trait)"]
        Storage["lizen-storage (SeaORM + StateStore)"]

        Router --> Proto
        Router --> Embed
        Router --> Domain
        Domain --> CloudFn
        Domain --> Payments
        Domain --> Storage
    end

    subgraph External["外部设施（单机全可选）"]
        DB["SQLite (默认内嵌) / PostgreSQL / MySQL"]
        Redis["Redis / Valkey (仅多实例集群时配置)"]
        Gateways["支付宝 / 微信 V3 / 易支付 / Stripe"]
        Hooks["Webhook 消费者 (飞书/钉钉/Discord/业务服务)"]
    end

    SDK -- "HTTPS + Lizen Wire v1 (HTTP / WS)" --> Router
    Admin --> Router
    Store --> Router
    Storage --> DB
    Storage -. "Cluster Mode" .-> Redis
    Payments <--> Gateways
    Domain --> Hooks
```

---

## 3. Cargo Workspace 依赖边界

为保证代码高内聚、可独立审计且避免循环依赖，7 个核心 Crate 按严格单向依赖分层：

```mermaid
flowchart LR
    proto["lizen-proto (零 IO 纯协议与密码学)"]
    domain["lizen-domain (纯业务规则与接口 Trait)"]
    storage["lizen-storage (SeaORM + 内存/Redis StateStore)"]
    cloudfn["lizen-cloudfn (QuickJS 沙箱)"]
    payments["lizen-payments (支付驱动实现)"]
    server["lizen-server (Axum 装配与 CLI 入口)"]
    sdk["lizen-sdk-core (客户端 C-ABI 核心)"]

    sdk --> proto
    domain --> proto
    storage --> domain
    cloudfn --> domain
    payments --> domain
    server --> proto
    server --> domain
    server --> storage
    server --> cloudfn
    server --> payments
```

**关键约束：**
1. `lizen-proto` 不引入 `tokio`、`sqlx`、`axum` 或任何网络库，确保编译到 `lizen-sdk-core`（含 Windows x86/x64 易语言 DLL、macOS、Linux）时体积极小、零异步运行时污染。
2. 服务端与客户端共用 `lizen-proto` 的加解密与离线租约序列化代码，从编译期保证 100% 协议一致。

---

## 4. 自托管与平台（SaaS）双模式架构

同一份编译产物通过配置项 `server.mode = "self_hosted" | "platform"` 切换：

| 能力 | Self-Hosted 模式（默认） | Platform 模式（多租户 SaaS） |
|---|---|---|
| **Workspace 层级** | 首次启动自动创建唯一默认 Workspace，前端隐藏租户概念 | 开放开发者注册、邮箱验证与多 Workspace 切换 |
| **配额控制** | 无限制 | 按 Plan Tier 限制应用数、终端用户数、心跳 QPS、云函数调用次数 |
| **平台运营台** | 隐藏 | 开启 Platform SuperAdmin 视图（租户管理、套餐配置、全局审计） |
| **云函数出网权限** | 默认关闭，管理员可按应用开启 | 默认关闭，仅对指定套餐放行白名单域名 |
| **数据隔离** | 表级 `workspace_id` 字段依然存在，未来随时零成本升级为平台模式 | 所有查询强制注入 `workspace_id` 上下文守卫（Guard），杜绝越权访问 |

---

## 5. 状态层抽象（StateStore）与水平扩展

高频短期状态（防重放 Nonce、限流令牌桶、活跃在线会话索引、WebSocket 跨节点踢人广播、登录失败计数）不直接写死到关系数据库或 Redis，而是通过统一的异步 Trait `StateStore` 访问：

- **单机模式（`InMemoryStateStore`，默认）**：
  - 使用 `Moka`（带精确 TTL 淘汰）处理 Nonce 去重、限流与短期缓存；
  - 使用 `DashMap` + `tokio::sync::broadcast` 管理活跃会话与 WebSocket 实时下发指令；
  - 零外部依赖，单文件即刻上线。
- **集群模式（`RedisStateStore`）**：
  - 配置 `redis.url` 后自动启用（兼容 Redis / Valkey / Dragonfly）；
  - 使用原子 `SET NX PX` 做跨节点 Nonce 防重放，Lua 脚本做滑动窗口限流，`Pub/Sub` 实现跨实例 WebSocket 秒级踢人下线。

---

## 6. 后端并发与安全沙箱设计

### 6.1 双传输层复用（HTTP 心跳 + WebSocket）
- 每个应用可独立配置 `heartbeat_mode = "http" | "websocket"`。
- 两种传输层承载**完全相同的加密协议信封与指令模型**（`ok` / `kick` / `announcement` / `force_update` / `refresh_lease`）。
- 即使选择 WebSocket 模式，认证握手仍走标准加密信封，且服务端心跳超时兜底逻辑统一收敛到 `lizen-domain`。

### 6.2 QuickJS 云函数隔离执行
- QuickJS 是同步 C 引擎，绝不在 Tokio 异步工作线程直接运行。
- `lizen-cloudfn` 维护独立的有界同步线程池，每次调用从对象池获取干净上下文或新建短生命周期 Runtime：
  - 内存硬上限（默认 `8 MiB`，可配置上限 `32 MiB`）；
  - 通过中断回调实现 CPU 执行超时硬终止（默认 `100 ms`）；
  - 禁用全部文件系统、进程、原生模块与任意网络访问；
  - 仅注入受控宿主对象：`lizen.env`（当前应用远程变量）、`lizen.ctx`（已认证主体与权益只读快照）、`lizen.kv`（带命名空间与配额的受控 KV 读写）。

### 6.3 静态资源与前端内嵌
- `web/` 使用 React + Vite + TypeScript + shadcn/ui + Tailwind 构建为纯静态 SPA（含管理端 `/admin`、代理门户 `/agent`、可选商品页 `/shop`）。
- 发布构建时通过 `rust-embed` 打包进 `lizen-server`，开启预压缩（Brotli + Gzip）和内容哈希长缓存（`Cache-Control: public, max-age=31536000, immutable`），无需额外运行 Node.js。

---

## 7. 配置与部署形态

Lizen 遵循“零配置可试跑，环境变量可生产”的 12-Factor 原则：

1. **单文件裸机 / 宝塔面板**：下载单二进制文件，运行 `lizen serve`（未提供 `MASTER_KEY` 时开发模式自动提示并引导生成，`lizen init` 一键生成安全配置与初始管理员）。
2. **Docker / Compose**：基于 `distroless` 或 `scratch` 的多架构镜像（`linux/amd64`、`linux/arm64`），镜像体积 < 50 MB。
3. **CLI 子命令**：
   - `lizen serve` — 启动服务
   - `lizen init` — 初始化 `MASTER_KEY`、数据库与超级管理员
   - `lizen migrate` — 执行或检查数据库迁移
   - `lizen keygen` — 生成主密钥或轮换加密主密钥（Re-encrypt）
   - `lizen doctor` — 诊断数据库连接、SQLite WAL、时钟同步与反代配置
