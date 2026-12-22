<div align="center">

# Lizen

**轻盈、极美、全功能、极安全的现代开源软件授权与防篡改认证引擎**

*基于 Rust + React 构建，单可执行文件零依赖交付。*

[English](./README.md) · [简体中文](./README.zh-CN.md) · [系统架构](./docs/architecture.md) · [加密通信协议](./docs/protocol.md) · [核心数据模型](./docs/data-model.md) · [版本路线图](./docs/roadmap.md)

</div>

---

> **项目状态**：早期架构与工程规范阶段（正在推进 `v0.1` 核心实现）。

## 为什么做 Lizen？

现有的软件授权与验证方案长期存在割裂：
- 传统企业 IAM（如 Keycloak）笨重复杂，缺少软件授权刚需能力（卡密体系、机器码绑定、在线心跳、离线租约、云函数）。
- 传统网络验证系统普遍存在自创弱加密、老旧 PHP 架构、后台界面陈旧、部署和维护成本高等痛点。

**Lizen**（License + Zen）以 **安全 > 轻 > 全** 为第一原则，将现代密码学工程、极简视觉美学与完整的软件商业化基础设施融为一体：

| 核心特性 | 架构承诺 |
|---|---|
| **轻（Light）** | 单文件 Rust 二进制程序（内嵌 React 仪表盘，空载内存 < 30MB）。默认内置 SQLite 零依赖一键启动，无缝平滑切换 PostgreSQL / MySQL 与 Redis / Valkey 多机集群。 |
| **美（Beautiful）** | 对标 Linear / Vercel 极简高级感仪表盘（React + Vite + TypeScript + shadcn/ui + Tailwind），原生暗色模式、`⌘K` 命令面板、中英双语。 |
| **极安全（Secure）** | 仅采用现代标准密码学：**Ed25519** 响应签名、**X25519** 临时会话密钥协商、**ChaCha20-Poly1305** 加密、时间戳与 Nonce 防重放、心跳令牌滚动轮换、静态私钥信封加密落盘，以及管理员 Argon2id + TOTP/Passkey 双因素认证。 |
| **全（Complete）** | 统一“主体 + 权益”模型（每个应用自由切换单卡密、账号充值或混合模式）；v1 原生支持加密 HTTP 心跳与 WebSocket 长连接；多因子硬件指纹（严格/容错可配）与 Ed25519 离线租约；QuickJS 云函数与加密远程变量；规则风控引擎；复式流水账本代理分销；原生支付宝/微信/易支付/Stripe 支付驱动与可开关极简商品页；同一套代码支持个人自托管与多租户 SaaS 平台模式。 |

## 技术架构一览

- **服务端**：Rust（`Axum`、`Tokio`、`SeaORM`、`rust-embed`、`QuickJS`）
- **数据库**：同时兼容 **SQLite**（默认 WAL 模式）、**PostgreSQL**、**MySQL**
- **状态层**：单机默认纯内存（`Moka` + `DashMap`，零外部依赖）；集群部署无缝切换 **Redis / Valkey**
- **客户端 SDK**：统一的 Rust 核心库（`lizen-sdk-core`）对外提供标准 C ABI，v0.1 首发覆盖 **C/C++、C#/.NET、Python、易语言**，并完全公开通信协议规范
- **前端界面**：React + Vite + TypeScript + shadcn/ui + Tailwind（集成作者仪表盘、代理门户与可选极简商品页）

## 目录结构

```text
lizen/
├── crates/
│   ├── lizen-proto/       # 服务端与 SDK 共用的加密信封、协议序列化与离线租约
│   ├── lizen-domain/      # 核心领域模型：主体/权益、多因子 HWID、风控规则、复式账本
│   ├── lizen-storage/     # SeaORM 实体、三数据库迁移、内存/Redis 状态抽象层
│   ├── lizen-cloudfn/     # QuickJS 云函数沙箱与受控宿主 API
│   ├── lizen-payments/    # 统一支付驱动 Trait 及支付宝/微信/易支付/Stripe 实现
│   ├── lizen-server/      # 单文件 Axum HTTP/WS 服务入口、内嵌前端与 CLI
│   └── lizen-sdk-core/    # 客户端原生核心库（C ABI + cbindgen 头文件）
├── sdks/                  # 各语言薄封装 SDK（cpp / csharp / python / epl）
├── web/                   # 内嵌 React + shadcn/ui 前端应用
├── deploy/                # Docker、docker-compose、宝塔面板与 systemd 部署脚本
└── docs/                  # 系统架构、加密协议、数据模型与版本路线图文档
```

## 工程文档索引

- [系统整体架构（Architecture）](./docs/architecture.md) — 单文件部署、自托管/平台双模式与 Crate 依赖边界
- [防破解通信协议规范（Wire Protocol）](./docs/protocol.md) — 加密握手、HTTP/WS 双心跳、多因子机器码、离线租约与静态密钥保护
- [核心数据模型（Data Model）](./docs/data-model.md) — 兼容 SQLite / PostgreSQL / MySQL 的表结构与防并发资金账本设计
- [三阶段版本路线图（Roadmap）](./docs/roadmap.md) — `v0.1` → `v0.2` → `v1.0` 里程碑拆解与验收标准
- [客户端安全接入与防通用补丁指南（Client Hardening）](./docs/client-hardening.md) — 开源 SDK 防 DLL 劫持、防爆破补丁的四层纵深实践
- [安全策略与威胁模型（SECURITY）](./SECURITY.md) — 安全边界声明与漏洞披露流程

## 开源协议

本项目基于 [Apache License 2.0](./LICENSE) 开源。
