<div align="center">

# Lizen

**轻盈、极美、密码学加固的现代开源软件授权与验证引擎**

*基于 Rust + React 构建，单可执行文件仅 **6.16 MB**（内嵌完整仪表盘），零外部依赖开箱即用。*

[![CI](https://github.com/tianf1/Lizen/actions/workflows/ci.yml/badge.svg)](https://github.com/tianf1/Lizen/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/tianf1/Lizen?style=flat-square&color=0f172a)](https://github.com/tianf1/Lizen/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-2563eb?style=flat-square)](./LICENSE)
[![Binary](https://img.shields.io/badge/单文件-6.16%20MB-10b981?style=flat-square)](#本机实测体积与空载内存v01-发行构建)
[![Docker](https://img.shields.io/badge/Docker-12.68%20MiB-0ea5e9?style=flat-square)](./deploy/Dockerfile)
[![Rust](https://img.shields.io/badge/Rust-1.90%2B-ea580c?style=flat-square)](./Cargo.toml)

[English](./README.md) · [简体中文](./README.zh-CN.md) · [系统架构](./docs/architecture.md) · [加密通信协议](./docs/protocol.md) · [部署指南](./deploy/README.md) · [多语言 SDK](./sdks/README.md) · [版本路线图](./docs/roadmap.md)

<br />

<img src="./docs/assets/dashboard-overview.png" alt="Lizen 内嵌管理仪表盘" width="880" />

</div>

---

> **项目状态：`v0.1` 已发布可用。**
> 本页严格区分事实：**v0.1 已实装并验收通过**仅列出当前仓库真实具备且通过测试的能力；**v0.2 / v1.0 路线图规划**明确标注尚未实现或仅为占位 Crate 的模块，绝不夸大。

## 为什么选择 Lizen？

| 支柱 | 核心体验 |
|---|---|
| **轻（Light）** | 单一 Rust 可执行文件（去符号 Release 仅 **6.16 MB**，`distroless` 镜像仅 **12.68 MiB**），内置 SQLite WAL 与 React 前端——零外部依赖一键启动，亦可无缝切至 PostgreSQL 16 / MySQL 8.4。 |
| **美（Beautiful）** | 沿用 `shadcn/ui` 柔和极简控制台美学（`satnaing/shadcn-admin`），原生浅/深色切换、`⌘K` 命令面板、浏览器语言自动识别与一键 **中 / EN** 双语切换。 |
| **极安全（Secure）** | 仅采用现代标准密码学：**X25519** 临时会话协商、**HKDF-SHA256**、**ChaCha20-Poly1305** AEAD、**Ed25519** 响应与离线租约严格验签、心跳令牌滚动轮换、**TLS SPKI 证书锁定**、**Argon2id**、管理员强制 **TOTP 2FA** 与静态私钥信封加密。 |
| **零 Tokio 原生 SDK 核心** | 单一可审计 Rust 核心（`lizen-sdk-core`，零异步运行时、零 OpenSSL）对外提供标准 C ABI，薄封装覆盖 **C11 / C++17**、**Python 3.9+**、**C# / .NET 8** 与 **易语言（EPL）**。 |

---

## v0.1 已实装并验收通过的能力

| 模块 | v0.1 实际交付 |
|---|---|
| **Wire v1 加密网关** | `/v1/rpc` + `/v1/ws`：X25519 临时密钥协商、HKDF-SHA256 会话密钥派生、ChaCha20-Poly1305 AEAD、Ed25519 响应签名、时间戳 + Nonce 防重放、心跳令牌滚动轮换与带签名 `CLOCK_SKEW` 自动校时。 |
| **四种授权模式** | 按应用自由配置 `license_key`（单卡密）、`account`（注册 / 登录 / 卡密充值）、`hybrid`（混合）、`offline_lease`（离线租约）。 |
| **HWID 机器码绑定** | macOS / Linux / Windows 跨平台多因子本地加盐哈希采集，支持严格或加权容错匹配（默认 70% 阈值）、设备解绑与换绑扣时、多端并发策略（`reject_new` 拒新 / `evict_oldest` 顶号）。 |
| **离线租约** | 应用 Ed25519 私钥签名的 `LIZEN-LEASE-V1` 令牌，SDK 零联网本地验签并执行时钟回拨与 HWID 校验。 |
| **在线控制** | 加密 HTTP 心跳与 WebSocket 长连接、原子次数扣减、登出、管理员一键踢下线（跨语言 E2E 实测 WebSocket 推送 **11–35 ms**）。 |
| **三数据库** | SQLite（WAL，零外部依赖）、PostgreSQL 16、MySQL 8.4 同套 SeaORM 迁移脚本，跨库契约测试已纳入 CI 矩阵。 |
| **管理端安全与仪表盘** | Argon2id 密码哈希、首次登录强制扫码绑定 TOTP 2FA、`HttpOnly` 会话 Cookie、登录限流、只增审计日志、IP/CIDR/HWID/主体黑名单。内嵌 React 仪表盘（`rust-embed`，1.4 MB 静态资源）含总览、应用、卡密（批量铸造仅显一次明文 + 导出 TXT）、用户、会话、黑名单、审计、外观设置。 |
| **单二进制 CLI** | `lizen serve` / `init` / `migrate` / `keygen` / `doctor`（一键体检数据库、迁移、主密钥、管理员状态与内嵌前端）。 |
| **客户端 SDK** | 统一 `lizen-sdk-core` C ABI（16 个导出函数、13 个状态码），薄封装覆盖 **C11 / C++17**、**Python 3.9+**、**C# / .NET 8**、**易语言（EPL）**，附自动化 ABI 一致性校验与真实服务端跨语言联调。 |
| **部署与 CI/CD** | 多阶段 `distroless` 非 root 容器镜像（UID/GID 65532）、SQLite / PostgreSQL 16 / MySQL 8.4 三套 Compose、加固 systemd unit、宝塔 / Nginx HTTPS 反代模板、`install.sh`、`package-release.sh` 及 GitHub Actions 全链路 CI 与多平台发版流水线。 |

### 本机实测体积与空载内存（v0.1 发行构建）

在 macOS arm64 上通过 `bash deploy/package-release.sh --skip-web-install --out-dir /tmp/lizen-t09-release-test`（`--release --features embed-ui`、`lto = true`、`strip = true`、`opt-level = "z"`）实测：

| 指标 | 实测值 |
|---|---|
| 去符号 Release 单二进制体积（含内嵌前端） | **6.16 MB**（`6,463,632` 字节） |
| 完整 `distroless` Docker 镜像（`linux/arm64`，非 root） | **12.68 MiB**（`13,290,480` 字节；二进制层 `8.04 MB`） |
| `serve` 就绪后空载 RSS 内存（macOS arm64） | **约 9–76 MB**（macOS 会延迟回收文件页导致 RSS 波动；同轮物理 footprint 稳定约 67 MB） |

---

## 三分钟快速上手

### 方式 A — Docker Compose（默认 SQLite，零外部依赖）

```bash
git clone https://github.com/tianf1/Lizen.git && cd Lizen
cp deploy/.env.example deploy/.env

# 1. 生成主密钥并填入 deploy/.env 的 LIZEN_MASTER_KEY=
docker run --rm ghcr.io/tianf1/lizen:latest keygen
# （或先本地构建：docker build -f deploy/Dockerfile -t lizen:local . && docker run --rm lizen:local keygen）

# 2. 准备数据目录并交予容器非 root 用户 65532
mkdir -p deploy/data && sudo chown 65532:65532 deploy/data

# 3. 首次初始化（密码仅走环境变量，绝不进入命令行参数）
read -r -s LIZEN_INIT_PASSWORD && export LIZEN_INIT_PASSWORD
docker compose -f deploy/docker-compose.yml run --rm -e LIZEN_INIT_PASSWORD \
  lizen init --email admin@example.com
unset LIZEN_INIT_PASSWORD

# 4. 启动服务
docker compose -f deploy/docker-compose.yml up -d
# 访问 http://127.0.0.1:8080/ ，首次登录扫码绑定 TOTP 2FA
```

PostgreSQL 16 / MySQL 8.4 overlay、初始化顺序与安全加固说明见 [deploy/README.md](./deploy/README.md)。

### 方式 B — 从源码构建单文件二进制

```bash
bash deploy/package-release.sh --out-dir /tmp/lizen-dist
tar -xzf /tmp/lizen-dist/lizen-0.1.0-<host-target>.tar.gz
cd lizen-0.1.0-<host-target>

export LIZEN_MASTER_KEY="$(./lizen keygen)"
export LIZEN_DATABASE_URL="sqlite://$PWD/lizen.db?mode=rwc"
read -r -s LIZEN_INIT_PASSWORD && export LIZEN_INIT_PASSWORD
./lizen init --email admin@example.com
unset LIZEN_INIT_PASSWORD

./lizen doctor          # 确认 [OK] frontend: embedded
./lizen serve --cookie-secure=false   # 本地 HTTP 预览；生产 HTTPS 保持默认 true
```

### 方式 C — Linux systemd + 宝塔面板 / Nginx HTTPS 反代

```bash
# 在解压后的发行包目录执行
sudo bash deploy/install.sh --binary ./lizen --email admin@example.com
# 将 deploy/nginx-baota.conf 粘贴到宝塔 HTTPS 站点配置，替换 YOUR_DOMAIN 与证书路径，
# 在 /etc/lizen/lizen.env 开启 LIZEN_TRUST_PROXY=true 与 LIZEN_COOKIE_SECURE=true，
# 然后执行：sudo systemctl restart lizen
```

---

## 客户端 SDK

统一 Rust 核心（`crates/lizen-sdk-core`）导出 [`lizen_core.h`](./crates/lizen-sdk-core/include/lizen_core.h) 声明的稳定 C ABI，各语言薄封装不含重复加密或网络代码：

| 语言 | 最低版本 / 目标架构 | 接入文档 |
|---|---|---|
| C11 / C++17 | C11 / C++17 编译器、CMake ≥ 3.16（Header-only RAII） | [sdks/cpp/README.md](./sdks/cpp/README.md) |
| C# / .NET | .NET 8 SDK（兼容 NativeAOT，零第三方 NuGet 依赖） | [sdks/csharp/README.md](./sdks/csharp/README.md) |
| Python | Python 3.9+，仅标准库 `ctypes` | [sdks/python/README.md](./sdks/python/README.md) |
| 易语言（EPL） | Windows 32 位 x86 DLL（i686-pc-windows-msvc），cdecl | [sdks/epl/README.md](./sdks/epl/README.md) |

- SDK 总览与 ABI 契约：[sdks/README.md](./sdks/README.md)
- 自动化一致性校验与真实联调：`python3 sdks/verify_abi_parity.py` · `python3 sdks/run_e2e.py`

---

## v0.2 / v1.0 路线图规划（v0.1 尚未实现）

以下模块位于 [版本路线图](./docs/roadmap.md) 规划中，**并非 v0.1 可用能力**：

- **`v0.2` — `lizen-cloudfn` QuickJS 云函数与加密远程变量 / KV**：当前 Crate 仅为协议占位，v0.1 尚无沙箱运行时。
- **`v0.2` — 风控规则引擎与防刷**：热更新 IP 地理库、可配置规则、自动封禁与 PoW / 人机挑战（v0.1 已具备静态黑名单与登录限流）。
- **`v0.2` — API-First 生态**：细粒度开发者 API Key、OpenAPI 3.1、签名重试 Webhook、Prometheus `/metrics`、2FA 恢复码与多管理员成员 RBAC 页面。
- **`v1.0` — 支付与商品发卡页（`lizen-payments`）**：支付宝 / 微信支付 V3 / 易支付 / Stripe 驱动与极简发卡 Storefront（当前为占位 Crate）。
- **`v1.0` — 代理分销门户与复式资金账本**。
- **`v1.0` — Redis / Valkey 集群状态层**：v0.1 仅支持单机内存状态层；跨节点防重放与跨机 WebSocket 踢人规划于 v1.0。
- **`v1.0` — SaaS 多租户运营台**：配置保留 `platform` 模式枚举，自助注册、配额限流与平台运营后台规划于 v1.0。
- **v0.1 不含**：Passkey / WebAuthn（仅实现 TOTP）、Go / Java / Swift / Node.js SDK。

---

## 安全、文档与验证入口

- [SECURITY.md](./SECURITY.md) — 威胁模型、诚实的客户端防破解边界与漏洞披露流程
- [docs/client-hardening.md](./docs/client-hardening.md) — 防通用补丁与 DLL 劫持的四层纵深实践
- [docs/protocol.md](./docs/protocol.md) — Wire v1 加密握手、心跳、HWID 指纹与离线租约规范
- [docs/architecture.md](./docs/architecture.md) — Crate 依赖边界与单机 / 集群设计
- [docs/data-model.md](./docs/data-model.md) — SQLite / PostgreSQL / MySQL 统一数据模型
- 验证命令：`python3 deploy/verify-deploy.py` · `bash deploy/package-release.sh --skip-web-install --out-dir /tmp/lizen-t09-release-test` · `cargo test --workspace`

## 目录结构

```text
lizen/
├── crates/
│   ├── lizen-proto/       # Wire v1 密码学与 Ed25519 离线租约（零 IO、零异步运行时）
│   ├── lizen-domain/      # 主体/权益服务、HWID 匹配、授权、会话与管理员 2FA
│   ├── lizen-storage/     # SeaORM 实体、SQLite/PostgreSQL/MySQL 迁移与内存 StateStore
│   ├── lizen-cloudfn/     # v0.2 占位（QuickJS 沙箱规划中）
│   ├── lizen-payments/    # v1.0 占位（支付驱动规划中）
│   ├── lizen-server/      # 单文件 Axum HTTP/WS 服务、rust-embed 前端与 CLI
│   └── lizen-sdk-core/    # 零-tokio 客户端核心，导出 C ABI 与 include/lizen_core.h
├── sdks/                  # 薄封装：cpp、csharp、python、epl 及 ABI 校验/联调脚本
├── web/                   # 内嵌 React + Vite + TypeScript + shadcn/ui 仪表盘
├── deploy/                # distroless Dockerfile、Compose overlay、安装脚本、systemd、宝塔 Nginx
├── docs/                  # 架构、协议、数据模型、客户端硬化指南与路线图
└── .github/workflows/     # CI（Rust、PG/MySQL 矩阵、前端、三平台 SDK、Docker）与发版流水线
```

## 开源协议

本项目基于 [Apache License 2.0](./LICENSE) 开源。
