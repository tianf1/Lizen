<div align="center">

# Lizen

**轻盈、极美、全功能、极安全的现代开源软件授权与防篡改认证引擎**

*基于 Rust + React 构建，单可执行文件零依赖交付。*

[English](./README.md) · [简体中文](./README.zh-CN.md) · [系统架构](./docs/architecture.md) · [加密通信协议](./docs/protocol.md) · [核心数据模型](./docs/data-model.md) · [版本路线图](./docs/roadmap.md) · [部署指南](./deploy/README.md)

</div>

---

> **项目状态：`v0.1` 已发布可用。**
> 本页严格区分事实：**v0.1 已实装并验收通过** 一节只列出当前仓库真实具备的能力；**v0.2 / v1.0 路线图规划** 一节明确标注尚未实现或仅为占位 Crate 的模块，绝不夸大。

## v0.1 已实装并验收通过的能力

| 模块 | v0.1 实际交付 |
|---|---|
| **Wire v1 加密网关** | `/v1/rpc` + `/v1/ws`：X25519 临时密钥协商、HKDF-SHA256 会话密钥派生、ChaCha20-Poly1305 AEAD、Ed25519 响应签名、时间戳 + Nonce 防重放、心跳令牌滚动轮换。 |
| **四种授权模式** | 每个应用可独立选择 `license_key`（单卡密）、`account`（注册 / 登录 / 卡密充值）、`hybrid`（混合）、`offline_lease`（离线租约）。 |
| **HWID 机器码绑定** | 严格匹配或加权容错匹配（默认阈值 70 %，可按因子配置权重）、设备绑定 / 解绑、并发策略（`reject_new` 拒新 / `evict_oldest` 顶号）。 |
| **离线租约** | 应用 Ed25519 私钥签名的 `LIZEN-LEASE-V1` 令牌，SDK 本地验签并校验时钟回拨与 HWID。 |
| **在线控制** | 加密 HTTP 心跳与 WebSocket 长连接、次数扣减、登出、一键踢下线（E2E 实测 WebSocket 推送 < 500 ms）。 |
| **三数据库** | SQLite（WAL，零外部依赖）、PostgreSQL 16、MySQL 8.4，SeaORM 迁移；跨库契约测试已纳入 CI 矩阵。 |
| **管理端安全与仪表盘** | Argon2id 密码哈希、首次登录强制绑定 TOTP 二次验证、HttpOnly 会话 Cookie、登录限流、审计日志、IP/CIDR/HWID/主体黑名单。内嵌 React 仪表盘（`rust-embed`）含总览、应用、卡密、用户、会话、黑名单、审计、设置页面，原生中英双语。 |
| **单二进制 CLI** | `lizen serve` / `init` / `migrate` / `keygen` / `doctor`；`doctor` 检查数据库、迁移、主密钥自检、管理员初始化状态与内嵌前端。 |
| **客户端 SDK** | 统一 Rust 核心（`lizen-sdk-core`）提供稳定 C ABI（16 个导出函数），薄封装覆盖 **C11 / C++17**、**Python 3.9+**、**C# / .NET 8**、**易语言（EPL）**，含跨语言真实服务端 E2E。 |
| **部署交付** | 多阶段 `distroless` 非 root 容器镜像（UID/GID 65532）、SQLite / PostgreSQL 16 / MySQL 8.4 三套 Compose 编排、最小权限 systemd unit、宝塔 / Nginx HTTPS 反代模板、`install.sh`（隐藏输入或 `LIZEN_INIT_PASSWORD` 环境变量）、`package-release.sh`（SHA-256 校验与打包二进制自检）。 |
| **CI / 发布流水线** | GitHub Actions：fmt、clippy、依赖边界守卫、全量测试、PostgreSQL 16 + MySQL 8.4 存储矩阵、前端构建 + `embed-ui`、三操作系统 SDK 矩阵、部署检查 + Docker 构建；Tag 触发的多目标发行包与多架构 GHCR 镜像工作流。 |

### 本机实测体积与空载内存（v0.1 发行构建）

在 macOS arm64（`aarch64-apple-darwin`，rustc 1.100.1） 上执行 `bash deploy/package-release.sh --skip-web-install --out-dir /tmp/lizen-t09-release-test`，对解压出的 `lizen-0.1.0-<target>` 单二进制（`--release --features embed-ui`）实测：

| 指标 | 实测值 |
|---|---|
| 去符号 Release 单二进制体积 | **6.16 MB**（6,463,632 字节） |
| `serve` 就绪后空载 RSS 内存（内嵌仪表盘） | **约 9–76 MB**（macOS 多次实测波动；验收记录的一次实测为 **74.34 MB** / 76,128 KB；页面回收时 RSS 可降至约 9–34 MB，物理 footprint 稳定约 67 MB） |

以上为本机实测值，不代表所有平台完全一致；请在自己的目标平台重新运行打包脚本复现。空载 RSS 受平台分配器、libc 与启用特性影响，此处如实记录实测值，不作夸大宣传。

## v0.2 / v1.0 路线图规划（v0.1 尚未实现）

以下模块位于 [路线图](./docs/roadmap.md) 中，**并非 v0.1 可用能力**：

- **`v0.2` — `lizen-cloudfn` QuickJS 云函数**与加密远程变量 / KV：当前 Crate 仅为占位（只链接协议版本），v0.1 尚无沙箱运行时。
- **`v0.2` — 风控规则引擎与防刷**：可热更新 IP 地理库、可配置规则、自动封禁 / Webhook 处置、PoW / 人机验证挑战。v0.1 仅具备静态黑名单与登录限流。
- **`v0.2` — API-First 生态**：自动生成 OpenAPI 3.1、签名重试 Webhook、Prometheus `/metrics` 与结构化 JSON 日志导出。v0.1 尚未提供。
- **`v1.0` — 支付与商品发卡页**：`lizen-payments` 的支付宝 / 微信支付 / 易支付 / Stripe 驱动与极简 Storefront。当前 Crate 为占位，v0.1 尚未实现。
- **`v1.0` — 代理分销与复式资金账本门户**：规划中，v0.1 未实现。
- **`v1.0` — Redis / Valkey 集群状态层**：v0.1 仅支持单机内存状态层；跨节点防重放、分布式限流与跨机 WebSocket 踢人尚未实现。
- **`v1.0` — SaaS 多租户运营台**：配置中虽保留 `platform` 模式枚举，但开发者自助注册、Workspace 配额与平台计费后台在 v0.1 均未实现。
- **v0.1 不含**：Passkey / WebAuthn（仅实现 TOTP）、Go / Java / Swift / Node.js SDK、WebAssembly 云函数运行时。

## 三分钟快速上手

### 方式 A — Docker Compose（默认 SQLite，零外部依赖）

```bash
cp deploy/.env.example deploy/.env
docker run --rm ghcr.io/lizen/lizen:latest keygen    # 将输出整行填入 deploy/.env 的 LIZEN_MASTER_KEY=
mkdir -p deploy/data && sudo chown 65532:65532 deploy/data
docker build -f deploy/Dockerfile -t lizen:local .

read -r -s LIZEN_INIT_PASSWORD && export LIZEN_INIT_PASSWORD
docker compose -f deploy/docker-compose.yml run --rm -e LIZEN_INIT_PASSWORD \
  lizen init --email admin@example.com
unset LIZEN_INIT_PASSWORD

docker compose -f deploy/docker-compose.yml up -d
# 打开 http://127.0.0.1:8080/ ，首次登录绑定 TOTP
```

PostgreSQL 16 / MySQL 8.4 overlay、初始化顺序与安全加固说明见 [deploy/README.md](./deploy/README.md)。

### 方式 B — 源码构建单二进制

```bash
bash deploy/package-release.sh --out-dir /tmp/lizen-dist
tar -xzf /tmp/lizen-dist/lizen-0.1.0-<host-target>.tar.gz
cd lizen-0.1.0-<host-target>

export LIZEN_MASTER_KEY="$(./lizen keygen)"
export LIZEN_DATABASE_URL="sqlite://$PWD/lizen.db?mode=rwc"
read -r -s LIZEN_INIT_PASSWORD && export LIZEN_INIT_PASSWORD
./lizen init --email admin@example.com
unset LIZEN_INIT_PASSWORD
./lizen doctor          # 应包含 [OK] frontend: embedded
./lizen serve
```

初始管理员密码仅通过 `LIZEN_INIT_PASSWORD` 或安装脚本隐藏输入传递，绝不拼入命令行参数；发行包输出到临时目录并附带 `SHA256SUMS.txt`。

### 方式 C — systemd 裸机 + 宝塔 / Nginx HTTPS 反代

```bash
# 在解压后的发行包目录执行
sudo bash deploy/install.sh --binary ./lizen --email admin@example.com
# 然后将 deploy/nginx-baota.conf 粘贴到宝塔站点配置，替换 YOUR_DOMAIN 与证书路径，
# 在 /etc/lizen/lizen.env 中开启 LIZEN_TRUST_PROXY=true 与 LIZEN_COOKIE_SECURE=true，
# 重启 lizen 服务即可。
```

升级、主密钥轮换与 SQLite 在线热备命令见 [deploy/README.md](./deploy/README.md)。

## 客户端 SDK

统一的 Rust 核心（`crates/lizen-sdk-core`）公开 [`lizen_core.h`](./crates/lizen-sdk-core/include/lizen_core.h) 中声明的 C ABI，各语言薄封装自身不包含密码学或网络实现。

| 语言 | 最低版本 | 接入文档 |
|---|---|---|
| C11 / C++17 | C11 / C++17 编译器、CMake ≥ 3.16 | [sdks/cpp/README.md](./sdks/cpp/README.md) |
| C# / .NET | .NET 8 SDK（兼容 NativeAOT，零第三方 NuGet 依赖） | [sdks/csharp/README.md](./sdks/csharp/README.md) |
| Python | Python 3.9+，仅标准库 `ctypes` | [sdks/python/README.md](./sdks/python/README.md) |
| 易语言（EPL） | Windows 32 位 x86 DLL（i686-pc-windows-msvc），cdecl | [sdks/epl/README.md](./sdks/epl/README.md) |

- SDK 总览与 ABI 契约：[sdks/README.md](./sdks/README.md)
- 跨语言一致性校验与真实联调：`python3 sdks/verify_abi_parity.py`、`python3 sdks/run_e2e.py`

## 安全、运维与验收入口

- [SECURITY.md](./SECURITY.md) — 威胁模型、诚实的客户端防破解边界与漏洞披露流程。
- [docs/client-hardening.md](./docs/client-hardening.md) — 防通用补丁与 DLL 劫持的纵深实践。
- [docs/protocol.md](./docs/protocol.md) — Wire v1 握手、心跳、HWID 指纹与离线租约规范。
- [docs/architecture.md](./docs/architecture.md) — 部署模式、Crate 边界与自托管 / SaaS 双模式设计。
- [deploy/README.md](./deploy/README.md) — Docker Compose、宝塔、systemd、升级与热备操作指南。
- `python3 deploy/verify-deploy.py` — 静态校验 Dockerfile、Compose、工作流、systemd、Nginx 模板、脚本语法与安装 dry-run。
- `bash deploy/package-release.sh --skip-web-install --out-dir /tmp/lizen-t09-release-test` — 真实发行构建、校验和生成与打包后二进制 `/healthz` + `/` 自检。

## 目录结构

```text
lizen/
├── crates/
│   ├── lizen-proto/       # Wire v1 密码学与 Ed25519 离线租约（零 IO、零异步运行时）
│   ├── lizen-domain/      # 主体/权益服务、HWID 匹配、授权、会话、管理员认证
│   ├── lizen-storage/     # SeaORM 实体、SQLite/PostgreSQL/MySQL 迁移、内存 StateStore
│   ├── lizen-cloudfn/     # v0.2 占位（QuickJS 沙箱尚未实现）
│   ├── lizen-payments/    # v1.0 占位（支付驱动尚未实现）
│   ├── lizen-server/      # 单文件 Axum HTTP/WS 服务、内嵌仪表盘与 CLI
│   └── lizen-sdk-core/    # 客户端核心，导出 C ABI 与 lizen_core.h
├── sdks/                  # 薄封装：cpp、csharp、python、epl 及 E2E 脚本
├── web/                   # React + Vite + TypeScript + shadcn/ui 仪表盘
├── deploy/                # Dockerfile、Compose overlay、安装脚本、systemd、Nginx、发行脚本
├── docs/                  # 架构、协议、数据模型、路线图与客户端硬化文档
└── .github/workflows/     # CI 矩阵与 Tag 驱动发布流水线
```

## 开源协议

本项目基于 [Apache License 2.0](./LICENSE) 开源。
