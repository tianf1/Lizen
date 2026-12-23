# Lizen

[![CI](https://github.com/tianf1/Lizen/actions/workflows/ci.yml/badge.svg)](https://github.com/tianf1/Lizen/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/tianf1/Lizen)](https://github.com/tianf1/Lizen/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](./LICENSE)

Rust 编写的单文件自托管软件授权与验证服务端。

[English](./README.md) · [功能说明](./docs/features.zh-CN.md) · [快速开始](#快速开始) · [客户端 SDK](#客户端-sdk) · [文档](#文档) · [安全说明](./SECURITY.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/preview-zh-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/assets/preview-zh-light.png" />
  <img src="./docs/assets/preview-zh-light.png" alt="Lizen 管理控制台" />
</picture>

## 功能概览

**授权与卡密**
- 按应用配置四种认证模式：单卡密（`license_key`）、账号密码与卡密充值（`account`）、混合模式（`hybrid`）以及离线租约（`offline_lease`）。
- 支持四种权益类型：时长卡、次数卡（原子扣次）、永久卡与订阅计划。
- 批量铸造卡密（自定义前缀、明文仅显一次并支持导出 TXT）、冻结/吊销卡密，以及后台手动签发 Ed25519 离线租约。

**设备绑定与在线控制**
- 跨平台机器码（HWID）采集（macOS / Linux / Windows），支持严格匹配或加权容错匹配（默认 70% 阈值，避免小幅硬件变动误封）。
- 支持设备解绑次数上限与换绑扣时策略（`unbind_max_count` / `unbind_deduct_sec`），以及多端并发策略（`reject_new` 拒新或 `evict_oldest` 顶号）。
- 支持 HTTP 心跳与 WebSocket 长连接、实时一键踢下线、用量扣减，以及应用版本检查与 Markdown 公告下发。

**通信安全与加密**
- 端到端加密的 Wire v1 协议：X25519 临时协商、HKDF-SHA256、ChaCha20-Poly1305 AEAD、Ed25519 响应验签、防重放 Nonce 与会话令牌轮换。
- 离线租约（`LIZEN-LEASE-V1`）零联网本地验签，内置时钟回拨检测，并支持客户端 TLS SPKI 证书锁定。
- 应用私钥静态信封加密（支持 `LIZEN_MASTER_KEY` 轮换）、Argon2id 密码哈希、管理员强制 TOTP 2FA。

**控制台与部署**
- 约 6 MB 单一 Rust 可执行文件（`distroless` 镜像约 13 MiB），内嵌 React 仪表盘，支持浅/深色主题与中英双语切换。
- 内置管理页面：总览、应用、卡密、用户、在线会话、黑名单（IP/CIDR/HWID/用户）与只增审计日志。
- 默认内置 SQLite（WAL），同一套迁移脚本无缝切换 PostgreSQL 16 与 MySQL 8.4。

各模式差异、策略参数与控制台完整能力见 [功能说明](./docs/features.zh-CN.md)。

## 快速开始

### Docker

```bash
git clone https://github.com/tianf1/Lizen.git && cd Lizen
cp deploy/.env.example deploy/.env

# 1. 生成主密钥并写入 deploy/.env 的 LIZEN_MASTER_KEY=
docker run --rm ghcr.io/tianf1/lizen:latest keygen

# 2. 初始化管理员账号（密码仅通过环境变量传入，不进入命令行参数）
mkdir -p deploy/data && sudo chown 65532:65532 deploy/data
read -r -s LIZEN_INIT_PASSWORD && export LIZEN_INIT_PASSWORD
docker compose -f deploy/docker-compose.yml run --rm -e LIZEN_INIT_PASSWORD \
  lizen init --email admin@example.com
unset LIZEN_INIT_PASSWORD

# 3. 启动服务
docker compose -f deploy/docker-compose.yml up -d
```

打开 `http://127.0.0.1:8080`，首次登录按引导绑定 TOTP 2FA 即可进入控制台。

PostgreSQL 16、MySQL 8.4、`systemd` 与宝塔 / Nginx HTTPS 反向代理配置见 [deploy/README.md](./deploy/README.md)。

### 二进制 / 源码构建

可从 [Releases](https://github.com/tianf1/Lizen/releases) 下载预编译发行包，或执行 `bash deploy/package-release.sh` 本地打包：

```bash
export LIZEN_MASTER_KEY="$(./lizen keygen)"
export LIZEN_DATABASE_URL="sqlite://$PWD/lizen.db?mode=rwc"
read -r -s LIZEN_INIT_PASSWORD && export LIZEN_INIT_PASSWORD
./lizen init --email admin@example.com
unset LIZEN_INIT_PASSWORD

./lizen doctor
./lizen serve --cookie-secure=false  # 本地 HTTP 预览；生产 HTTPS 保持默认 true
```

## 客户端 SDK

所有语言 SDK 共享同一份 Rust 核心（[`lizen_core.h`](./crates/lizen-sdk-core/include/lizen_core.h)），薄封装层不重复实现加密或网络逻辑：

```python
from lizen import LizenClient, LizenConfig

config = LizenConfig(
    base_url="https://license.example.com",
    app_id=APP_ID,
    sign_pub_key=SIGN_PUB_KEY,
    kex_pub_key=KEX_PUB_KEY,
)

with LizenClient(config) as client:
    res = client.activate_key(license_key, request_offline_lease=True)
    plan = res["entitlement"]["plan_code"]

    client.ws_connect(lambda ev: handle_kick() if ev.get("command") == "kick" else None)
    client.heartbeat()
    client.verify_offline_lease(res["offline_lease"])
```

| 语言 | 运行环境 / 目标架构 | 接入文档 |
|---|---|---|
| C11 / C++17 | CMake ≥ 3.16，Header-only RAII | [sdks/cpp/README.md](./sdks/cpp/README.md) |
| C# / .NET | .NET 8，支持 NativeAOT，零 NuGet 依赖 | [sdks/csharp/README.md](./sdks/csharp/README.md) |
| Python | Python 3.9+，仅标准库 `ctypes` | [sdks/python/README.md](./sdks/python/README.md) |
| 易语言（EPL） | Windows 32 位 x86 DLL（i686-pc-windows-msvc），cdecl | [sdks/epl/README.md](./sdks/epl/README.md) |

完整 C ABI 契约与跨语言联调说明见 [sdks/README.md](./sdks/README.md)。

## 文档

- [功能说明](./docs/features.zh-CN.md) — 授权模式、卡密与权益、HWID 绑定、离线租约与管理后台
- [系统架构](./docs/architecture.md) — Crate 边界与单机 / 集群演进设计
- [通信协议](./docs/protocol.md) — Wire v1 加密握手、心跳、HWID 与离线租约
- [数据模型](./docs/data-model.md) — SQLite / PostgreSQL / MySQL 统一表结构
- [客户端加固](./docs/client-hardening.md) — 防通用补丁与 DLL 劫持的纵深实践
- [部署指南](./deploy/README.md) — Docker Compose、systemd 与宝塔 / Nginx 反代
- [安全说明](./SECURITY.md) — 威胁模型与漏洞披露流程

## 版本规划

- **v0.1** — Wire v1 加密网关（`/v1/rpc`、`/v1/ws`）、四种授权模式、HWID 绑定、强制 TOTP 2FA 内嵌控制台、SQLite / PostgreSQL / MySQL 与 C / C++ / Python / C# / 易语言 SDK。
- **v0.2** — QuickJS 云函数与加密远程变量、风控规则引擎、开发者 API Key、Webhook、Prometheus 指标与多管理员 RBAC。
- **v1.0** — 支付驱动与发卡页、代理分销账本、Redis / Valkey 集群状态层与多租户 SaaS 运营模式。

详细规划见 [docs/roadmap.md](./docs/roadmap.md)。

## 开发与验证

```bash
cargo test --workspace
python3 sdks/verify_abi_parity.py && python3 sdks/run_e2e.py
python3 deploy/verify-deploy.py
```

## 开源协议

基于 [Apache License 2.0](./LICENSE) 开源。
