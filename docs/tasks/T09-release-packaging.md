# Task T09：单文件发行打包、Docker / 宝塔部署、三库 CI 矩阵与开源首页 README

- **目标分支**：`feat/t09-release`（基于已合并 T08 的 `main` 切出）
- **前置依赖**：`T01`–`T08` 均已验收合并入 `main`
- **里程碑定位**：本任务是 **Lizen `v0.1` 里程碑的最后一道收口工程**，交付可直接上线的单文件发行打包流程、生产级 Docker / Compose / 宝塔一键部署套组、GitHub Actions 全链路 CI（含 SQLite/PostgreSQL/MySQL 三库矩阵与跨平台 SDK 矩阵）以及诚实准确的 v0.1 中英双语开源 README。
- **参考规范（开工前必读）**：
  - `AGENTS.md`
  - `docs/architecture.md`
  - `SECURITY.md`
  - `crates/lizen-server/src/cli.rs`
  - `crates/lizen-storage/tests/t03_storage.rs`（L2150–L2164，`LIZEN_TEST_POSTGRES_URL` / `LIZEN_TEST_MYSQL_URL`）

---

## 1. 文件修改边界（严格执行）

### Allowed Paths（仅允许修改以下路径）
- `deploy/**`（包含 `Dockerfile`、`docker-compose.yml`、`docker-compose.postgres.yml`、`docker-compose.mysql.yml`、`.env.example`、`install.sh`、`lizen.service`、`nginx-baota.conf`、`package-release.sh`、`verify-deploy.py`、`README.md`）
- `.dockerignore`
- `.github/workflows/ci.yml`
- `.github/workflows/release.yml`
- `README.md`
- `README.zh-CN.md`
- `docs/tasks/T09-report.md`（交付报告）

### Forbidden Paths（严禁触碰任何字节，违者验收直接打回）
- **`web/**`（严禁修改任何前端源码或配置！）**
- **`crates/**`（Rust 后端与 SDK 核心均已验收冻结！）**
- **`sdks/**`（T08 多语言薄封装已验收冻结！）**
- `Cargo.toml`、`Cargo.lock`、`AGENTS.md`、`SECURITY.md`、`clippy.toml`、`docs/protocol.md`、`docs/architecture.md`、`docs/client-hardening.md`、`docs/data-model.md`

---

## 2. 本机工具链与核心工程红线

```bash
export PATH="$HOME/.cargo/bin:$PATH"
```

- 本机已安装：`cargo` / `rustc`（1.90.0+）、`node` / `npm`、`python3`（3.9.6）、`bash`、`tar`、`gzip`、`shasum`、`docker`（注：若本机 Docker daemon 未运行，`docker build` 可打印清晰跳过原因，但 `Dockerfile` / Compose 静态校验与 `--release --features embed-ui` 单二进制实编实测必须 100% 实跑通过！）。
- **零弱密钥 / 零明文密码入参红线**：
  - 所有 `.env.example`、`docker-compose*.yml`、CI 与部署脚本中，生产配置**严禁硬编码默认 `LIZEN_MASTER_KEY` 或默认管理员密码**；
  - `install.sh` 传递初始管理员密码必须走 `LIZEN_INIT_PASSWORD` 环境变量或隐藏交互输入，绝不拼在 `lizen init --password ...` 进程参数中；
  - 所有临时测试与打包产物（例如 `dist/`）**绝不可提交进 Git**（确认 `.gitignore` 规则或将实测打包输出放进系统临时目录后清理干净）。
- **诚实透明原则**：
  - `README.md` 与 `README.zh-CN.md` 必须明确区分 **v0.1 已实现并验收通过的功能** 与 **v0.2 / v1.0 规划中模块**（例如 `lizen-cloudfn` QuickJS 云函数、`lizen-payments` 支付发卡页、代理账本、Redis 集群目前尚处于规划/占位阶段，必须如实标注，绝不夸大）。

---

## 3. 交付物详细规格

### 3.1 多阶段极轻容器镜像（`deploy/Dockerfile` + `.dockerignore`）
- **`.dockerignore`**（仓库根目录）：排除 `.git`、`target`、`web/node_modules`、`web/dist`、`dist`、`docs/tasks`、`*.db`、`*.sqlite*`、`**/__pycache__`、`sdks/csharp/**/bin`、`sdks/csharp/**/obj`。
- **`deploy/Dockerfile`**（三阶段多架构构建，适配 `linux/amd64` 与 `linux/arm64`）：
  1. `web-builder`（`node:22-alpine`）：仅先拷贝 `web/package.json`、`web/package-lock.json` 执行 `npm ci`，再拷贝 `web/` 执行 `npm run build` 产出 `web/dist`；
  2. `rust-builder`（`rust:1.90-bookworm`）：拷贝 Cargo 配置与 `crates/`，从 `web-builder` 拷贝 `web/dist` 至 `/src/web/dist`，执行 `cargo build --release -p lizen-server --features embed-ui`（复用 `Cargo.toml` 中已配置的 `lto = true`、`strip = true`、`opt-level = "z"`）；
  3. `runtime`（`gcr.io/distroless/cc-debian12:nonroot`，零 shell / 零 curl / 非 root UID `65532`）：
     - 拷贝单二进制 `/usr/local/bin/lizen`；
     - 预建可写数据目录 `/data`（属主 `65532:65532`，可在 builder 阶段建空目录再 `--chown=65532:65532` 拷贝）；
     - 默认环境变量：`LIZEN_BIND=0.0.0.0:8080`、`LIZEN_DATABASE_URL=sqlite:///data/lizen.db?mode=rwc`、`LIZEN_MODE=self_hosted`、`LIZEN_TRUST_PROXY=false`、`LIZEN_COOKIE_SECURE=true`；
     - `VOLUME ["/data"]`、`EXPOSE 8080`、`USER nonroot:nonroot`；
     - `HEALTHCHECK` 使用内置零外部依赖命令：`["/usr/local/bin/lizen", "doctor"]`（或明确说明 `doctor` 覆盖 DB/迁移/密钥/内嵌 UI 检查）；
     - `ENTRYPOINT ["/usr/local/bin/lizen"]`、`CMD ["serve"]`。

### 3.2 Docker Compose 生产编排（`deploy/docker-compose*.yml` + `deploy/.env.example`）
- **`deploy/.env.example`**：列出全部支持环境变量及安全注释，`LIZEN_MASTER_KEY=` 留空并附生成命令（`docker run --rm ghcr.io/lizen/lizen:latest keygen` 或 `lizen keygen`）。
- **`deploy/docker-compose.yml`**（默认 SQLite 零外部依赖模式）：
  - 使用 `build: { context: .., dockerfile: deploy/Dockerfile }`；
  - `LIZEN_MASTER_KEY: ${LIZEN_MASTER_KEY:?Run lizen keygen to set LIZEN_MASTER_KEY}`（缺密钥直接快速失败）；
  - 容器安全加固：`read_only: true`、`tmpfs: ["/tmp"]`、`cap_drop: ["ALL"]`、`security_opt: ["no-new-privileges:true"]`、`restart: unless-stopped`、`volumes: ["./data:/data"]`；
  - 端口默认仅绑定 `127.0.0.1:${LIZEN_PORT:-8080}:8080`（鼓励前置 Nginx/Caddy/宝塔 HTTPS 终止，按需改 `0.0.0.0`）。
- **`deploy/docker-compose.postgres.yml`**：PostgreSQL 16 overlay（含 `pg_isready` healthcheck、`depends_on: condition: service_healthy`、覆盖 `LIZEN_DATABASE_URL`）。
- **`deploy/docker-compose.mysql.yml`**：MySQL 8.4 overlay（含 `mysqladmin ping` healthcheck、`depends_on: condition: service_healthy`、覆盖 `LIZEN_DATABASE_URL`）。

### 3.3 裸机 Linux / 宝塔面板一键部署套组
- **`deploy/install.sh`**（`#!/usr/bin/env bash`，`set -euo pipefail`）：
  - 支持参数：`--binary <本地二进制路径>`、`--install-dir <默认 /usr/local/bin>`、`--data-dir <默认 /var/lib/lizen>`、`--config-dir <默认 /etc/lizen>`、`--email <初始管理员邮箱>`、`--dry-run`（仅打印计划步骤与校验参数，不改动宿主机文件，供非 root 验收测试直接运行！）；
  - 严格权限：配置目录 `0750`、`lizen.env` 权限 `0600`（`umask 077`）；管理员密码通过 `LIZEN_INIT_PASSWORD` 环境变量或隐藏输入（`read -rs`）传递，绝不出现于命令行参数；
  - 自动创建 `lizen` 无登录系统账号、安装 `lizen.service`、未初始化时调用 `lizen init`、执行 `lizen doctor` 体检并输出宝塔反代提示。
- **`deploy/lizen.service`**：最小权限 systemd unit（`User=lizen`、`Group=lizen`、`EnvironmentFile=/etc/lizen/lizen.env`、`WorkingDirectory=/var/lib/lizen`、`NoNewPrivileges=true`、`ProtectSystem=strict`、`ProtectHome=true`、`PrivateTmp=true`、`ReadWritePaths=/var/lib/lizen`、`ExecStart=/usr/local/bin/lizen serve`、`Restart=on-failure`、`RestartSec=3s`）。
- **`deploy/nginx-baota.conf`**：宝塔面板 / Nginx HTTPS 反代配置模板：
  - 正确反代 `/` 与 `/api/` 与 `/v1/rpc`（传 `Host`、`X-Real-IP`、`X-Forwarded-For`、`X-Forwarded-Proto`）；
  - 专门配置 `/v1/ws` WebSocket 长连接升级头（`proxy_http_version 1.1`、`Upgrade $http_upgrade`、`Connection "upgrade"`、`proxy_read_timeout 3600s`）；
  - 限制 `client_max_body_size 1m`，禁止缓存 `/api/`，允许长缓存 `/assets/`；
  - 注释提醒配套在 `lizen.env` 开启 `LIZEN_TRUST_PROXY=true` 与 `LIZEN_COOKIE_SECURE=true`。
- **`deploy/README.md`**：简洁清晰的三种部署方式（Docker Compose、宝塔面板、systemd 裸机）操作指南、升级与 SQLite 热备命令。

### 3.4 单文件发行打包与实测脚本（`deploy/package-release.sh`）
- 支持参数：`--out-dir <输出目录，默认 /tmp/lizen-dist>`、`--target <目标三元组，默认当前宿主 rustc host>`、`--skip-web-install`（复用现有 `web/node_modules` 加速本地离线验证）；
- 执行步骤：
  1. 构建前端 `web/`（`npm run build`）确认 `web/dist/index.html` 存在；
  2. 执行 `cargo build --release -p lizen-server --features embed-ui` 与 `cargo build --release -p lizen-sdk-core`；
  3. 打包服务器发行包 `lizen-<version>-<target>.tar.gz`（含单二进制 `lizen`、`LICENSE`、`README.md`、`README.zh-CN.md`、`deploy/.env.example`、`deploy/lizen.service`、`deploy/nginx-baota.conf`）；
  4. 打包 SDK 发行包 `lizen-sdk-<version>-<target>.tar.gz`（含 `liblizen_sdk_core.{a,dylib,so,dll}`、`include/lizen_core.h`、`sdks/`、`LICENSE`）；
  5. 生成 `SHA256SUMS.txt`（兼容 macOS `shasum -a 256` 与 Linux `sha256sum`）；
  6. **端到端打包自检**：解压刚打出的 `lizen-<version>-<target>.tar.gz` 到临时目录 → 用该单二进制独立运行 `lizen init` + `lizen doctor`（断言输出含 `[OK] frontend: embedded`）→ 在随机空闲端口拉起 `lizen serve --cookie-secure=false` → 实测 `/healthz` 返回 `200`、`/` 返回 `200` 且 HTML 含 `<div id="root">`、测量该 `--release` 单二进制真实文件大小（MB）与空载 RSS 内存（MB）→ 干净停服并清理临时目录！

### 3.5 GitHub Actions CI & Release 流水线
- **`.github/workflows/ci.yml`**（`push` 到 `main` 与 `pull_request`，`permissions: contents: read`，配置 `concurrency` 自动取消过时运行）：
  1. `rust-core`（`ubuntu-latest`）：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo tree` 依赖边界守卫（`lizen-proto` 零 IO、`lizen-sdk-core` 零 `tokio`/`openssl`）、`cargo test --workspace`；
  2. `storage-db-matrix`（`ubuntu-latest`，`strategy.matrix` 覆盖 `postgres` (PostgreSQL 16 service) 与 `mysql` (MySQL 8.4 service)）：注入 `LIZEN_TEST_POSTGRES_URL` / `LIZEN_TEST_MYSQL_URL` 实跑 `cargo test -p lizen-storage --test t03_storage test_external_database_backends_when_configured -- --nocapture`；
  3. `web-and-embed-ui`（`ubuntu-latest`）：`web/` `npm ci && npm run build && npm run lint`，再 `cargo clippy -p lizen-server --all-targets --features embed-ui -- -D warnings` 与 `cargo build -p lizen-server --features embed-ui`；
  4. `sdks-matrix`（`ubuntu-latest`、`macos-latest`、`windows-latest`，安装 .NET 8 SDK + Python 3.11）：构建 `lizen-server` + `lizen-sdk-core`，运行 `python3 sdks/verify_abi_parity.py` 与 `python3 sdks/run_e2e.py`（自动跑通 C11、C++17、Python、C# `dotnet test`）；
  5. `deploy-check`（`ubuntu-latest`）：运行 `python3 deploy/verify-deploy.py` 并测试 `docker build -f deploy/Dockerfile .`（不推送）。
- **`.github/workflows/release.yml`**（`push` `v*.*.*` tag，`permissions: contents: write, packages: write`）：
  - 构建多平台单二进制与 SDK 发行包（`x86_64-unknown-linux-gnu`、`aarch64-apple-darwin`、`x86_64-pc-windows-msvc`，以及 32 位易语言用 `i686-pc-windows-msvc` `lizen_sdk_core.dll`），生成总 `SHA256SUMS.txt` 并发布 GitHub Release；
  - 通过 `docker/build-push-action` 构建并推送多架构容器镜像（`linux/amd64,linux/arm64`）至 GHCR。

### 3.6 部署校验脚本（`deploy/verify-deploy.py`）与中英双语首页 README
- **`deploy/verify-deploy.py`**（Python 3.9+ 标准库零依赖）：
  - 静态校验 `deploy/Dockerfile`（多阶段、`embed-ui`、非 root `USER`、无硬编码密钥）、`.dockerignore`、`deploy/docker-compose*.yml`（关键安全加固字段、缺 `LIZEN_MASTER_KEY` 保护、PG/MySQL 健康检查）、`.github/workflows/{ci,release}.yml`（含最小权限、三库环境变量 `LIZEN_TEST_POSTGRES_URL` / `LIZEN_TEST_MYSQL_URL`、SDK 矩阵、易语言 `i686-pc-windows-msvc`）、`deploy/lizen.service`、`deploy/nginx-baota.conf`（含 `/v1/ws` Upgrade 头）；
  - 执行 `bash -n deploy/install.sh`、`bash -n deploy/package-release.sh` 与 `bash deploy/install.sh --dry-run --binary target/debug/lizen --email admin@example.com`；
  - 校验无硬编码密钥泄露；任一项失败必须以非零退出码报错。
- **`README.md` & `README.zh-CN.md`**：
  - 更新为 **Lizen `v0.1` 正式可用版本**首页：
    - 清晰区分 **v0.1 已实装能力**（Wire v1 加密网关、4 种授权模式、HWID 严格/容错绑定、Ed25519 离线租约、HTTP/WS 双心跳与秒级踢下线、SQLite/PG/MySQL 三库、强制 TOTP 2FA 内嵌仪表盘、C/C++17 & Python 3.9+ & C#/.NET 8 & 易语言薄封装 SDK、Docker/宝塔单文件部署）与 **v0.2 / v1.0 路线图规划**（QuickJS 云函数与远程变量、API Key/Webhook、支付与商品发卡页、代理分销账本、Redis 集群与 SaaS 多租户运营台）；
    - 提供 3 分钟上手命令（Docker Compose / 源码单二进制构建 / 宝塔反代）与本机实测的 `--release --features embed-ui` 单二进制体积与空载内存数据；
    - 提供四大语言 SDK 链接表与安全硬化文档入口。

---

## 4. 交付前必须执行的验收命令

```bash
export PATH="$HOME/.cargo/bin:$PATH"
git diff --name-only main
python3 deploy/verify-deploy.py
bash deploy/package-release.sh --skip-web-install --out-dir /tmp/lizen-t09-release-test
rm -rf /tmp/lizen-t09-release-test
python3 sdks/verify_abi_parity.py
cargo test --workspace --quiet
```

（若本机 Docker daemon 正在运行，顺手执行 `docker build -f deploy/Dockerfile -t lizen:t09-test .` 并在报告中记录结果；若 Docker daemon 未启动，在报告中如实记录并确保 `deploy/verify-deploy.py` 全量通过。）

完成后将改动清单、单二进制 `--release --features embed-ui` 实测体积与空载 RSS 内存、部署安全加固说明以及上述全部命令完整输出写入 `docs/tasks/T09-report.md`，提交至分支 `feat/t09-release` 后汇报完成。
