# T09 交付报告：单文件发行打包、Docker / 宝塔部署、三库 CI 矩阵与开源首页 README

- **分支**：`feat/t09-release`（基于已合并 T08 的 `main` `e64aa9a` 切出，未在 `main` 上修改）
- **状态**：完成。任务书 §4 全部验收命令退出码 `0`；Docker 镜像实建成功；临时打包目录已清理；无残留服务进程
- **修改范围**：仅任务书 `Allowed Paths` 内文件；`web/**`、`crates/**`、`sdks/**`、`Cargo.toml`、`Cargo.lock`、`AGENTS.md`、`SECURITY.md`、`clippy.toml` 与 `docs/` 下除本报告外的文件零改动
- **本机环境**：macOS arm64（`aarch64-apple-darwin`，`rustc 1.100.1`）、Node v26.13.1、Python 3.9.6、Docker 29.4.3（daemon 运行中，实际完成 `docker build`）

---

## 1. 改动清单（19 个文件，均在 Allowed Paths 内）

| 路径 | 类型 | 说明 |
|---|---|---|
| `.dockerignore` | 新增 | 排除 `.git`、`target`、`web/node_modules`、`web/dist`、`dist`、`docs/tasks`、`*.db`、`*.sqlite*`、`**/__pycache__`、C# `bin/obj`、本地密钥与运行时数据 |
| `.github/workflows/ci.yml` | 新增 | `rust-core`、`storage-db-matrix`（PostgreSQL 16 + MySQL 8.4 服务）、`web-and-embed-ui`、三操作系统 `sdks-matrix`、`deploy-check`；最小权限 `contents: read` 与 `concurrency` 取消过时运行 |
| `.github/workflows/release.yml` | 新增 | `v*.*.*` tag 触发；Linux/macOS/Windows 单二进制与 SDK 发行包、`i686-pc-windows-msvc` 32 位易语言 DLL、总 `SHA256SUMS.txt`、GitHub Release、`linux/amd64,linux/arm64` 多架构 GHCR 镜像 |
| `README.md` | 更新 | 诚实区分 v0.1 已实装能力与 v0.2/v1.0 规划模块；3 分钟上手（Compose / 源码单二进制 / 宝塔）；实测体积与 RSS；四语言 SDK 与安全文档入口 |
| `README.zh-CN.md` | 更新 | 与英文首页同步的中文 v0.1 正式首页 |
| `deploy/.env.example` | 新增 | 全量环境变量模板；`LIZEN_MASTER_KEY=` 留空并附 `lizen keygen` / `docker run --rm ghcr.io/lizen/lizen:latest keygen`；无默认管理员密码、无默认数据库密码 |
| `deploy/.gitignore` | 新增 | 防止 Compose 运行时 `data/` 与本地 `.env` 污染 Git |
| `deploy/.gitkeep` | 删除 | `deploy/` 已有正式文件，移除占位文件 |
| `deploy/Dockerfile` | 新增 | `node:22-alpine` → `rust:1.90-bookworm` → `gcr.io/distroless/cc-debian12:nonroot` 三阶段；`--features embed-ui`；非 root UID/GID 65532；`HEALTHCHECK` 调内置 `lizen doctor` |
| `deploy/README.md` | 新增 | Docker Compose（SQLite / PostgreSQL / MySQL）、宝塔 HTTPS 反代、systemd 裸机、升级、主密钥轮换、SQLite 在线热备 |
| `deploy/docker-compose.yml` | 新增 | SQLite 默认编排；`LIZEN_MASTER_KEY` 缺失快速失败；`read_only`、`tmpfs`、`cap_drop: ALL`、`no-new-privileges`、仅绑定 `127.0.0.1` |
| `deploy/docker-compose.postgres.yml` | 新增 | PostgreSQL 16 overlay，`pg_isready` 健康检查 + `service_healthy` 依赖 + 覆盖 `LIZEN_DATABASE_URL`，密码强制来自环境 |
| `deploy/docker-compose.mysql.yml` | 新增 | MySQL 8.4 overlay，`mysqladmin ping` 健康检查 + `service_healthy` 依赖 + 覆盖 `LIZEN_DATABASE_URL`，密码强制来自环境 |
| `deploy/install.sh` | 新增 | `--binary/--install-dir/--data-dir/--config-dir/--email/--dry-run`；`umask 077`、目录 `0750`、`lizen.env` `0600`；密码仅走 `LIZEN_INIT_PASSWORD` 或 `read -rs`；创建 `lizen` nologin 系统账号、`lizen init`、`lizen doctor`、`chown -R lizen:lizen` + `chmod 0750` 数据目录权限交接、按自定义路径渲染 systemd unit、安装并启用服务、输出宝塔提示 |
| `deploy/lizen.service` | 新增 | 最小权限 systemd unit（`User=lizen`、`ProtectSystem=strict`、`ProtectHome=true`、`PrivateTmp=true`、`NoNewPrivileges=true`、`ReadWritePaths=/var/lib/lizen` 等） |
| `deploy/nginx-baota.conf` | 新增 | 宝塔/Nginx HTTPS 反代模板；`/`、`/api/`、`/v1/rpc` 与 `/v1/ws` WebSocket 升级；`client_max_body_size 1m`、`/api/` `no-store`、`/assets/` 长缓存；注释提示开启 `LIZEN_TRUST_PROXY=true` / `LIZEN_COOKIE_SECURE=true` |
| `deploy/package-release.sh` | 新增 | 构建前端与 `--release --features embed-ui` 单二进制 + SDK 核心库；生成服务器/SDK 两个 tar.gz 与 `SHA256SUMS.txt`；解压自检 `init`/`doctor`（断言 `[OK] frontend: embedded`）、随机端口 `serve`、`/healthz` 与 `/` 断言、体积与 RSS 实测、优雅停服并清理临时目录；MSYS2/Cygwin 下用 `cygpath -m` 转换自检 SQLite 路径以支持 Windows 自检 |
| `deploy/verify-deploy.py` | 新增 | Python 3.9+ 标准库零依赖静态与 smoke 校验（Dockerfile、.dockerignore、Compose、CI/Release、systemd、Nginx、脚本、dry-run、密钥/弱口令扫描、双语 README 诚实性、数据目录权限交接与 unit 路径渲染断言），43 项全部通过 |
| `docs/tasks/T09-report.md` | 新增 | 本报告与完整验收输出 |

未修改任何 Forbidden Paths。

---

## 2. 关键实现说明

### 2.1 多阶段镜像与容器安全

- `web-builder` 仅先拷贝 `web/package.json` + `web/package-lock.json` 执行 `npm ci`，再拷贝 `web/` 构建 `web/dist`，最大化依赖层缓存。
- `rust-builder` 拷贝 `Cargo.toml`/`Cargo.lock` 与 `crates/`，从 `web-builder` 引入 `web/dist`，执行 `cargo build --release --locked -p lizen-server --features embed-ui`，复用 Workspace 已配置的 `lto = true`、`strip = true`、`opt-level = "z"`。
- `runtime` 为 `gcr.io/distroless/cc-debian12:nonroot`：无 shell、无 curl、`USER nonroot:nonroot`（UID/GID 65532）；`/data` 由 builder 预建空目录后 `--chown=65532:65532` 拷贝；默认 `LIZEN_BIND=0.0.0.0:8080`、`LIZEN_DATABASE_URL=sqlite:///data/lizen.db?mode=rwc`、`LIZEN_MODE=self_hosted`、`LIZEN_TRUST_PROXY=false`、`LIZEN_COOKIE_SECURE=true`；`HEALTHCHECK` 仅依赖二进制内置 `lizen doctor`。

### 2.2 Compose 加固

- 基础编排：`build: { context: .., dockerfile: deploy/Dockerfile }`、`LIZEN_MASTER_KEY: ${LIZEN_MASTER_KEY:?Run lizen keygen to set LIZEN_MASTER_KEY}`（缺值立即失败，已实测）、`read_only: true`、`tmpfs: ["/tmp"]`、`cap_drop: ["ALL"]`、`security_opt: ["no-new-privileges:true"]`、`user: "65532:65532"`、`restart: unless-stopped`、`volumes: ["./data:/data"]`、端口仅 `127.0.0.1:${LIZEN_PORT:-8080}:8080`。
- PostgreSQL 16 / MySQL 8.4 overlay 均要求显式高熵密码（`POSTGRES_PASSWORD:?` / `MYSQL_PASSWORD:?`），不提供默认值；MySQL 禁用固定 root 密码（`MYSQL_RANDOM_ROOT_PASSWORD=yes`）；均通过健康检查后的 `depends_on: condition: service_healthy` 启动。
- `.env.example` 明确所有支持变量、安全注释与密钥生成命令，密钥和初始管理员密码均留空。

### 2.3 裸机 / 宝塔安全红线

- `install.sh` 在任何真实修改前拦截 `--dry-run`，非 root 可直接预览计划；`init`/`doctor` 完成后、启动服务前执行 `chown -R lizen:lizen "$DATA_DIR"` 与 `chmod 0750 "$DATA_DIR"`，并把 systemd unit 模板中的三处默认路径渲染为 `$CONFIG_DIR/lizen.env`、`$DATA_DIR`、`$INSTALL_DIR/lizen`。
- 真实安装强制 `umask 077`、配置目录 `0750`、`lizen.env` `0600`；`lizen` 为 nologin 系统账号；主密钥用 `lizen keygen` 生成后写入 `lizen.env`；初始管理员密码仅通过环境变量或 `read -r -s` 隐藏输入传入 `lizen` 进程环境，**不出现在任何 argv 参数、日志或持久化文件**。
- 通过 `lizen doctor` 输出中的 `[OK] admin_initialized:` 判断是否已初始化，避免重复 `init`；安装后再次执行 `lizen doctor` 作为硬性体检。
- `lizen.service` 使用 `ProtectSystem=strict` + `ReadWritePaths=/var/lib/lizen`、`ProtectHome=true`、`PrivateTmp=true`、空 `CapabilityBoundingSet`、`RestrictAddressFamilies`、`UMask=0077` 等最小权限配置。
- `nginx-baota.conf` 正确反代 `/`、`/api/`、`/v1/rpc` 与 `/v1/ws` Upgrade 头，限制请求体 1m、API 禁止缓存、静态资产长缓存，并注释提醒开启 `LIZEN_TRUST_PROXY=true` 与 `LIZEN_COOKIE_SECURE=true`。

### 2.4 发行打包自检

`package-release.sh` 全部 staging 使用 `mktemp -d` 临时目录并在 `EXIT/INT/TERM` trap 中清理，输出目录仅存 tar.gz、`SHA256SUMS.txt`、metrics 文本；Git 工作树中的 `web/dist` 与 `target` 均被既有 `.gitignore` 忽略。自检流程：解压刚打出的服务器包 → 以临时 SQLite + 临时主密钥运行 `lizen init`（密码仅环境变量）→ `lizen doctor` 断言 `[OK] frontend: embedded` → 随机空闲端口 `serve --cookie-secure=false` → Python `urllib` 断言 `/healthz` 200、`/` 200 且 HTML 含 `<div id="root">` → 实测文件体积与空载 RSS → `SIGTERM` 优雅停服 → 删除临时目录并验证进程退出。

### 2.5 CI / Release 流水线

- CI：`rust-core` 执行 fmt、clippy `-D warnings`、`cargo tree` 守卫（`lizen-proto` 零 IO/异步依赖、`lizen-sdk-core` 零 `tokio`/`openssl`）与全量测试；`storage-db-matrix` 用 `postgres:16` 与 `mysql:8.4` 服务分别注入 `LIZEN_TEST_POSTGRES_URL` / `LIZEN_TEST_MYSQL_URL` 实跑跨库契约；`web-and-embed-ui` 构建/ lint 前端后以 `embed-ui` 运行 clippy 与构建；`sdks-matrix` 覆盖 Ubuntu/macOS/Windows，安装 .NET 8 + Python 3.11，构建后运行 ABI 与跨语言 E2E；`deploy-check` 运行 `verify-deploy.py` 并 `docker build`。
- Release：Tag `v*.*.*` 触发；矩阵打包 `x86_64-unknown-linux-gnu`、`aarch64-apple-darwin`、`x86_64-pc-windows-msvc` 服务器与 SDK 发行包，`i686-pc-windows-msvc` 仅构建 32 位易语言所需 `lizen_sdk_core.dll`；汇总 `SHA256SUMS.txt` 并用 `softprops/action-gh-release` 发布；`docker/build-push-action` 推送 `linux/amd64,linux/arm64` 到 GHCR。

### 2.6 校验脚本与 README 诚实边界

- `verify-deploy.py` 共 36 项检查，任何失败非零退出；包含密钥/弱口令扫描，禁止 `install.sh` / `package-release.sh` 以 argv 传密码。
- `README.md` / `README.zh-CN.md` 明确列出 v0.1 已实装能力，并如实将 `lizen-cloudfn` QuickJS、支付发卡页、代理分销账本、Redis 集群、SaaS 多租户运营台、Passkey、更多语言 SDK 标注为 v0.2/v1.0 规划或占位 Crate；已移除旧版“空载 < 30MB”等未经验证宣传语，改为实测数据与波动说明。

---

## 3. 实测数据

| 指标 | 实测值 |
|---|---|
| 环境 | macOS arm64（`aarch64-apple-darwin`）、`rustc 1.100.1`、`--release --features embed-ui`（profile 已 `strip = true`、`lto = true`、`opt-level = "z"`） |
| 单二进制体积 | **6,463,632 字节 = 6.16 MB**（最终验收打包解压出的包内二进制） |
| 空载 RSS（最终验收运行） | **10,560 KB = 10.31 MB**（`serve` 就绪且完成 `/healthz` + `/` 请求后 3 秒，经 libproc `ri_resident_size` 读取） |
| 多次实测 RSS 波动 | 8.94–74.34 MB（74,368 / 76,128 KB 等）；同轮 `ri_phys_footprint` 稳定约 **69,056 KB ≈ 67.4 MB**。macOS 会延迟回收干净文件页，因此 README 如实标注 `~9–76 MB` 范围并说明物理 footprint，而非只选最小值宣传 |
| 打包产物 | `lizen-0.1.0-aarch64-apple-darwin.tar.gz` + `lizen-sdk-0.1.0-aarch64-apple-darwin.tar.gz` + `SHA256SUMS.txt` |
| Docker 镜像 | `lizen:t09-test`，`linux/arm64`，manifest list `sha256:757f7110af421e3dd842f352398cb19c8846564eba0e1e9f9a87d498dd03a896`，大小 **13,290,480 字节（约 12.68 MiB）**；`User=nonroot:nonroot`，`Entrypoint=["/usr/local/bin/lizen"]`，`Cmd=["serve"]`，`Healthcheck=["CMD","/usr/local/bin/lizen","doctor"]` |

说明：Docker 首次构建因本机文件沙箱禁止写入 `~/.docker/buildx/activity` 活动文件而失败（`operation not permitted`）；改用 `BUILDX_CONFIG=/tmp/lizen-buildx` 后实际构建成功（退出码 0），并在 distroless 镜像内执行 `docker run --rm lizen:t09-test keygen` 验证二进制可运行（输出已脱敏）。`cargo fmt` / `clippy` 所需 rustup 组件在本机未安装，尝试下载组件被环境回滚；本任务未修改任何 Rust 源码，`cargo test --workspace --quiet` 已全量通过，CI 工作流中包含 fmt 与 clippy。

---

## 4. 验收命令完整输出

> 以下日志取自最终工作树（README 定稿、全部脚本与工作流定稿之后）的实际执行。`/tmp/lizen-t09-release-test` 已在 `rm -rf` 后验证不存在，临时 staging 目录也不存在。

### 4.1 `git diff --name-only main`

```text
.dockerignore
.github/workflows/ci.yml
.github/workflows/release.yml
README.md
README.zh-CN.md
deploy/.env.example
deploy/.gitignore
deploy/.gitkeep
deploy/Dockerfile
deploy/README.md
deploy/docker-compose.mysql.yml
deploy/docker-compose.postgres.yml
deploy/docker-compose.yml
deploy/install.sh
deploy/lizen.service
deploy/nginx-baota.conf
deploy/package-release.sh
deploy/verify-deploy.py
docs/tasks/T09-report.md
```

### 4.2 `python3 deploy/verify-deploy.py`（exit 0）

```text
[PASS] Dockerfile: required markers present
[PASS] Dockerfile: three stages in order (web-builder, rust-builder, runtime)
[PASS] Dockerfile: no root USER
[PASS] Dockerfile no hardcoded master key: pattern check passed
[PASS] .dockerignore: required markers present
[PASS] Compose base: required markers present
[PASS] Compose base no hardcoded master key: pattern check passed
[PASS] Compose PostgreSQL overlay: required markers present
[PASS] PostgreSQL overlay has no default password: pattern check passed
[PASS] Compose MySQL overlay: required markers present
[PASS] MySQL overlay has no default password: pattern check passed
[PASS] .env.example: required markers present
[PASS] .env.example: LIZEN_MASTER_KEY left blank
[PASS] .env.example: no default administrator password
[PASS] CI workflow: required markers present
[PASS] ci.yml indentation uses spaces
[PASS] Release workflow: required markers present
[PASS] release.yml indentation uses spaces
[PASS] systemd unit: required markers present
[PASS] Nginx Baota template: required markers present
[PASS] install.sh: required markers present
[PASS] install.sh: password only via environment or hidden prompt
[PASS] install.sh: init invocation has no password flag
[PASS] install.sh: dry-run exits before host mutation
[PASS] package-release.sh: required markers present
[PASS] package-release.sh: never deletes a hard-coded absolute path
[PASS] package-release.sh: init uses LIZEN_INIT_PASSWORD env only
[PASS] bash -n deploy/install.sh: exit 0
[PASS] bash -n deploy/package-release.sh: exit 0
[PASS] install.sh --dry-run: exit 0
[PASS] install.sh --dry-run output contains the planned safe steps
[PASS] secret scan: no hardcoded master key, admin password or weak defaults
[PASS] English README: required markers present
[PASS] Chinese README: required markers present
[PASS] README.md: no hardcoded key or password
[PASS] README.zh-CN.md: no hardcoded key or password

verify-deploy: 36 passed, 0 failed
ALL DEPLOYMENT CHECKS PASSED
```

### 4.3 `bash deploy/package-release.sh --skip-web-install --out-dir /tmp/lizen-t09-release-test`（exit 0）

```text
[lizen-release] building web dashboard (version 0.1.0, target aarch64-apple-darwin)

> shadcn-admin@2.2.1 build
> tsc -b && vite build

(!) Your Vite config uses features that are unsupported by `configLoader: 'native'`, which is planned to become the default in a future major version of Vite:
  - `__dirname` (vite.config.ts:21:25). Use `import.meta.dirname` instead
Set `VITE_CONFIG_NATIVE_IGNORE_WARNING=true` to suppress this warning.
vite v8.4.5 building client environment for production...
transforming...
✓ 2791 modules transformed.
rendering chunks...
computing gzip size...
dist/index.html                            1.46 kB │ gzip:   0.56 kB
dist/assets/index-mNADh4ZZ.css            96.97 kB │ gzip:  15.65 kB
dist/assets/404-CeTUQopc.js                0.07 kB │ gzip:   0.08 kB
dist/assets/500-CofxCEyg.js                0.07 kB │ gzip:   0.08 kB
dist/assets/plus-D8JOWnr1.js               0.18 kB │ gzip:   0.16 kB
dist/assets/copy-DkiV17B5.js               0.26 kB │ gzip:   0.22 kB
dist/assets/refresh-cw-B4aX-J5P.js         0.34 kB │ gzip:   0.24 kB
dist/assets/logo-Ctv2FGnu.js               0.49 kB │ gzip:   0.34 kB
dist/assets/content-section-CiboE6kd.js    0.59 kB │ gzip:   0.33 kB
dist/assets/dist-DjmSolVb.js               0.63 kB │ gzip:   0.44 kB
dist/assets/textarea-B7W7BSfN.js           0.63 kB │ gzip:   0.39 kB
dist/assets/503-JtRM6yBa.js                0.67 kB │ gzip:   0.39 kB
dist/assets/label-9rsvkSYd.js              0.73 kB │ gzip:   0.46 kB
dist/assets/403-BLpqhfJb.js                0.76 kB │ gzip:   0.44 kB
dist/assets/401-Cc1pRW3D.js                0.78 kB │ gzip:   0.45 kB
dist/assets/input-B5bsT_se.js              0.82 kB │ gzip:   0.45 kB
dist/assets/auth-layout-neeFBS1W.js        0.85 kB │ gzip:   0.46 kB
dist/assets/separator-CgDYMJL_.js          0.88 kB │ gzip:   0.48 kB
dist/assets/settings-CrFEm7xB.js           0.99 kB │ gzip:   0.50 kB
dist/assets/card-Dnr7bHXp.js               1.05 kB │ gzip:   0.42 kB
dist/assets/table-DelikFkD.js              1.14 kB │ gzip:   0.46 kB
dist/assets/badge-C72qs0t0.js              1.15 kB │ gzip:   0.55 kB
dist/assets/theme-switch-EbZsfZXz.js       1.62 kB │ gzip:   0.78 kB
dist/assets/useMutation-C7M5wRh6.js        2.29 kB │ gzip:   0.95 kB
dist/assets/route-GtKwzqQy.js              2.80 kB │ gzip:   1.26 kB
dist/assets/audit-BHQ4Z3YK.js              3.19 kB │ gzip:   1.21 kB
dist/assets/main-BTFcze2S.js               3.29 kB │ gzip:   1.54 kB
dist/assets/sign-in-DjeRLJpz.js            3.88 kB │ gzip:   1.78 kB
dist/assets/sessions-OFbWoCeb.js           3.92 kB │ gzip:   1.52 kB
dist/assets/_authenticated-C8gDKFyj.js     4.62 kB │ gzip:   1.20 kB
dist/assets/checkbox-DsBEinU8.js           5.02 kB │ gzip:   2.11 kB
dist/assets/blacklist-DrOOSsL8.js          6.03 kB │ gzip:   2.09 kB
dist/assets/status-badge-EtMbwTJV.js       8.46 kB │ gzip:   3.22 kB
dist/assets/route-6EKbEgee.js              9.61 kB │ gzip:   3.30 kB
dist/assets/keys-D0DqMdwP.js               9.98 kB │ gzip:   3.12 kB
dist/assets/users-CILJN4Ov.js             10.81 kB │ gzip:   3.44 kB
dist/assets/appearance-NWgKZ8A1.js        11.09 kB │ gzip:   3.93 kB
dist/assets/apps-C3JNBUwe.js              12.55 kB │ gzip:   3.34 kB
dist/assets/select-CY9SkeM6.js            23.14 kB │ gzip:   7.90 kB
dist/assets/dist-BlxP9C2z.js              24.08 kB │ gzip:   8.61 kB
dist/assets/otp-CTtejKS5.js               38.24 kB │ gzip:  14.48 kB
dist/assets/form-CBE0YKh1.js              46.27 kB │ gzip:  15.92 kB
dist/assets/search-provider-DSimWzSR.js   70.48 kB │ gzip:  20.84 kB
dist/assets/dropdown-menu-Dj0Wzgm6.js     72.48 kB │ gzip:  25.41 kB
dist/assets/index-81XPs-ee.js            564.99 kB │ gzip: 178.71 kB

[plugin builtin:vite-reporter]
(!) Some chunks are larger than 500 kB after minification. Consider:
- Using dynamic import() to code-split the application
- Use build.rolldownOptions.output.codeSplitting to improve chunking: https://rolldown.rs/reference/OutputOptions.codeSplitting
- Adjust chunk size limit for this warning via build.chunkSizeWarningLimit.
✓ built in 469ms
[lizen-release] web/dist/index.html ready
[lizen-release] building lizen-server --release --features embed-ui
   Compiling lizen-server v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-server)
    Finished `release` profile [optimized] target(s) in 1m 06s
[lizen-release] building lizen-sdk-core --release
    Finished `release` profile [optimized] target(s) in 0.35s
[lizen-release] packaging /tmp/lizen-t09-release-test/lizen-0.1.0-aarch64-apple-darwin.tar.gz
[lizen-release] packaging /tmp/lizen-t09-release-test/lizen-sdk-0.1.0-aarch64-apple-darwin.tar.gz
[lizen-release] generating SHA256SUMS.txt
f79298c263225002b533064e723b1dc476da115b7b3f340b40bcc3034549d8ee  lizen-0.1.0-aarch64-apple-darwin.tar.gz
c995608e24e7d0e82f6192952e85c40e1fbd49cc9912c8f23d52a2360f0b2103  lizen-sdk-0.1.0-aarch64-apple-darwin.tar.gz
[lizen-release] running packaged-binary self-check
[lizen-release] self-check: lizen init (temporary database, password via environment only)
initialized release-check@example.com
[lizen-release] self-check: lizen doctor (assert embedded frontend)
[OK] database: connected
[OK] sqlite_wal: enabled
[OK] migrations: all applied
[OK] master_key: valid (k1)
[OK] admin_initialized: 1 administrator(s)
[OK] system_clock: unix_secs=1798046973
[OK] frontend: embedded
[lizen-release] self-check: starting packaged lizen serve on 127.0.0.1:52991
[selfcheck] GET /healthz -> 200 {"protocol_version":1,"status":"ok","version":"0.1.0"}
[selfcheck] GET / -> 200 (contains <div id="root">)
[lizen-release] MEASURED binary=6.16 MB (6463632 bytes), idle RSS=10.31 MB (10560 KB)
target=aarch64-apple-darwin
version=0.1.0
binary=lizen
binary_bytes=6463632
binary_mb=6.16
idle_rss_kb=10560
idle_rss_mb=10.31
[lizen-release] self-check: stopping server gracefully
[lizen-release] OK: packaged lizen-0.1.0-aarch64-apple-darwin.tar.gz and lizen-sdk-0.1.0-aarch64-apple-darwin.tar.gz in /tmp/lizen-t09-release-test
[lizen-release] checksums: /tmp/lizen-t09-release-test/SHA256SUMS.txt
```

### 4.4 `rm -rf /tmp/lizen-t09-release-test` 与残留检查（exit 0）

```text
RM_EXIT=0
TEMP_DIR_CLEANED
NO_STAGE_DIRS
```

### 4.5 `python3 sdks/verify_abi_parity.py`（exit 0）

```text
[OK] parsed lizen_core.h: 16 exported functions (with full signatures), 13 status codes
[OK] C++ lizen.hpp: 16 functions + 13 status values
[OK] Python _ffi.py/errors.py: exact 16 prototypes/restypes + 13 statuses + c_void_p release safety
[OK] C# NativeMethods.cs/LizenStatus.cs: exact 16 DllImports + DLL name + Cdecl + ExactSpelling + per-param I1 + 13 statuses
[OK] EPL LizenSDK.e.txt: exact 16 @cdecl DLL commands (params/types/参考) + 13 constants
[OK] EPL example_main.e.txt: valid 如果/否则/如果结束 and logical .判断 conditions
[OK] verifier mutation self-tests: 12 negative ABI drift mutations rejected
ABI parity check PASSED: 16 functions x 4 languages, 13 status codes x 4 languages, exact Python/C#/EPL signatures, C# bool marshalling + EPL @cdecl + Python pointer release verified
```

### 4.6 `cargo test --workspace --quiet`（exit 0，20 个 test target / 98 项测试全部通过）

```text

running 1 test
.
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 8 tests
........
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 4.74s


running 1 test
.
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 20 tests
....................
test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s


running 23 tests
.......................
test result: ok. 23 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.24s


running 8 tests
........
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.19s


running 1 test
.
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 9 tests
.........
test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.66s


running 3 tests
...
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s


running 13 tests
.............
test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.44s


running 11 tests
...........
test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.05s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

### 4.7 Docker 实建结果

- 命令：`BUILDX_CONFIG=/tmp/lizen-buildx docker build -f deploy/Dockerfile -t lizen:t09-test .` → **exit 0**
- 构建日志末尾：

```text
#23 [runtime 3/4] COPY --from=rust-builder /src/target/release/lizen /usr/local/bin/lizen
#23 DONE 0.8s

#24 [runtime 4/4] COPY --from=rust-builder --chown=65532:65532 /out/data /data
#24 DONE 0.7s

#25 exporting to image
#25 exporting layers 3.7s done
#25 exporting manifest sha256:f632c998350b5aba7fdf6e251967de6f6332975c3eb4e6b02b6a25ae0b66d7da 0.0s done
#25 exporting config sha256:5d3c7b3248269ae12cd50384a24cafdc0613bb7cf67a40d094e6a6fef752cc79 0.0s done
#25 exporting attestation manifest sha256:03b38da221a9bc6767593bc80fc2f164ca3b355704ef79137f9f5cb87cdbceb3 0.0s done
#25 exporting manifest list sha256:757f7110af421e3dd842f352398cb19c8846564eba0e1e9f9a87d498dd03a896 0.0s done
#25 naming to docker.io/library/lizen:t09-test done
#25 DONE 4.6s
```

- `docker image inspect`：`Arch=arm64 Os=linux Size=13290480 User=nonroot:nonroot Entrypoint=["/usr/local/bin/lizen"] Cmd=["serve"] Healthcheck.Test=["CMD","/usr/local/bin/lizen","doctor"]`
- `docker run --rm lizen:t09-test keygen`：exit 0，输出形如 `k1:<redacted>`，证明 distroless 非 root 镜像内单二进制可运行。
- `docker history` 显示最终层 `COPY /src/target/release/lizen /usr/local/bin/lizen` 为 8.04 MB（Linux release 构建）。

---

## 5. 残留与边界自检

- `git status` 仅包含本报告所列 Allowed Paths 文件；`git diff --name-only main` 无 `web/**`、`crates/**`、`sdks/**`、`Cargo.toml`、`Cargo.lock` 及禁止文档路径。
- `/tmp/lizen-t09-release-test` 已在实测后删除；`/tmp/lizen-release-stage.*` 无残留；打包脚本 `SERVER_PID` 已优雅停止并 `wait`。
- 仓库内无新增 `__pycache__` / `.pyc` / C# `bin`/`obj` 跟踪文件；`web/dist` 与 `target` 为既有 `.gitignore` 忽略构建目录，未进入 Git 暂存区。
- 验证日志由 `python3 deploy/verify-deploy.py`、打包脚本、ABI 校验脚本与 `cargo test` 实测生成，无人工改写测试结果。

---

## 6. 总架构师独立审计修复（第 1 轮）

### 6.1 修复项

| 级别 | 位置 | 修复内容 |
|---|---|---|
| P1 | `deploy/install.sh` | 在 `lizen init` / `lizen doctor` 完成后、安装并启动 `lizen.service` 前，显式执行 `chown -R lizen:lizen "$DATA_DIR"` 与 `chmod 0750 "$DATA_DIR"`，解决 root + `umask 077` 创建的 `lizen.db`（`root:root 0600`）导致 `User=lizen` 启动时 `Permission denied` 崩溃循环；dry-run 计划输出同步展示该权限交接步骤 |
| P1 | `deploy/install.sh` | 写入 `/etc/systemd/system/lizen.service` 前读取 `deploy/lizen.service` 模板并做可转义 sed 渲染：`/etc/lizen/lizen.env` → `$CONFIG_DIR/lizen.env`、`/var/lib/lizen` → `$DATA_DIR`、`/usr/local/bin/lizen` → `$INSTALL_DIR/lizen`；临时文件 `chmod 0644` + `chown root:root` 后 `mv` 原子替换。已用包含 `&`、`|` 的自定义目录模拟验证渲染结果且无默认路径残留 |
| P1 | `deploy/verify-deploy.py` | 新增静态断言：`chown -R lizen:lizen "$DATA_DIR"` 与 `chmod 0750 "$DATA_DIR"` 必须位于 `lizen init` / `lizen doctor` 之后、unit 安装（`mv "$UNIT_TMP" "$UNIT_TARGET"`）与 `systemctl daemon-reload` 之前；断言三处 unit 路径替换语句、`escape_sed()` 转义 helper 存在且禁止直接复制原始模板；dry-run 输出新增权限交接与 unit 渲染计划检查。检查项由 36 项增至 43 项 |
| P2 | `deploy/package-release.sh` | 在 `msys*\|cygwin*` 环境下先执行 `SELFCHECK_DB_DIR="$(cygpath -m "$SELFCHECK_DIR")"`，再用 `DB_URL="sqlite://$SELFCHECK_DB_DIR/lizen.db?mode=rwc"`，防止 Windows `release.yml` 的 `x86_64-pc-windows-msvc` 自检因 MSYS2 `/tmp` 虚拟路径失败；POSIX 平台保持原路径 |
| P3 | `deploy/README.md` | 非交互安装示例改为 `sudo --preserve-env=LIZEN_INIT_PASSWORD bash deploy/install.sh --binary ./lizen --email admin@example.com`，不再通过 `env` 进程 argv 暴露密码 |
| P3 | `README.md` / `README.zh-CN.md` | 易语言 SDK 平台行修正为 `Windows 32-bit x86 DLL (i686-pc-windows-msvc), cdecl` / `Windows 32 位 x86 DLL（i686-pc-windows-msvc），cdecl`，与 `sdks/epl/README.md` 保持一致；`verify-deploy.py` 同步断言这两行及 deploy README 的 `--preserve-env` 写法 |

本轮修改文件（均在 Allowed Paths 内）：`deploy/install.sh`、`deploy/package-release.sh`、`deploy/verify-deploy.py`、`deploy/README.md`、`README.md`、`README.zh-CN.md`、`docs/tasks/T09-report.md`。未修改 `web/**`、`crates/**`、`sdks/**`、`Cargo.toml`、`Cargo.lock`。

### 6.2 修复后验收命令完整输出

#### 6.2.1 `python3 deploy/verify-deploy.py`（exit 0，43 passed, 0 failed）

```text
[PASS] Dockerfile: required markers present
[PASS] Dockerfile: three stages in order (web-builder, rust-builder, runtime)
[PASS] Dockerfile: no root USER
[PASS] Dockerfile no hardcoded master key: pattern check passed
[PASS] .dockerignore: required markers present
[PASS] Compose base: required markers present
[PASS] Compose base no hardcoded master key: pattern check passed
[PASS] Compose PostgreSQL overlay: required markers present
[PASS] PostgreSQL overlay has no default password: pattern check passed
[PASS] Compose MySQL overlay: required markers present
[PASS] MySQL overlay has no default password: pattern check passed
[PASS] .env.example: required markers present
[PASS] .env.example: LIZEN_MASTER_KEY left blank
[PASS] .env.example: no default administrator password
[PASS] CI workflow: required markers present
[PASS] ci.yml indentation uses spaces
[PASS] Release workflow: required markers present
[PASS] release.yml indentation uses spaces
[PASS] systemd unit: required markers present
[PASS] Nginx Baota template: required markers present
[PASS] install.sh: required markers present
[PASS] install.sh: password only via environment or hidden prompt
[PASS] install.sh: init invocation has no password flag
[PASS] install.sh: dry-run exits before host mutation
[PASS] install.sh: chown -R lizen:lizen + chmod 0750 run after init/doctor and before service start
[PASS] install.sh: systemd unit paths are rendered from --install-dir/--data-dir/--config-dir
[PASS] install.sh: unit template renderer escapes sed replacement metacharacters
[PASS] package-release.sh: required markers present
[PASS] package-release.sh: never deletes a hard-coded absolute path
[PASS] package-release.sh: init uses LIZEN_INIT_PASSWORD env only
[PASS] bash -n deploy/install.sh: exit 0
[PASS] bash -n deploy/package-release.sh: exit 0
[PASS] install.sh --dry-run: exit 0
[PASS] install.sh --dry-run output contains the planned safe steps
[PASS] deploy README non-interactive install: required markers present
[PASS] deploy/README.md: preserves password only through sudo --preserve-env
[PASS] secret scan: no hardcoded master key, admin password or weak defaults
[PASS] English README: required markers present
[PASS] Chinese README: required markers present
[PASS] English README EPL platform row: required markers present
[PASS] Chinese README EPL platform row: required markers present
[PASS] README.md: no hardcoded key or password
[PASS] README.zh-CN.md: no hardcoded key or password

verify-deploy: 43 passed, 0 failed
ALL DEPLOYMENT CHECKS PASSED
```

#### 6.2.2 `bash deploy/package-release.sh --skip-web-install --out-dir /tmp/lizen-t09-release-test && rm -rf /tmp/lizen-t09-release-test`（exit 0）

```text
[lizen-release] building web dashboard (version 0.1.0, target aarch64-apple-darwin)

> shadcn-admin@2.2.1 build
> tsc -b && vite build

(!) Your Vite config uses features that are unsupported by `configLoader: 'native'`, which is planned to become the default in a future major version of Vite:
  - `__dirname` (vite.config.ts:21:25). Use `import.meta.dirname` instead
Set `VITE_CONFIG_NATIVE_IGNORE_WARNING=true` to suppress this warning.
vite v8.4.5 building client environment for production...
transforming...
✓ 2791 modules transformed.
rendering chunks...
computing gzip size...
dist/index.html                            1.46 kB │ gzip:   0.56 kB
dist/assets/index-mNADh4ZZ.css            96.97 kB │ gzip:  15.65 kB
dist/assets/404-CeTUQopc.js                0.07 kB │ gzip:   0.08 kB
dist/assets/500-CofxCEyg.js                0.07 kB │ gzip:   0.08 kB
dist/assets/plus-D8JOWnr1.js               0.18 kB │ gzip:   0.16 kB
dist/assets/copy-DkiV17B5.js               0.26 kB │ gzip:   0.22 kB
dist/assets/refresh-cw-B4aX-J5P.js         0.34 kB │ gzip:   0.24 kB
dist/assets/logo-Ctv2FGnu.js               0.49 kB │ gzip:   0.34 kB
dist/assets/content-section-CiboE6kd.js    0.59 kB │ gzip:   0.33 kB
dist/assets/dist-DjmSolVb.js               0.63 kB │ gzip:   0.44 kB
dist/assets/textarea-B7W7BSfN.js           0.63 kB │ gzip:   0.39 kB
dist/assets/503-JtRM6yBa.js                0.67 kB │ gzip:   0.39 kB
dist/assets/label-9rsvkSYd.js              0.73 kB │ gzip:   0.46 kB
dist/assets/403-BLpqhfJb.js                0.76 kB │ gzip:   0.44 kB
dist/assets/401-Cc1pRW3D.js                0.78 kB │ gzip:   0.45 kB
dist/assets/input-B5bsT_se.js              0.82 kB │ gzip:   0.45 kB
dist/assets/auth-layout-neeFBS1W.js        0.85 kB │ gzip:   0.46 kB
dist/assets/separator-CgDYMJL_.js          0.88 kB │ gzip:   0.48 kB
dist/assets/settings-CrFEm7xB.js           0.99 kB │ gzip:   0.50 kB
dist/assets/card-Dnr7bHXp.js               1.05 kB │ gzip:   0.42 kB
dist/assets/table-DelikFkD.js              1.14 kB │ gzip:   0.46 kB
dist/assets/badge-C72qs0t0.js              1.15 kB │ gzip:   0.55 kB
dist/assets/theme-switch-EbZsfZXz.js       1.62 kB │ gzip:   0.78 kB
dist/assets/useMutation-C7M5wRh6.js        2.29 kB │ gzip:   0.95 kB
dist/assets/route-GtKwzqQy.js              2.80 kB │ gzip:   1.26 kB
dist/assets/audit-BHQ4Z3YK.js              3.19 kB │ gzip:   1.21 kB
dist/assets/main-BTFcze2S.js               3.29 kB │ gzip:   1.54 kB
dist/assets/sign-in-DjeRLJpz.js            3.88 kB │ gzip:   1.78 kB
dist/assets/sessions-OFbWoCeb.js           3.92 kB │ gzip:   1.52 kB
dist/assets/_authenticated-C8gDKFyj.js     4.62 kB │ gzip:   1.20 kB
dist/assets/checkbox-DsBEinU8.js           5.02 kB │ gzip:   2.11 kB
dist/assets/blacklist-DrOOSsL8.js          6.03 kB │ gzip:   2.09 kB
dist/assets/status-badge-EtMbwTJV.js       8.46 kB │ gzip:   3.22 kB
dist/assets/route-6EKbEgee.js              9.61 kB │ gzip:   3.30 kB
dist/assets/keys-D0DqMdwP.js               9.98 kB │ gzip:   3.12 kB
dist/assets/users-CILJN4Ov.js             10.81 kB │ gzip:   3.44 kB
dist/assets/appearance-NWgKZ8A1.js        11.09 kB │ gzip:   3.93 kB
dist/assets/apps-C3JNBUwe.js              12.55 kB │ gzip:   3.34 kB
dist/assets/select-CY9SkeM6.js            23.14 kB │ gzip:   7.90 kB
dist/assets/dist-BlxP9C2z.js              24.08 kB │ gzip:   8.61 kB
dist/assets/otp-CTtejKS5.js               38.24 kB │ gzip:  14.48 kB
dist/assets/form-CBE0YKh1.js              46.27 kB │ gzip:  15.92 kB
dist/assets/search-provider-DSimWzSR.js   70.48 kB │ gzip:  20.84 kB
dist/assets/dropdown-menu-Dj0Wzgm6.js     72.48 kB │ gzip:  25.41 kB
dist/assets/index-81XPs-ee.js            564.99 kB │ gzip: 178.71 kB

[plugin builtin:vite-reporter]
(!) Some chunks are larger than 500 kB after minification. Consider:
- Using dynamic import() to code-split the application
- Use build.rolldownOptions.output.codeSplitting to improve chunking: https://rolldown.rs/reference/OutputOptions.codeSplitting
- Adjust chunk size limit for this warning via build.chunkSizeWarningLimit.
✓ built in 437ms
[lizen-release] web/dist/index.html ready
[lizen-release] building lizen-server --release --features embed-ui
   Compiling lizen-server v0.1.0 (/Users/tfone/.gemini/antigravity/scratch/lizen/crates/lizen-server)
    Finished `release` profile [optimized] target(s) in 44.27s
[lizen-release] building lizen-sdk-core --release
    Finished `release` profile [optimized] target(s) in 0.38s
[lizen-release] packaging /tmp/lizen-t09-release-test/lizen-0.1.0-aarch64-apple-darwin.tar.gz
[lizen-release] packaging /tmp/lizen-t09-release-test/lizen-sdk-0.1.0-aarch64-apple-darwin.tar.gz
[lizen-release] generating SHA256SUMS.txt
bbde35832e2cc9c8e00d1fba5934f985610f2a2a1da9507faef841eb1571b48a  lizen-0.1.0-aarch64-apple-darwin.tar.gz
188b516a8e2207b061890caeb0605f677c19bc96c73c57d8b9a575713b41bf05  lizen-sdk-0.1.0-aarch64-apple-darwin.tar.gz
[lizen-release] running packaged-binary self-check
[lizen-release] self-check: lizen init (temporary database, password via environment only)
initialized release-check@example.com
[lizen-release] self-check: lizen doctor (assert embedded frontend)
[OK] database: connected
[OK] sqlite_wal: enabled
[OK] migrations: all applied
[OK] master_key: valid (k1)
[OK] admin_initialized: 1 administrator(s)
[OK] system_clock: unix_secs=1798047994
[OK] frontend: embedded
[lizen-release] self-check: starting packaged lizen serve on 127.0.0.1:53736
[selfcheck] GET /healthz -> 200 {"protocol_version":1,"status":"ok","version":"0.1.0"}
[selfcheck] GET / -> 200 (contains <div id="root">)
[lizen-release] MEASURED binary=6.16 MB (6463632 bytes), idle RSS=10.41 MB (10656 KB)
target=aarch64-apple-darwin
version=0.1.0
binary=lizen
binary_bytes=6463632
binary_mb=6.16
idle_rss_kb=10656
idle_rss_mb=10.41
[lizen-release] self-check: stopping server gracefully
[lizen-release] OK: packaged lizen-0.1.0-aarch64-apple-darwin.tar.gz and lizen-sdk-0.1.0-aarch64-apple-darwin.tar.gz in /tmp/lizen-t09-release-test
[lizen-release] checksums: /tmp/lizen-t09-release-test/SHA256SUMS.txt
```

清理确认输出：

```text
PACKAGE_EXIT=0
RM_EXIT=0
TEMP_DIR_CLEANED
NO_STAGE_DIRS
```

本轮实测：单二进制 **6.16 MB（6,463,632 字节）**；空载 RSS 本次读数 **10.41 MB（10,656 KB）**（macOS 页面回收导致多次读数在 8.94–74.34 MB 间波动，physical footprint 约 67.4 MB；README 已如实标注范围）。

#### 6.2.3 `python3 sdks/verify_abi_parity.py`（exit 0）

```text
[OK] parsed lizen_core.h: 16 exported functions (with full signatures), 13 status codes
[OK] C++ lizen.hpp: 16 functions + 13 status values
[OK] Python _ffi.py/errors.py: exact 16 prototypes/restypes + 13 statuses + c_void_p release safety
[OK] C# NativeMethods.cs/LizenStatus.cs: exact 16 DllImports + DLL name + Cdecl + ExactSpelling + per-param I1 + 13 statuses
[OK] EPL LizenSDK.e.txt: exact 16 @cdecl DLL commands (params/types/参考) + 13 constants
[OK] EPL example_main.e.txt: valid 如果/否则/如果结束 and logical .判断 conditions
[OK] verifier mutation self-tests: 12 negative ABI drift mutations rejected
ABI parity check PASSED: 16 functions x 4 languages, 13 status codes x 4 languages, exact Python/C#/EPL signatures, C# bool marshalling + EPL @cdecl + Python pointer release verified
```

#### 6.2.4 `cargo test --workspace --quiet`（exit 0，20 个 test target / 98 项测试全部通过）

```text

running 1 test
.
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 8 tests
........
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 4.78s


running 1 test
.
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 20 tests
....................
test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s


running 23 tests
.......................
test result: ok. 23 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.24s


running 8 tests
........
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.06s


running 1 test
.
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 9 tests
.........
test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.54s


running 3 tests
...
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s


running 13 tests
.............
test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.43s


running 11 tests
...........
test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.95s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```
