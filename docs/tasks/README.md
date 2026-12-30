# Lizen 协作工作流（Architect ↔ DeepSeek Harness）

本项目采用 **Git 分支 + 契约任务单** 的无监听、零竞态协作协议。

---

## 角色边界

| 角色 | 职责 | 绝对红线 |
|---|---|---|
| **总架构师（Antigravity）** | 编写 `docs/tasks/Txx-*.md` 任务书、定义接口契约、只读 Code Review、运行测试与安全验收、提出返工单与 UI 接入方案 | 未经用户明确同意，**不直接编写或修改业务源码** |
| **执行工程师（DeepSeek Harness）** | 按任务书在独立 Git 分支编码实现、补齐单元测试、自检通过后产出 `docs/tasks/Txx-report.md` | **严禁修改 `web/**`**；严禁越界修改 `Allowed Paths` 之外的文件 |

---

## 标准流转闭环

1. **派发任务**：总架构师在 `docs/tasks/` 下生成 `Txx-<name>.md`（含文件白名单、禁止清单、接口签名、安全红线与验收命令）。
2. **DeepSeek 施工**：在 DeepSeek Harness 中切出分支并执行（直接复制下方标准指令即可）。
3. **交付报告**：DeepSeek 完成自检并提交到任务分支，写入 `docs/tasks/Txx-report.md`。
4. **总架构师验收**：用户通知总架构师「验收 Txx」，架构师执行：
   - `git diff --name-only main` 核验零越界（尤其确认 `web/` 零改动）；
   - 逐行审查安全、并发、跨库兼容与 lint 红线；
   - 实跑全量 `cargo test`、`clippy -D warnings`、`fmt --check`。
5. **收口或返工**：
   - 验收通过 → 合并 `main`，进入下一任务（涉及接口上线的里程碑，同步给出后台 UI 接入方案待用户批准）；
   - 验收未通过 → 输出精确到文件与行号的 `docs/tasks/Txx-fixes.md`，交回 DeepSeek 修复。

---

## 给 DeepSeek Harness 的标准派发口令模板

```text
请严格阅读并遵守 `AGENTS.md` 与 `docs/tasks/T12-risk-engine-geoip.md` 的全部要求：
1. 从 `main` 切出新分支 `feat/t12-risk-engine`（不要在 `main` 直接修改）。
2. 只允许修改任务书 `Allowed Paths` 列出的路径（`Cargo.toml` 仅允许新增 `maxminddb = "0.35.0"` 且严禁开启 `mmap` 或 `unsafe-str-decode`；`crates/lizen-sdk-core/tests/t07_sdk_e2e.rs` 仅允许补 `geoip_db: None` 一行），严禁修改 `web/**`、`crates/lizen-proto/**`、`crates/lizen-sdk-core/src/**`、`crates/lizen-cloudfn/**`、`sdks/**` 及任何未授权文件，严禁向仓库提交真实 MaxMind `.mmdb` 二进制文件。
3. 完成 v0.2 风控三库迁移（`risk_rules` / `risk_events`）、`GeoIpPort` 与 `MmdbGeoIp` 离线解析、4 类风控规则引擎（`rapid_unbind` / `geo_impossible_travel` / `shared_account` / `brute_force`）与安全挂载、`active_sessions.region_code` 与 `audit_logs.region` 自动填充、`lizen doctor` `geoip_db` 诊断、Admin REST API 以及全部单测/三库契约/E2E 回归测试后，运行任务书 §5 列出的每一条验收命令，确认零错误、零警告。
4. 将改动清单、安全边界与防定向锁死设计摘要、以及 §5 全部命令的完整原始输出写入 `docs/tasks/T12-report.md`，提交至分支 `feat/t12-risk-engine` 后汇报完成。
```

## 任务索引

### v0.1 里程碑（已收官）

| 任务单 | 模块 | 分支 | 状态 | 后台接入点 |
|---|---|---|---|---|
| `T01` | 工程底座 & Cargo Workspace | `main` | ✅ 已完成 | — |
| `T02` | `lizen-proto` Wire v1 密码学与离线租约 | `main` | ✅ 已完成 | — |
| [T03](./T03-lizen-storage.md) | `lizen-domain` 端口契约 + `lizen-storage` 三库与内存 StateStore | `main` (`3c6d0b2`) | ✅ 已验收合并 | — |
| [T04](./T04-lizen-domain.md) | `lizen-domain` 核心业务服务（激活/登录/换绑/心跳/强制2FA/Wire网关） | `main` (`3d28f75`) | ✅ 已验收合并 | — |
| [T05](./T05-lizen-server.md) | `lizen-server` CLI + Wire v1 `/v1/rpc` `/v1/ws` + 强制 2FA Admin REST API + `rust-embed` | `main` (`093f0a3`) | ✅ 已验收合并 | **→ 已触发 T06 UI 接入** |
| [T06](./T06-web-wire.md) | `web/` 接入真实 Admin API（严格沿用 `satnaing/shadcn-admin`，自动双语） | `main` (`0eba1aa`) | ✅ 已验收合并 | 单二进制 `embed-ui` 实机全链路验收通过 |
| [T07](./T07-lizen-sdk-core.md) | `lizen-sdk-core` 零-tokio C ABI + 跨平台 HWID + TLS SPKI Pinning + C 头文件 | `main` (`8bd4f34`) | ✅ 已验收合并 | — |
| [T08](./T08-language-sdks.md) | C/C++17、C#/.NET、Python 3.9+、易语言薄封装 SDK + 跨语言真实联调 | `main` (`b7ba2da`) | ✅ 已验收合并 | — |
| [T09](./T09-release-packaging.md) | Docker / 宝塔脚本 + 三库 CI 矩阵 + `rust-embed` 单文件发行打包 + v0.1 README | `main` (`44fd945`) | ✅ 已验收合并 | v0.1 里程碑全部收官 |

### v0.1.1 安全加固 & v0.2 演进规划

| 任务单 | 模块 | 分支 | 状态 | 后台接入点 |
|---|---|---|---|---|
| [T10](./T10-security-hardening-and-ci.md) | 受信代理 CIDR & 从右往左 XFF + 防管理员锁死 DoS + 审计网络取证 + Windows/CI 全绿修复 | `main` (`f3840a7`, PR #1) | ✅ 已验收合并 | 零 UI 变更；PR #1 CI 8/8 全绿 |
| [T11](./T11-lizen-cloudfn.md) | `lizen-cloudfn` QuickJS 隔离沙箱（`rquickjs 0.15`）+ 加密远程变量 + 应用级 KV + Wire `eval_fn`/`get_vars` + CI/Release 降风控 | `main` (`4c6b412`, PR #2) | ✅ 已验收合并 | PR #2 CI 8/8 全绿；已通过 `T11b` 完成后台 UI 接入 |
| `T11b` | `web/` 远程变量与云函数管理 / 在线试运行 / 历史回滚 / KV 查看器接入（严格沿用 `satnaing/shadcn-admin`） | `main` (`14c37a4`, PR #3) | ✅ 已验收合并 | PR #3 CI 8/8 全绿；单二进制 `embed-ui` 实机浏览器全链路验收通过 |
| [T12](./T12-risk-engine-geoip.md) | 规则风控引擎（高频换绑 / 异地瞬移 / 共享账号 / 防锁死爆破处置）+ 离线 MaxMind GeoIP（`maxminddb 0.35`） | `feat/t12-risk-engine` | 🚧 已派发待施工 | 验收合并后由架构师安排后台风控 UI 接入 |
| `T13`（规划） | OpenAPI 3.1 (`utoipa`) + HMAC-SHA256 重试 Webhook 引擎 + Prometheus `/metrics` | `feat/t13-webhooks-openapi` | ⏳ 规划中 | 需触发后台 Webhook 投递日志页面接入 |
| `T14`（规划） | 作用域化开发者 API Key + 多管理员 RBAC（`owner`/`developer`）+ `web/` v0.2 统一接入 | `feat/t14-rbac-api-keys` | ⏳ 规划中 | 架构师主导 `web/` 统一接入验收 |
