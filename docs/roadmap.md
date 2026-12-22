# Lizen 三阶段开源路线图（Roadmap）

本路线图采用 **三阶段敏捷开源策略**：先以极轻、极美、极安全的核心引擎迅速开源引爆社区（`v0.1`），再补齐纵深防破解护城河与生态集成（`v0.2`），最后完善商业闭环与多租户云平台能力（`v0.3 → v1.0`）。

---

## Phase 1：`v0.1` — 开源引爆 MVP（目标周期：6–10 周）

> **核心目标**：做到“下载即跑、颜值惊艳、密码学硬核、多语言一键接入”，足以在 GitHub Trending、Hacker News (Show HN)、Reddit (r/rust, r/selfhosted)、V2EX 与掘金一炮打响。

### 1.1 协议与服务端底座
- [ ] `lizen-proto`：实现 Wire v1 加密信封（Ed25519 + X25519 + HKDF-SHA256 + ChaCha20-Poly1305）、时间戳/Nonce 防重放与 Ed25519 离线租约编码/校验，补齐测试向量（Test Vectors）
- [ ] `lizen-storage`：完成 SeaORM 核心实体与迁移脚本，在 CI 矩阵中对 **SQLite (WAL) / PostgreSQL / MySQL** 全部跑通集成测试
- [ ] `StateStore`：实现零依赖单机内存引擎（`Moka` + `DashMap` + `broadcast`）
- [ ] 静态密钥保护：实现基于 `MASTER_KEY` 的信封加密与 `lizen init / serve / migrate / keygen / doctor` CLI

### 1.2 核心认证与在线控制
- [ ] 统一 `Subject + Entitlement` 模型：应用级自由切换“单卡密直登 / 账号密码 + 卡密充值 / 混合模式”
- [ ] 卡密全生命周期：批量生成、一次性导出（库内仅存哈希）、时长卡/次数卡/永久卡、按批次冻结与作废
- [ ] 多因子硬件指纹（严格模式 & 容错模糊匹配）、设备换绑次数与换绑扣时、多开并发策略（拒新 / 顶号）
- [ ] **双传输层在线控制**：加密 HTTP 定时心跳（带 Token Rotation 防令牌复制）+ WebSocket 实时长连接（秒级踢人下线、公告推送、版本更新与强制更新）
- [ ] 基础安全：管理员 Argon2id + TOTP/Passkey 2FA、IP/设备黑名单、操作审计日志与基础速率限制

### 1.3 极致美学仪表盘（内嵌于单二进制）
- [ ] React + Vite + TypeScript + shadcn/ui + Tailwind，通过 `rust-embed` 内嵌单文件
- [ ] Linear / Vercel 风格极简界面：暗色/亮色主题、`⌘K` 全局命令面板、原生中英双语切换
- [ ] 核心页面：实时在线概览大盘、应用与协议密钥管理、卡密生成与批次管理、用户与设备管理、在线会话一键踢人、公告与版本发布、基础审计日志

### 1.4 客户端 SDK 与一键交付
- [ ] `lizen-sdk-core`：Rust 客户端核心（Wire v1、多因子 HWID 采集、离线租约验签、TLS SPKI 证书锁定），编译输出跨平台静态/动态库与 `cbindgen` C 头文件
- [ ] 首发四大薄封装 SDK + 10 行接入示例：**C/C++、C#/.NET、Python、易语言（.ec 模块 + 32/64 位 DLL）**
- [ ] 交付与推广：Linux/macOS/Windows 单文件 Release、Docker 镜像（< 50 MB）、宝塔面板一键部署脚本、免注册在线 Live Demo

**v0.1 发布验收标准：**
- 单文件静态运行，空载内存 < 30 MB，冷启动 < 500 ms；
- 端到端加密握手 + 离线租约 + 四语言 SDK 全部通过自动化集成测试；
- 抓包重放、篡改响应、并发双花核销卡密测试 100% 拦截。

---

## Phase 2：`v0.2` — 安全护城河与开放生态版（+4–6 周）

> **核心目标**：建立“即使本地跳过验证也没用”的纵深防御能力，并用 OpenAPI + Webhook 打通现代开发者工作流。

### 2.1 云函数与加密远程变量
- [ ] `lizen-cloudfn`：内嵌 QuickJS 隔离沙箱（独立有界线程池、内存上限与 CPU 超时强杀、零文件/OS 权限）
- [ ] 宿主受控 API：`lizen.env`（远程变量）、`lizen.ctx`（当前认证主体与权益）、`lizen.kv`（带配额的应用级 KV）
- [ ] 仪表盘集成 **Monaco Editor**（TypeScript 类型智能提示、一键测试运行、版本历史回滚）
- [ ] 加密远程变量（未授权不可见，经信封加密落盘，仅对合法活跃会话加密下发）

### 2.2 规则风控引擎与防刷
- [ ] 内置可热更新的离线 IP 地理库（兼容 `ip2region` / MaxMind GeoLite2）
- [ ] 可配置应用级风控规则：短时高频换绑、异地跨区不可能旅行登录、疑似共享账号检测、密码/卡密爆破
- [ ] 多级自动处置动作：高危审计告警、Webhook 通知、自动冻结权益、自动拉黑 IP / 硬件因子
- [ ] 本地无感 PoW（工作量证明）防刷挑战 + 可选 Cloudflare Turnstile 集成

### 2.3 API-First 与事件驱动生态
- [ ] 后端通过 `utoipa` 自动生成并托管 **OpenAPI 3.1** 规范与交互式 API 文档
- [ ] 签名重试 Webhook 引擎（`HMAC-SHA256` 签名、指数退避重试、仪表盘投递日志与一键重放），内置飞书 / 钉钉 / 企业微信 / Telegram / Discord 告警模板
- [ ] Prometheus `/metrics` 指标与结构化 JSON 日志导出（对接 Grafana / OpenTelemetry）

---

## Phase 3：`v0.3 → v1.0` — 商业闭环与多租户 SaaS 平台版（+6–8 周）

> **核心目标**：打通软件变现全链路（自动发卡 + 多级代理分销），并完成多机集群压测与官方 Cloud 平台能力。

### 3.1 代理分销与复式资金账本
- [ ] 不可篡改的复式流水账本（`agent_ledger_entries` + 唯一幂等键 + 行锁余额校验）
- [ ] 支持可配置 1–3 级代理树状分润、代理专属拿卡价、授权应用隔离、批量自助提卡
- [ ] 同前端角色隔离的 **代理专属门户**（余额充值、提卡记录、下级分润明细、自助改密/2FA）

### 3.2 统一支付驱动与极简内置商品页
- [ ] `lizen-payments`：统一 `PaymentProvider` Trait 与幂等验签回调网关
- [ ] 原生内置四大支付通道：**支付宝、微信支付 V3、通用易支付协议、Stripe** + 外部发卡站 Webhook 接口
- [ ] 可一键开关的极简 **Storefront 商品页**（Linear 风格、自定义品牌 Logo/域名、自动发卡/自动续费与自助查单）

### 3.3 多租户平台模式与高可用集群
- [ ] 完整启用 `server.mode = "platform"`：开发者自助注册、邮箱验证、Workspace 套餐配额与平台超管后台
- [ ] `RedisStateStore`（兼容 Redis / Valkey / Dragonfly）：多实例跨节点防重放、分布式限流、Pub/Sub 跨机 WebSocket 秒级踢人
- [ ] 公开基准压测报告（单机 SQLite vs PostgreSQL + Redis 集群）、安全审计检查清单与正式发布 **Lizen v1.0**
- [ ] 拓展更多语言 SDK（Go、Java/Kotlin、Swift、Node.js/Electron、Lua）及 WebAssembly 云函数运行时评估
