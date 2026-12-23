# Task T06：`web/` 仪表盘接入真实 Admin REST API（待用户批准后执行）

- **目标分支**：`feat/t06-web-wire`（基于 `main` 切出）
- **执行边界**：**仅限总架构师在获得用户明确批准后执行**；DeepSeek Harness 严禁触碰 `web/**`。
- **后端依赖**：T05（`lizen-server` Admin REST API 契约详见 `docs/tasks/T05-report.md` 第 3 节）

---

## 1. 铁律约束（严格遵守 `AGENTS.md` §1 & §2）

1. **视觉体系一丝不改**：
   - 保留 `satnaing/shadcn-admin` 全部原版 CSS 变量（`web/src/styles/theme.css`、`index.css`）、`Manrope` / `Inter` 字体、圆角、间距、侧边栏结构、`Header`、`ThemeSwitch`、`CommandMenu`（`⌘K`）、`DataTable`、`Dialog`/`Sheet`/`Drawer` 与全部 `src/components/ui/*` 原语。
   - 不自创配色、不改主题、不加额外装饰卡片或悬浮效果。
2. **零废话文案**：
   - 标题下方不堆解释性副标题；不出现内部架构术语（如「Wire v1」「SQLite WAL」「In-Memory StateStore」「库内仅存哈希」等），仅在「一次性明文卡密弹窗」「私钥/2FA 安全确认」等安全必需处给出一句极短提示。
   - 按钮与标签保持精炼（中文 2–4 字，英文 1–2 词）。
3. **原生中英双语（已锁定产品决策）**：
   - 首次打开按浏览器语言自动判定（`navigator.language` 以 `zh` 开头默认简体中文，其余默认英文），持久化至 `localStorage`。
   - 顶栏 `ThemeSwitch` 旁增加一个极简 `中 / EN` 切换按钮（沿用原版 `Button variant="ghost" size="icon"` 原语，视觉零违和）。

---

## 2. 路由与页面映射（逐一替换 `shadcn-admin` 模板里的模拟页）

保留原版 TanStack Router 布局壳（`AuthenticatedLayout` + `AuthLayout`），仅将模板示例菜单替换为 Lizen 真实业务模块：

| 侧边栏菜单（中 / EN） | 路由 | 沿用的原版 `shadcn-admin` 页面骨架 | 对接的 T05 真实接口 |
|---|---|---|---|
| **登录 / Sign In** | `/sign-in` | `features/auth/sign-in`（去掉注册/第三方登录按钮与条款废话） | `POST /api/v1/admin/auth/login` |
| **双因素验证 / 2FA** | `/otp` | `features/auth/otp`（6 位 `InputOTP`；首次登录自动展示二维码 + Base32 密钥） | `POST /api/v1/admin/auth/2fa/enroll` / `verify` |
| **总览 / Overview** | `/` | `features/dashboard`（4 张统计卡片 + 最近审计列表） | `GET /api/v1/admin/overview` |
| **应用 / Apps** | `/apps` | `features/apps`（卡片列表 + 新建弹窗 + 策略抽屉 + 公钥一键复制） | `GET/POST /api/v1/admin/apps`、`GET /apps/{id}`、`PATCH /apps/{id}/policy` |
| **卡密 / Keys** | `/keys` | `features/tasks` 的 `DataTable` 骨架（按应用切换、状态筛选、批量铸造弹窗含一次性明文导出、冻结/作废） | `GET /apps/{id}/keys`、`POST /keys/batch`、`PATCH /keys/{id}/status` |
| **用户 / Subjects** | `/users` | `features/users` 的 `DataTable` 骨架（主体与权益抽屉、封禁/解冻联动踢线、设备解绑、签发离线租约） | `GET /apps/{id}/subjects`、`PATCH /subjects/{id}/status`、`GET /devices`、`POST /unbind`、`POST /offline-lease` |
| **会话 / Sessions** | `/sessions` | 标准 `DataTable`（在线会话实时列表、一键踢下线） | `GET /apps/{id}/sessions`、`POST /sessions/{id}/kick` |
| **黑名单 / Blacklist** | `/blacklist` | 标准 `DataTable`（IP / CIDR / HWID / 主体黑名单增删查） | `GET/POST /api/v1/admin/blacklist`、`DELETE /blacklist/{id}` |
| **审计 / Audit** | `/audit` | 标准只读 `DataTable`（按应用过滤、分页查看审计流水） | `GET /api/v1/admin/audit-logs` |
| **设置 / Settings** | `/settings/appearance` | 保留原版外观点亮/暗色与字体偏好设置（移除虚假个人资料/账单占位） | 本地偏好 + `GET /api/v1/admin/auth/me` |

> **移除模板无关占位项**：清理 `Chats`、`Tasks`、`Help Center`、`Sign Up`、`Forgot Password`、`Sign In (2 Col)`、`SidebarSponsors` 等与 Lizen 无关的示例菜单项，使侧边栏干净克制。

---

## 3. 认证与 API 客户端层设计

1. **`web/src/lib/api.ts`**：
   - 基于 `axios`（模板已内置）封装统一实例：`withCredentials: true`（自动携带服务端 `HttpOnly` Cookie `lizen_admin_session`），绝不在 `localStorage` 存正式会话密钥。
   - 统一拦截器：遇到 `401` 自动清空前端登录态并跳转 `/sign-in?redirect=...`；将 `{ error: { code, message } }` 映射为双语可读提示并通过 `sonner` toast 反馈。
   - `vite.config.ts` 增加本地开发代理 `server.proxy: { '/api': 'http://127.0.0.1:8080', '/v1': ..., '/healthz': ... }`，支持开发期零 CORS 配置直连本地 `lizen serve`；生产期由 `lizen --features embed-ui` 同源托管。
2. **路由守卫（`routes/_authenticated/route.tsx`）**：
   - 进入受保护路由前调用 `GET /api/v1/admin/auth/me`（通过 TanStack Query 缓存），未登录重定向 `/sign-in`。
   - 登录流程严格闭环：
     - `login` 返回 `requires_2fa_enrollment` → 内存态（Zustand，不落盘）暂存 `challenge_token`/`totp_secret`/`otpauth_uri` → 跳转 `/otp` 渲染本地 SVG 二维码（零外部网络请求，使用轻量离线二维码生成或纯本地 `qrcode` 库）+ 6 位 `InputOTP` 完成强制绑定；
     - `login` 返回 `requires_2fa_verification` → 跳转 `/otp` 输入 6 位 TOTP 码验证；
     - 若 `challenge_token` 被消耗（如输错验证码），明确提示并一键返回密码页重新发起，避免卡死。
3. **单文件打包闭环**：
   - T06 完成后执行 `npm run build` 更新 `web/dist`，并复跑 `cargo build --release -p lizen-server --features embed-ui` 验证单二进制内嵌新版真实仪表盘，实机启动 `lizen init` + `lizen serve` 通过浏览器完整走通「登录 → 强制 2FA 绑定 → 创建应用 → 铸造卡密 → 踢线 → 审计日志」全链路！

---

## 4. 验收标准

- `cd web && npm run build && npm run lint` 零错误通过；
- `cargo check -p lizen-server --features embed-ui` 与 `cargo test --workspace` 零错误通过；
- 浏览器实测暗色/亮色主题、中英双语切换、侧边栏视觉与 `satnaing/shadcn-admin` 一致且无任何废话文案。
