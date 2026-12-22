# Lizen 加密通信协议规范（Wire Protocol v1）

本文档定义 Lizen 客户端（`lizen-sdk-core` 及任何第三方实现）与服务端之间的通信加密、认证握手、双模式心跳、多因子设备指纹、离线租约及静态密钥保护规范。

> 遵循 **Kerckhoffs 原则**：本协议完全公开透明，系统安全性完全由标准现代密码学原语与私钥保密性保障，严禁任何“黑盒混淆式加密”。

---

## 1. 密码学原语清单

| 用途 | 选定算法 | 说明 |
|---|---|---|
| **服务端身份与响应签名** | `Ed25519` | 每个 Application 独立密钥对；公钥内嵌客户端，私钥信封加密存于服务端 |
| **临时密钥协商（前向保密）** | `X25519` | 每次请求或会话使用临时密钥对协商共享秘密 |
| **密钥派生（KDF）** | `HKDF-SHA256` | 绑定协议版本、方向标签与 `app_id`，派生独立对称密钥 |
| **对称认证加密（AEAD）** | `ChaCha20-Poly1305` | 用于通信信封；静态落盘信封加密使用 `XChaCha20-Poly1305`（24-byte 随机 Nonce） |
| **通用摘要 / HMAC** | `SHA-256` / `HMAC-SHA256` | 卡密哈希、令牌哈希、Webhook 签名 |
| **密码哈希** | `Argon2id` | 管理员与终端用户密码存储（推荐参数 `m=65536, t=3, p=1`） |

**明确禁止的算法**：RSA-PKCS1v1.5、RC4、DES/3DES、AES-ECB、无认证的 AES-CBC、MD5、SHA-1。

---

## 2. 传输安全前置条件

1. 生产环境要求使用 **HTTPS / WSS（TLS 1.2+ / 1.3）**。
2. `lizen-sdk-core` 支持可选的 **TLS SPKI 证书锁定（Certificate Pinning）**（支持主/备双 Pin 防止证书轮换中断），用于阻断客户端本机安装伪造根证书进行的抓包拦截。
3. 即使外层 TLS 被本机代理（如 Fiddler / Charles / mitmproxy）解密，内层 Lizen Wire v1 协议依然保证：
   - 抓包者无法看到明文业务数据（X25519 + ChaCha20-Poly1305）；
   - 抓包者无法篡改响应或搭假服务器（Ed25519 签名验证必败）；
   - 抓包者无法重放历史成功响应（时间戳 + 一次性 `client_nonce` 绑定校验必败）。

---

## 3. 通用加密信封（Envelope v1）

所有客户端接口统一走 `POST /v1/rpc`（或 WebSocket 二进制/JSON 帧），序列化采用确定性编码（`v1` 默认使用紧凑 JSON 载荷 + Base64URL 无填充编码字段，便于跨语言调试与开源社区实现）。

### 3.1 客户端请求信封

客户端需要预先内置两个应用常量：
- `app_id`（UUID）
- `app_sign_pub`（32-byte Ed25519 公钥）
- 可选：`app_kex_pub`（若用于首包无状态加密，服务端为每个应用维护可轮换的 X25519 静态公钥 `app_kex_pub` 并由 `app_sign_priv` 签名背书）

**请求构建流程：**
1. 生成客户端临时 X25519 密钥对 `(c_priv, c_pub)`。
2. 生成随机 16-byte `client_nonce` 与当前 UTC Unix 秒级时间戳 `ts`（有符号 64-bit 整数，序列化为大端 `be64(ts)`）。
3. 计算共享秘密：`shared = X25519(c_priv, app_kex_pub)`（拒绝非贡献型低阶全零共享秘密）。
4. 派生请求密钥与 Nonce（以下 `app_id` 在所有二进制拼接中均指其 16-byte 原始 RFC 4122 字节 `app_id.as_bytes()`）：
   - `salt = app_id || client_nonce || be64(ts)`
   - `req_key = HKDF-SHA256(ikm=shared, salt=salt, info="lizen-v1-req-key", len=32)`
   - `req_nonce = HKDF-SHA256(ikm=shared, salt=salt, info="lizen-v1-req-nonce", len=12)`
5. 构造关联数据（AAD）：`aad_req = "lizen-v1-req" || app_id || c_pub || be64(ts) || client_nonce`。
6. 使用 `ChaCha20-Poly1305(req_key, req_nonce, aad=aad_req)` 加密业务明文 JSON（含 `op`、`payload`、`sdk_version` 等），得到 `ciphertext`。

```json
{
  "v": 1,
  "app_id": "0194f1a2-...",
  "c_pub": "<base64url 32B>",
  "ts": 1764720000,
  "nonce": "<base64url 16B>",
  "ct": "<base64url ciphertext+tag>"
}
```

### 3.2 服务端验签、防重放与响应封装

1. **时间窗校验**：检查 `|server_now - ts| <= 60s`（若超差返回带签名的 `CLOCK_SKEW` 纠偏响应，供客户端对齐时间差而不信任本机系统时间）。
2. **原子防重放**：在 `StateStore` 以键 `nonce:{app_id}:{nonce}` 执行 `SET NX TTL=180s`，已存在则直接拒绝（`REPLAY_DETECTED`）。
3. **解密请求**：用服务端 `app_kex_priv` 与 `c_pub` 计算 `shared`，派生 `req_key/req_nonce` 解密并验证 AEAD Tag。
4. **执行业务**：完成卡密激活、账号登录、心跳轮换、云函数调用等逻辑。
5. **前向保密响应加密**：
   - 生成服务端本次临时 X25519 密钥对 `(s_priv, s_pub)`。
   - 计算响应共享秘密：`resp_shared = X25519(s_priv, c_pub)`（**完全前向保密**：即便 `app_kex_priv` 事后泄露，历史响应密文也无法解开）。
   - `resp_salt = app_id || client_nonce || be64(server_ts)`
   - `resp_key = HKDF-SHA256(ikm=resp_shared, salt=resp_salt, info="lizen-v1-resp-key", len=32)`
   - `resp_nonce = HKDF-SHA256(ikm=resp_shared, salt=resp_salt, info="lizen-v1-resp-nonce", len=12)`
   - `aad_resp = "lizen-v1-resp" || app_id || c_pub || s_pub || be64(server_ts) || client_nonce`。
   - 加密业务响应体得到 `ct`。
6. **Ed25519 签名**：
   - 使用应用私钥 `app_sign_priv` 对规范化转录本签名：
     `sig_msg = "lizen-v1-sig" || app_id || c_pub || s_pub || be64(server_ts) || client_nonce || SHA256(ct)`
   - 生成 64-byte `sig`（客户端验签强制使用防延展性的 `verify_strict`）。

```json
{
  "v": 1,
  "s_pub": "<base64url 32B>",
  "ts": 1764720001,
  "nonce": "<echo client_nonce>",
  "ct": "<base64url ciphertext+tag>",
  "sig": "<base64url 64B Ed25519>"
}
```

### 3.3 客户端强制校验顺序（不可颠倒）

1. 检查响应中的 `nonce` 与本次发出的 `client_nonce` 逐字节相等（`subtle::ConstantTimeEq`）。
2. 用客户端硬编码的 `app_sign_pub` 验证 `sig`；**验签失败立即中止，绝不解密**。
3. 计算 `resp_shared = X25519(c_priv, s_pub)`，派生 `resp_key/resp_nonce`，校验 AEAD Tag 并解密业务载荷。
4. 立即清零（`zeroize`）临时私钥 `c_priv` 和对称密钥。

---

## 4. 在线控制与双模式心跳

应用可配置以下两种在线模式，均复用上述加密信封与滚动会话模型：

### 4.1 加密 HTTP 定时心跳（默认，强穿透）
- 登录/激活成功后，服务端签发 `session_id` 与首轮随机 256-bit `session_token_0`（数据库仅存 `SHA-256(session_token)`）。
- 客户端每隔 `heartbeat_interval_sec`（默认 45 秒，可配 15–300 秒）发送 `op = "heartbeat"`，携带 `(session_id, session_token_n, seq=n)`。
- 服务端校验：
  - 会话未被管理员强制下线或被“顶号”；
  - `session_token_n` 匹配且 `seq` 严格递增（若检测到旧 token 再次出现，判定令牌被复制多开，立即作废整个会话并触发风控告警）；
  - 签发新一轮 `session_token_{n+1}`（Token Rotation）并返回控制指令集：`commands: ["ok" | "kick" | "update_required" | "announcement"]`。

### 4.2 WebSocket 实时长连接（可选，秒级踢人）
- 客户端先通过加密 HTTP 完成登录拿到短期一次性 WS 升级票据（Ticket，有效期 15 秒）。
- 连接 `GET /v1/ws?ticket=...` 后，通道内所有上下行帧均使用会话派生的 ChaCha20-Poly1305 密钥按递增帧序号加密，并附带 Ed25519 关键指令签名。
- 管理员在仪表盘点击“强制下线”或发布紧急公告时，服务端经 `StateStore` 广播（单机内存 / 集群 Redis Pub/Sub），**毫秒级**推送 `kick` 帧并关闭连接。

---

## 5. 多因子结构化设备指纹（HWID）

为避免“插 U 盘/换网卡就掉绑”同时防范简单伪造，`lizen-sdk-core` 采集多维稳定硬件因子，且**客户端本地加盐哈希后再上报**（服务端永远不存储用户明文硬件序列号，符合 GDPR 与隐私合规）：

### 5.1 采集因子（按平台自适应）
1. `board_uuid`：主板 / SMBIOS UUID（Windows WMI/SMBIOS、macOS IOPlatformUUID、Linux `/sys/class/dmi/id/product_uuid`）
2. `disk_serial`：系统启动盘物理序列号（排除 USB 可移动磁盘）
3. `cpu_sig`：CPU 型号与指令集特征签名
4. `os_machine_id`：操作系统机器唯一标识（Windows `MachineGuid`、Linux `/etc/machine-id`、macOS 硬件序列号）
5. `custom_factors`（可选）：软件作者自行注入的额外业务绑定因子

客户端对每个有效因子计算：`factor_digest = HMAC-SHA256(key=app_id, msg="lizen-hwid-v1:" || factor_name || ":" || normalized_value)`，将 `{ factor_name: factor_digest }` 随激活/登录加密载荷上报。

### 5.2 服务端匹配策略（按应用配置）
- **严格模式（`strict`）**：已绑定设备的全部采集因子必须 100% 匹配。
- **容错模式（`fuzzy`）**：计算匹配因子权重得分（默认权重：`board_uuid=35`, `disk_serial=30`, `os_machine_id=20`, `cpu_sig=15`；有效总分按实际采集到的因子归一化），命中率 **>= 70%**（例如 4 项命中 3 项）即视为同一台合法设备，并可在审计日志中记录一次硬件微变更事件。
- **换绑与并发**：达到 `max_devices` 时触发换绑流程（校验最大换绑次数与可选换绑扣时）；达到 `max_concurrent` 时按应用配置执行 `reject_new`（拒绝新登录）或 `evict_oldest`（挤掉最早在线会话）。

---

## 6. Ed25519 签名离线租约（Offline Lease）

离线租约同时服务于两种场景：
1. **短时断网宽限**（如 10–30 分钟）：服务端闪断或用户临时断网时软件不中断。
2. **内网纯离线 License**（如 30 天 / 1 年 / 永久）：导出为 `.lic` 文件供无外网环境的企业客户离线导入。

### 6.1 租约结构
```json
{
  "lease_v": 1,
  "app_id": "0194f1a2-...",
  "entitlement_id": "0194f1b9-...",
  "subject_label": "user@example.com",
  "hwid_factors": { "board_uuid": "...", "disk_serial": "..." },
  "hwid_mode": "fuzzy",
  "entitlement_kind": "duration",
  "issued_at": 1764720000,
  "not_before": 1764720000,
  "expires_at": 1767312000,
  "features": ["pro", "export_4k"],
  "custom_meta": {}
}
```
- 整体序列化为紧凑 JSON 后做无填充 Base64URL 编码得到 `payload_b64`，由应用 `app_sign_priv` 对域分离输入 `b"lizen-lease-v1:" || payload_b64.as_bytes()` 生成 Ed25519 签名 `sig`，打包为 `LIZEN-LEASE-V1.<payload_b64>.<base64url(sig)>`。
- 永久授权（`entitlement_kind = "permanent"`）可将 `expires_at` 设为 `null`。
- 客户端离线校验步骤（不可颠倒）：
  1. 校验三段式格式与 `LIZEN-LEASE-V1` 前缀；
  2. **在 JSON 反序列化之前**，用内置 `app_sign_pub` 对 `b"lizen-lease-v1:" || payload_b64` 执行防延展性 `verify_strict` 验签；
  3. 解码并解析 JSON，校验 `lease_v == 1` 与常量时间 `app_id` 匹配；
  4. 结合持久化加密高水位时间戳检测系统时钟回拨（允许配置的回拨抖动容忍 `max_rollback_jitter_secs`），并校验本地时间在 `[not_before, expires_at]` 区间内；
  5. 校验本机多因子硬件指纹匹配 `hwid_factors`（空集合必判失败）。

---

## 7. 服务端静态密钥保护（Envelope Encryption）

数据库内所有高敏感字段（`ed25519_priv_key_enc`、`x25519_priv_key_enc`、支付商户私钥、加密远程变量）采用统一信封加密格式：

- 外部注入 32-byte `MASTER_KEY`（支持多版本 `key_id` 组成 `MasterKeyRing` 以便在线平滑轮换；`key_id` 禁止包含 `:` 或空白字符）。
- 针对上下文 `(table, record_id, field)`（`table` 与 `field` 禁止包含 `:`），通过 `HKDF-SHA256(salt="lizen-vault-v1", ikm=master_key)` 并按长度前缀绑定 `("lizen-vault-v1-dek", key_id, table, record_id, field)` 派生 32-byte 字段级子密钥（DEK）。
- 生成随机 24-byte Nonce，使用 `XChaCha20-Poly1305` 加密并绑定 `aad = "lizen-vault-v1:" || table || ":" || record_id || ":" || field`（防止攻击者将 A 记录的密文复制到 B 记录进行跨行替换攻击，或在同一记录不同字段间进行跨列替换攻击）。
- 落盘格式：`v1:<key_id>:<base64url(24B_nonce || ciphertext_with_tag)>`。
- 卡密与令牌摘要规则（均输出无填充 Base64URL）：
  - 卡密：`SHA-256("lizen-license-key-v1:" || app_id_bytes || ":" || plaintext_key)`
  - 会话/Bearer 令牌：`SHA-256("lizen-token-v1:" || token)`
