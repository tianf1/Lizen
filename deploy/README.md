# Lizen 部署指南

三种部署方式任选其一：Docker Compose（默认 SQLite，零外部依赖）、宝塔面板 + Nginx HTTPS 反代、systemd 裸机。生产环境请始终通过 HTTPS 对外提供服务，并妥善保管 `LIZEN_MASTER_KEY`（丢失后静态信封加密字段将无法解密）。

> **安全红线**：仓库不提供任何默认主密钥或默认管理员密码。`LIZEN_MASTER_KEY` 必须由 `lizen keygen` 生成；初始管理员密码只能通过 `LIZEN_INIT_PASSWORD` 环境变量或隐藏终端输入传递，禁止写入持久化 `.env` 或命令行参数。

---

## 1. Docker Compose（推荐）

镜像为多阶段 `distroless` 非 root（UID/GID `65532`）运行时，只读根文件系统、删除全部 Linux capabilities、启用 `no-new-privileges`，默认端口仅绑定 `127.0.0.1:8080`。

```bash
cd deploy
cp .env.example .env

# 生成主密钥（输出形如 k1:<base64url>），将整行写入 .env 的 LIZEN_MASTER_KEY=
docker run --rm ghcr.io/tianf1/lizen:latest keygen
# 或本地构建镜像后：
docker build -f Dockerfile -t lizen:local .. && docker run --rm lizen:local keygen

# 准备数据目录并交给容器内的非 root 用户
mkdir -p data && sudo chown 65532:65532 data

# 构建镜像
docker compose -f docker-compose.yml build

# 首次初始化（密码只从环境变量读取，不进入 argv）
read -r -s LIZEN_INIT_PASSWORD && export LIZEN_INIT_PASSWORD
docker compose -f docker-compose.yml run --rm -e LIZEN_INIT_PASSWORD \
  lizen init --email admin@example.com
unset LIZEN_INIT_PASSWORD

# 启动（容器 HEALTHCHECK 会执行 lizen doctor）
docker compose -f docker-compose.yml up -d
```

打开 `http://127.0.0.1:8080/` 登录，首次登录会强制绑定 TOTP 二次验证。生产环境请在前面加 Nginx / Caddy / 宝塔终止 HTTPS，并在 `.env` 中设置 `LIZEN_TRUST_PROXY=true`、`LIZEN_TRUSTED_PROXIES=127.0.0.0/8,::1/128`（仅列明真实反代地址；Docker 跨容器反代填写具体反代容器 IP），以及 `LIZEN_COOKIE_SECURE=true`。

### PostgreSQL 16 overlay

```bash
# 在 deploy/.env 中设置强随机 POSTGRES_PASSWORD（不要使用弱口令）
docker compose -f docker-compose.yml -f docker-compose.postgres.yml build
read -r -s LIZEN_INIT_PASSWORD && export LIZEN_INIT_PASSWORD
docker compose -f docker-compose.yml -f docker-compose.postgres.yml run --rm \
  -e LIZEN_INIT_PASSWORD lizen init --email admin@example.com
unset LIZEN_INIT_PASSWORD
docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d
```

### MySQL 8.4 overlay

```bash
# 在 deploy/.env 中设置强随机 MYSQL_PASSWORD（不要使用弱口令）
docker compose -f docker-compose.yml -f docker-compose.mysql.yml build
read -r -s LIZEN_INIT_PASSWORD && export LIZEN_INIT_PASSWORD
docker compose -f docker-compose.yml -f docker-compose.mysql.yml run --rm \
  -e LIZEN_INIT_PASSWORD lizen init --email admin@example.com
unset LIZEN_INIT_PASSWORD
docker compose -f docker-compose.yml -f docker-compose.mysql.yml up -d
```

> 两个 overlay 都声明了 `depends_on: condition: service_healthy`，并分别用 `pg_isready` / `mysqladmin ping` 检查数据库就绪。首次初始化与后续启动请使用同一组 `-f` 文件，以确保 `LIZEN_DATABASE_URL` 一致。

---

## 2. 宝塔面板 + Nginx HTTPS 反代

1. 在宝塔面板创建站点并申请/部署 SSL 证书（默认证书路径 `/www/server/panel/vhost/cert/YOUR_DOMAIN/`）。
2. 按第 3 节或第 1 节在宿主机部署 Lizen，默认监听 `127.0.0.1:8080`。
3. 将 `deploy/nginx-baota.conf` 粘贴到站点 Nginx 配置，替换 `YOUR_DOMAIN` 与证书路径。模板已配置：
   - `/`、`/api/`、`/v1/rpc` 反代与 `Host` / `X-Real-IP` / `X-Forwarded-For` / `X-Forwarded-Proto` 头；其中 `X-Forwarded-For` 使用 `$remote_addr` **覆盖**客户端输入，绝不追加；
   - `/v1/ws` 的 WebSocket 升级头与 3600s 长连接超时；
   - `client_max_body_size 1m`、`/api/` 禁止缓存、`/assets/` 长缓存。
4. 在 `/etc/lizen/lizen.env` 中确认：

```ini
LIZEN_TRUST_PROXY=true
LIZEN_TRUSTED_PROXIES=127.0.0.0/8,::1/128
LIZEN_COOKIE_SECURE=true
```

> **可信代理 CIDR 安全说明**：`LIZEN_TRUSTED_PROXIES` 只允许填写实际反代地址。本机 Nginx 使用默认环回 `127.0.0.0/8,::1/128`；Docker 跨容器反代时填写具体反代容器 IP（如 `172.18.0.2/32`），切勿填写覆盖不可信客户端的宽泛网段。服务端仅当直接 TCP peer 命中该白名单时才解析转发头，并从右往左剥离受信代理跳，任何畸形/冲突头一律回退 TCP peer。若前置还有 CDN / 云 LB，请在 Nginx 配置 `set_real_ip_from` + `real_ip_header` 恢复真实客户端地址，或把 CDN CIDR 加入 `LIZEN_TRUSTED_PROXIES`；模板中 `proxy_set_header X-Forwarded-For $remote_addr;` 会覆盖而非追加客户端自带的 XFF。

5. 重载 Nginx 并重启 Lizen：`systemctl restart lizen`。防火墙只放行 80/443，不要对公网开放 8080。

---

## 3. systemd 裸机安装

从 Release 资产解压 `lizen-<version>-<target>.tar.gz`，在解压目录执行：

```bash
sudo bash deploy/install.sh --binary ./lizen --email admin@example.com
```

安装脚本会：

- 创建无登录 shell 的系统账号 `lizen`；
- 安装二进制到 `/usr/local/bin/lizen`；
- 创建 `/var/lib/lizen`（`lizen:lizen`，`0750`）与 `/etc/lizen`（`root:lizen`，`0750`）；
- 首次安装时用 `lizen keygen` 生成主密钥并写入 `/etc/lizen/lizen.env`（`0600`，`umask 077`）；
- 通过隐藏输入或 `LIZEN_INIT_PASSWORD` 获取初始管理员密码并执行 `lizen init`；
- 执行 `lizen doctor`，安装并启用 `lizen.service`（最小权限 systemd unit）。

非交互环境（CI/自动化）可用：

```bash
read -r -s LIZEN_INIT_PASSWORD && export LIZEN_INIT_PASSWORD
sudo --preserve-env=LIZEN_INIT_PASSWORD bash deploy/install.sh --binary ./lizen --email admin@example.com
unset LIZEN_INIT_PASSWORD
```

仅预览计划而不改动宿主机（任意用户可运行）：

```bash
bash deploy/install.sh --dry-run --binary ./lizen --email admin@example.com
```

常用运维命令：

```bash
systemctl status lizen
journalctl -u lizen -f
systemctl restart lizen
```

> 运行诊断：`set -a; . /etc/lizen/lizen.env; set +a; lizen doctor`（仅 root 可读环境文件）。

---

## 4. 升级

升级前先备份数据库与 `/etc/lizen/lizen.env`。数据库迁移会在新版本 `serve` 启动时自动执行，可先用 `lizen migrate --status` 检查。

```bash
# Docker Compose
docker compose -f docker-compose.yml build --pull
docker compose -f docker-compose.yml up -d

# systemd 裸机：替换二进制后重启
sudo systemctl stop lizen
sudo install -m 0755 ./lizen /usr/local/bin/lizen
sudo systemctl start lizen
sudo lizen doctor   # 需已加载 /etc/lizen/lizen.env
```

主密钥轮换（进阶）：用 `lizen keygen --key-id k2` 生成新密钥 → 将旧密钥加入 `LIZEN_PREVIOUS_MASTER_KEYS` 并把 `LIZEN_MASTER_KEY` 替换为新密钥 → 执行 `lizen keygen --reencrypt` 重新加密所有静态字段 → 确认后从 `LIZEN_PREVIOUS_MASTER_KEYS` 移除旧密钥。

---

## 5. SQLite 热备

WAL 模式下可用 SQLite 在线 `.backup` 做一致性热备（无需停服）：

```bash
# systemd 裸机
sudo install -d -m 0700 /var/backups/lizen
sqlite3 /var/lib/lizen/lizen.db \
  ".backup '/var/backups/lizen/lizen-$(date +%Y%m%d-%H%M%S).db'"

# Docker Compose（在宿主机对绑定挂载的数据目录执行）
mkdir -p backups
sqlite3 deploy/data/lizen.db \
  ".backup 'backups/lizen-$(date +%Y%m%d-%H%M%S).db'"
```

恢复时停止服务，将备份文件替换 `lizen.db`（并删除旧的 `lizen.db-wal` / `lizen.db-shm`），再启动并运行 `lizen doctor` 验证。PostgreSQL / MySQL overlay 请使用 `pg_dump` / `mysqldump` 做逻辑备份。

---

## 6. 发布包与校验

```bash
bash deploy/package-release.sh --skip-web-install --out-dir /tmp/lizen-t09-release-test
(cd /tmp/lizen-t09-release-test && shasum -a 256 -c SHA256SUMS.txt)   # Linux 用 sha256sum -c
rm -rf /tmp/lizen-t09-release-test
```

部署静态自检：`python3 deploy/verify-deploy.py`（Dockerfile、Compose、CI/Release 工作流、systemd、Nginx 模板、脚本语法与安装 dry-run）。
