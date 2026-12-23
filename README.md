<div align="center">

# Lizen

**Lightweight, Beautiful, Full-Featured & Cryptographically Hardened Open-Source Software Licensing and Auth Engine.**

*Built with Rust + React. Ships as a single self-contained binary.*

[English](./README.md) · [简体中文](./README.zh-CN.md) · [Architecture](./docs/architecture.md) · [Wire Protocol](./docs/protocol.md) · [Data Model](./docs/data-model.md) · [Roadmap](./docs/roadmap.md) · [Deployment](./deploy/README.md)

</div>

---

> **Status: `v0.1` — released and usable.**
> This page is intentionally honest about scope: the **v0.1 shipped and tested** section lists only what exists in this repository today, and the **v0.2 / v1.0 roadmap** section marks modules that are still planned or placeholder crates.

## What is shipped and verified in v0.1

| Area | Delivered in v0.1 |
|---|---|
| **Encrypted Wire v1 gateway** | `/v1/rpc` + `/v1/ws`: X25519 ephemeral key exchange, HKDF-SHA256 key derivation, ChaCha20-Poly1305 AEAD, Ed25519-signed responses, timestamp + nonce anti-replay, rotating session tokens. |
| **Four authorization modes** | `license_key` (key-only), `account` (register / login / key recharge), `hybrid`, and `offline_lease` per application. |
| **HWID binding** | Strict or weighted fuzzy matching (default 70 % threshold, configurable per-factor weights), device binding / unbinding, concurrency policy (`reject_new` / `evict_oldest`). |
| **Offline leases** | `LIZEN-LEASE-V1` tokens signed with the application Ed25519 key, verified locally by the SDK with clock-rollback and HWID checks. |
| **Online control** | Encrypted HTTP heartbeat and WebSocket long connection, usage consumption, logout, one-click session kick (WebSocket push verified at < 500 ms in E2E tests). |
| **Databases** | SQLite (WAL, zero dependencies), PostgreSQL 16 and MySQL 8.4 with SeaORM migrations; cross-database contract tests run in CI. |
| **Admin security & dashboard** | Argon2id password hashing, mandatory TOTP 2FA enrolment on first login, HttpOnly session cookie, login rate limiting, audit log, IP/CIDR/HWID/subject blacklist. Embedded React dashboard (`rust-embed`) with overview, apps, keys, users, sessions, blacklist, audit and settings pages, bilingual EN / 中文. |
| **Single-binary CLI** | `lizen serve`, `init`, `migrate`, `keygen`, `doctor`; `doctor` checks the database, migrations, master-key self-test, admin initialization and embedded UI. |
| **Client SDKs** | One audited Rust core (`lizen-sdk-core`) with a stable C ABI (16 exported functions), wrapped for **C11 / C++17**, **Python 3.9+**, **C# / .NET 8**, and **EPL (易语言)**. Cross-language real-server E2E included. |
| **Deployment** | Multi-stage distroless non-root Docker image (UID/GID 65532), Compose overlays for SQLite / PostgreSQL 16 / MySQL 8.4, systemd unit, Baota / Nginx HTTPS reverse-proxy template, `install.sh` (hidden password input or `LIZEN_INIT_PASSWORD` env), and `package-release.sh` with SHA-256 checksums and a packaged-binary self-check. |
| **CI / release** | GitHub Actions: fmt, clippy, dependency-boundary guards, workspace tests, PostgreSQL 16 + MySQL 8.4 storage matrix, web build + `embed-ui`, 3-OS SDK matrix, deploy checks + Docker build; tag-driven release workflow with multi-target archives and multi-arch GHCR image. |

### Measured footprint (v0.1 release build)

Measured with `bash deploy/package-release.sh --skip-web-install --out-dir /tmp/lizen-t09-release-test` on macOS arm64 (`aarch64-apple-darwin`, rustc 1.100.1), using the extracted `lizen-0.1.0-<target>` single binary built with `--release --features embed-ui`. RSS is sampled 3 s after readiness via libproc (`ri_resident_size`). On macOS, clean file-backed pages are reclaimed lazily, so RSS readings vary between runs; the stable physical footprint observed alongside it was ~69,056 KB:

| Metric | Measured value |
|---|---|
| Stripped release binary size | **6.16 MB** (6,463,632 bytes) |
| Idle RSS after `serve` ready (embedded dashboard, empty load) | **~9–76 MB** across repeated macOS runs (recorded acceptance run: **74.34 MB** / 76,128 KB; page reclamation makes RSS dip to ~9–34 MB, while physical footprint stays ~67 MB) |

These are host measurements, not a cross-platform guarantee; re-run the packaging script on your own target to reproduce them. Idle RSS depends on the platform allocator, libc and enabled features, so the measured value is reported as-is rather than a marketing figure.

## Planned for v0.2 / v1.0 (not implemented in v0.1)

The following modules are on the [roadmap](./docs/roadmap.md) and are **not** available in v0.1:

- **`v0.2` — `lizen-cloudfn` QuickJS cloud functions** and encrypted remote variables / KV. The crate currently only holds a protocol-version link placeholder; there is no sandbox runtime in v0.1.
- **`v0.2` — risk engine & anti-abuse**: hot-updatable IP geolocation, configurable rules, automatic blocking/Webhook actions, PoW / CAPTCHA challenges. v0.1 only has static blacklists and login rate limiting.
- **`v0.2` — API-first ecosystem**: generated OpenAPI 3.1, signed retrying Webhooks, Prometheus `/metrics` and structured JSON log export. Not present in v0.1.
- **`v1.0` — payments & storefront**: `lizen-payments` Alipay / WeChat Pay / Epay / Stripe drivers and the optional self-service storefront. The crate is a placeholder in v0.1.
- **`v1.0` — agency distribution & double-entry ledger portal**. Planned, not in v0.1.
- **`v1.0` — Redis / Valkey cluster state store**: v0.1 is single-node in-memory only; multi-node replay protection, distributed rate limiting and cross-node WebSocket kick are not implemented yet.
- **`v1.0` — SaaS multi-tenant operations**: the `platform` mode value exists in configuration, but developer self-service registration, workspace quotas and the platform billing console are not implemented in v0.1.
- **Not in v0.1**: Passkeys / WebAuthn (only TOTP is implemented), Go / Java / Swift / Node.js SDKs, and WebAssembly cloud functions.

## Quick start (about 3 minutes)

### Option A — Docker Compose (SQLite, zero external dependencies)

```bash
cp deploy/.env.example deploy/.env
docker run --rm ghcr.io/lizen/lizen:latest keygen    # paste the output into LIZEN_MASTER_KEY= in deploy/.env
mkdir -p deploy/data && sudo chown 65532:65532 deploy/data
docker build -f deploy/Dockerfile -t lizen:local .

read -r -s LIZEN_INIT_PASSWORD && export LIZEN_INIT_PASSWORD
docker compose -f deploy/docker-compose.yml run --rm -e LIZEN_INIT_PASSWORD \
  lizen init --email admin@example.com
unset LIZEN_INIT_PASSWORD

docker compose -f deploy/docker-compose.yml up -d
# open http://127.0.0.1:8080/ and enroll TOTP on first login
```

PostgreSQL 16 and MySQL 8.4 overlays, init ordering and hardening notes: [deploy/README.md](./deploy/README.md).

### Option B — build the single binary from source

```bash
bash deploy/package-release.sh --out-dir /tmp/lizen-dist
tar -xzf /tmp/lizen-dist/lizen-0.1.0-<host-target>.tar.gz
cd lizen-0.1.0-<host-target>

export LIZEN_MASTER_KEY="$(./lizen keygen)"
export LIZEN_DATABASE_URL="sqlite://$PWD/lizen.db?mode=rwc"
read -r -s LIZEN_INIT_PASSWORD && export LIZEN_INIT_PASSWORD
./lizen init --email admin@example.com
unset LIZEN_INIT_PASSWORD
./lizen doctor          # expects [OK] frontend: embedded
./lizen serve
```

The initial administrator password is passed only through `LIZEN_INIT_PASSWORD` or the installer's hidden prompt — never as a command-line argument. Release archives are written to a temporary directory and checksummed with `SHA256SUMS.txt`.

### Option C — systemd bare metal + Baota / Nginx HTTPS

```bash
# from an extracted release archive
sudo bash deploy/install.sh --binary ./lizen --email admin@example.com
# then paste deploy/nginx-baota.conf into the Baota site config, replace
# YOUR_DOMAIN and certificate paths, set LIZEN_TRUST_PROXY=true and
# LIZEN_COOKIE_SECURE=true in /etc/lizen/lizen.env, and restart lizen.
```

See [deploy/README.md](./deploy/README.md) for upgrades, master-key rotation and online SQLite hot-backup commands.

## Client SDKs

One Rust core (`crates/lizen-sdk-core`) exposes the C ABI declared in [`lizen_core.h`](./crates/lizen-sdk-core/include/lizen_core.h). Thin wrappers contain no crypto or network logic of their own.

| Language | Minimum version | Guide |
|---|---|---|
| C11 / C++17 | C11 compiler / C++17 compiler, CMake ≥ 3.16 | [sdks/cpp/README.md](./sdks/cpp/README.md) |
| C# / .NET | .NET 8 SDK (NativeAOT-friendly, zero NuGet dependencies) | [sdks/csharp/README.md](./sdks/csharp/README.md) |
| Python | Python 3.9+, standard library `ctypes` only | [sdks/python/README.md](./sdks/python/README.md) |
| EPL (易语言) | Windows 32-bit x86 DLL (i686-pc-windows-msvc), cdecl | [sdks/epl/README.md](./sdks/epl/README.md) |

- SDK overview and ABI contract: [sdks/README.md](./sdks/README.md)
- Parity & cross-language verification: `python3 sdks/verify_abi_parity.py`, `python3 sdks/run_e2e.py`

## Security, operations & verification

- [SECURITY.md](./SECURITY.md) — threat model, honest client-tampering boundaries and responsible disclosure.
- [docs/client-hardening.md](./docs/client-hardening.md) — defense-in-depth guidance against universal patchers and DLL hijacking.
- [docs/protocol.md](./docs/protocol.md) — Wire v1 handshake, heartbeats, HWID fingerprinting and offline leases.
- [docs/architecture.md](./docs/architecture.md) — deployment modes, crate boundaries and dual self-hosted / SaaS design.
- [deploy/README.md](./deploy/README.md) — Docker Compose, Baota, systemd, upgrades and hot backup.
- `python3 deploy/verify-deploy.py` — static checklist for Dockerfile, Compose, workflows, systemd, Nginx templates, shell syntax and installer dry-run.
- `bash deploy/package-release.sh --skip-web-install --out-dir /tmp/lizen-t09-release-test` — real release build, checksums and packaged-binary `/healthz` + `/` self-check.

## Repository layout

```text
lizen/
├── crates/
│   ├── lizen-proto/       # Shared Wire v1 crypto, Ed25519 offline leases (zero IO, zero async)
│   ├── lizen-domain/      # Subject/Entitlement services, HWID matching, licensing, sessions, admin auth
│   ├── lizen-storage/     # SeaORM entities, SQLite/PostgreSQL/MySQL migrations, in-memory StateStore
│   ├── lizen-cloudfn/     # v0.2 placeholder (QuickJS sandbox is not implemented yet)
│   ├── lizen-payments/    # v1.0 placeholder (payment drivers are not implemented yet)
│   ├── lizen-server/      # Single-binary Axum HTTP/WS server, embedded UI and CLI
│   └── lizen-sdk-core/    # Rust client core exposing the C ABI + lizen_core.h
├── sdks/                  # Thin wrappers: cpp, csharp, python, epl + E2E scripts
├── web/                   # React + Vite + TypeScript + shadcn/ui dashboard
├── deploy/                # Dockerfile, Compose overlays, installer, systemd, Nginx, release scripts
├── docs/                  # Architecture, wire protocol, data model, roadmap, client hardening
└── .github/workflows/     # CI matrix and tag-driven release pipeline
```

## License

Lizen is open-sourced under the [Apache License 2.0](./LICENSE).
