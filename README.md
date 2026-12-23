<div align="center">

# Lizen

**Lightweight, Beautiful & Cryptographically Hardened Open-Source Software Licensing Engine**

*Built with Rust + React. Ships as a single **6.16 MB** self-contained binary with an embedded dashboard.*

[![CI](https://github.com/tianf1/Lizen/actions/workflows/ci.yml/badge.svg)](https://github.com/tianf1/Lizen/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/tianf1/Lizen?style=flat-square&color=0f172a)](https://github.com/tianf1/Lizen/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-2563eb?style=flat-square)](./LICENSE)
[![Binary](https://img.shields.io/badge/binary-6.16%20MB-10b981?style=flat-square)](#measured-footprint-v01-release-build)
[![Docker](https://img.shields.io/badge/docker-12.68%20MiB-0ea5e9?style=flat-square)](./deploy/Dockerfile)
[![Rust](https://img.shields.io/badge/rust-1.90%2B-ea580c?style=flat-square)](./Cargo.toml)

[English](./README.md) · [简体中文](./README.zh-CN.md) · [Architecture](./docs/architecture.md) · [Wire Protocol](./docs/protocol.md) · [Deployment](./deploy/README.md) · [SDKs](./sdks/README.md) · [Roadmap](./docs/roadmap.md)

<br />

<img src="./docs/assets/dashboard-overview.png" alt="Lizen Embedded Dashboard" width="880" />

</div>

---

> **Status: `v0.1` — released and production-usable.**
> Lizen is built on radical honesty: **What is shipped in v0.1** lists only code tested and verified in this repository today, while **Roadmap (`v0.2` / `v1.0`)** clearly marks modules that are still planned or placeholder crates.

## Why Lizen?

| Pillar | What Lizen Delivers |
|---|---|
| **Light** | Single Rust executable (**6.16 MB** stripped release binary, **12.68 MiB** distroless Docker image) with bundled SQLite WAL and embedded React UI — zero runtime dependencies out of the box, scaling cleanly to PostgreSQL 16 and MySQL 8.4. |
| **Beautiful** | Calm, refined console built on `shadcn/ui` + Tailwind (`satnaing/shadcn-admin` aesthetics), light & dark themes, `⌘K` command menu, native **English / 简体中文** auto-detection and one-click toggle. |
| **Cryptographically Hardened** | Modern primitives only: **X25519** ephemeral key exchange, **HKDF-SHA256**, **ChaCha20-Poly1305** AEAD, **Ed25519** strict response & offline-lease signatures, rotating session tokens, **TLS SPKI pinning**, **Argon2id**, mandatory **TOTP 2FA**, and envelope encryption at rest. |
| **Zero-Tokio Native SDK Core** | One audited Rust C ABI core (`lizen-sdk-core`, zero async runtime, zero OpenSSL) wrapped thinly for **C11 / C++17**, **Python 3.9+**, **C# / .NET 8**, and **EPL (易语言)**. |

---

## What is shipped and verified in v0.1

| Area | Delivered in v0.1 |
|---|---|
| **Encrypted Wire v1 gateway** | `/v1/rpc` + `/v1/ws`: X25519 ephemeral key exchange, HKDF-SHA256 key derivation, ChaCha20-Poly1305 AEAD, Ed25519-signed responses, timestamp + nonce anti-replay, rotating session tokens, signed `CLOCK_SKEW` auto-recovery. |
| **Four authorization modes** | `license_key` (key-only), `account` (register / login / key recharge), `hybrid`, and `offline_lease` configurable per application. |
| **HWID binding** | Cross-platform multi-factor hardware fingerprinting (macOS / Linux / Windows), strict or weighted fuzzy matching (default 70% threshold), device bind / unbind with rebind deduction, concurrency policy (`reject_new` / `evict_oldest`). |
| **Offline leases** | `LIZEN-LEASE-V1` tokens signed with the application Ed25519 key, verified offline by the SDK with clock-rollback and HWID checks. |
| **Online control** | Encrypted HTTP heartbeat and WebSocket long connection, atomic usage consumption, logout, one-click session kick (real E2E verified at **11–35 ms**). |
| **Databases** | SQLite (WAL, zero external dependencies), PostgreSQL 16, and MySQL 8.4 via SeaORM migrations; cross-database contract tests run in CI. |
| **Admin security & dashboard** | Argon2id password hashing, mandatory TOTP 2FA enrollment on first login, `HttpOnly` session cookie, login rate limiting, append-only audit log, IP/CIDR/HWID/subject blacklist. Embedded React dashboard (`rust-embed`, 1.4 MB assets) with Overview, Apps, Keys (one-time plaintext minting + TXT export), Users, Sessions, Blacklist, Audit, and Settings. |
| **Single-binary CLI** | `lizen serve`, `init`, `migrate`, `keygen`, `doctor` (checks DB, migrations, master-key self-test, admin bootstrap, and embedded UI). |
| **Client SDKs** | Audited `lizen-sdk-core` C ABI (16 exports, 13 status codes) with thin wrappers for **C11 / C++17**, **Python 3.9+**, **C# / .NET 8**, and **EPL (易语言)**, verified by automated ABI parity & real-server cross-language E2E. |
| **Deployment & CI** | Multi-stage `distroless` non-root Docker image (UID/GID 65532), Compose overlays (SQLite / PostgreSQL 16 / MySQL 8.4), hardened systemd unit, Baota / Nginx HTTPS reverse-proxy template, `install.sh`, `package-release.sh`, and GitHub Actions CI + tag-driven multi-platform Release workflows. |

### Measured footprint (v0.1 release build)

Measured via `bash deploy/package-release.sh --skip-web-install --out-dir /tmp/lizen-t09-release-test` (`--release --features embed-ui`, `lto = true`, `strip = true`, `opt-level = "z"`):

| Metric | Measured value |
|---|---|
| Stripped release single binary (macOS arm64, embedded UI) | **6.16 MB** (`6,463,632` bytes) |
| Full `distroless` Docker image (`linux/arm64`, non-root) | **12.68 MiB** (`13,290,480` bytes; binary layer `8.04 MB`) |
| Idle RSS after `serve` ready (macOS arm64, empty load) | **~9–76 MB** across runs (macOS lazily reclaims clean file-backed pages; physical footprint observed ~67 MB) |

---

## Quick start (3 minutes)

### Option A — Docker Compose (SQLite, zero external dependencies)

```bash
git clone https://github.com/tianf1/Lizen.git && cd Lizen
cp deploy/.env.example deploy/.env

# 1. Generate LIZEN_MASTER_KEY and paste the full line into deploy/.env
docker run --rm ghcr.io/tianf1/lizen:latest keygen
# (or build locally first: docker build -f deploy/Dockerfile -t lizen:local . && docker run --rm lizen:local keygen)

# 2. Prepare writable data volume for non-root UID 65532
mkdir -p deploy/data && sudo chown 65532:65532 deploy/data

# 3. One-time bootstrap (password passed via env only, never argv)
read -r -s LIZEN_INIT_PASSWORD && export LIZEN_INIT_PASSWORD
docker compose -f deploy/docker-compose.yml run --rm -e LIZEN_INIT_PASSWORD \
  lizen init --email admin@example.com
unset LIZEN_INIT_PASSWORD

# 4. Start Lizen
docker compose -f deploy/docker-compose.yml up -d
# Open http://127.0.0.1:8080/ and enroll TOTP 2FA on first login
```

PostgreSQL 16 and MySQL 8.4 overlays, init ordering, and HTTPS reverse-proxy hardening: [deploy/README.md](./deploy/README.md).

### Option B — Build the single binary from source

```bash
bash deploy/package-release.sh --out-dir /tmp/lizen-dist
tar -xzf /tmp/lizen-dist/lizen-0.1.0-<host-target>.tar.gz
cd lizen-0.1.0-<host-target>

export LIZEN_MASTER_KEY="$(./lizen keygen)"
export LIZEN_DATABASE_URL="sqlite://$PWD/lizen.db?mode=rwc"
read -r -s LIZEN_INIT_PASSWORD && export LIZEN_INIT_PASSWORD
./lizen init --email admin@example.com
unset LIZEN_INIT_PASSWORD

./lizen doctor          # verifies [OK] frontend: embedded
./lizen serve --cookie-secure=false   # local HTTP preview; keep true behind HTTPS
```

### Option C — Linux systemd + Baota (宝塔) / Nginx HTTPS

```bash
# Run from an extracted release archive
sudo bash deploy/install.sh --binary ./lizen --email admin@example.com
# Paste deploy/nginx-baota.conf into your HTTPS site config, replace YOUR_DOMAIN
# and certificate paths, set LIZEN_TRUST_PROXY=true & LIZEN_COOKIE_SECURE=true
# in /etc/lizen/lizen.env, then: sudo systemctl restart lizen
```

---

## Client SDKs

One audited Rust core (`crates/lizen-sdk-core`) exposes the C ABI declared in [`lizen_core.h`](./crates/lizen-sdk-core/include/lizen_core.h). Thin language wrappers contain zero duplicated cryptography or networking logic.

| Language | Minimum version / Target | Guide |
|---|---|---|
| C11 / C++17 | C11 / C++17 compiler, CMake ≥ 3.16 (header-only RAII) | [sdks/cpp/README.md](./sdks/cpp/README.md) |
| C# / .NET | .NET 8 SDK (NativeAOT-friendly, zero NuGet dependencies) | [sdks/csharp/README.md](./sdks/csharp/README.md) |
| Python | Python 3.9+, standard library `ctypes` only | [sdks/python/README.md](./sdks/python/README.md) |
| EPL (易语言) | Windows 32-bit x86 DLL (i686-pc-windows-msvc), cdecl | [sdks/epl/README.md](./sdks/epl/README.md) |

- SDK overview & ABI contract: [sdks/README.md](./sdks/README.md)
- Automated parity & real-server E2E: `python3 sdks/verify_abi_parity.py` · `python3 sdks/run_e2e.py`

---

## Roadmap (`v0.2` / `v1.0` — not implemented in v0.1)

The following capabilities are planned on the [Roadmap](./docs/roadmap.md) and are **not** available in `v0.1`:

- **`v0.2` — `lizen-cloudfn` QuickJS cloud functions & encrypted remote variables / KV**: currently a placeholder crate linking the protocol version; no sandbox runtime yet.
- **`v0.2` — Risk engine & anti-abuse**: hot-updatable IP geolocation, rule engine, automated actions, PoW / CAPTCHA challenges (`v0.1` has static blacklists and login rate limiting).
- **`v0.2` — API-first ecosystem**: scoped Developer API Keys, OpenAPI 3.1 spec, signed retrying Webhooks, Prometheus `/metrics`, 2FA recovery codes & multi-admin RBAC UI.
- **`v1.0` — Payments & storefront (`lizen-payments`)**: Alipay / WeChat Pay V3 / Epay / Stripe drivers and optional self-service storefront (placeholder crate in `v0.1`).
- **`v1.0` — Agency distribution & double-entry ledger portal**.
- **`v1.0` — Redis / Valkey cluster state store**: `v0.1` runs single-node in-memory (`Moka` + `DashMap`); multi-node replay protection and cross-node WebSocket kick come in `v1.0`.
- **`v1.0` — SaaS multi-tenant operations**: `platform` mode exists in config, while developer self-service registration, quotas, and platform billing console are planned for `v1.0`.
- **Not in `v0.1`**: Passkeys / WebAuthn (only TOTP is shipped), Go / Java / Swift / Node.js SDKs.

---

## Security, Docs & Verification

- [SECURITY.md](./SECURITY.md) — Threat model, honest client-tampering boundaries, and vulnerability reporting
- [docs/client-hardening.md](./docs/client-hardening.md) — Four-layer defense against universal patchers & DLL hijacking
- [docs/protocol.md](./docs/protocol.md) — Wire v1 cryptographic handshake, heartbeats, HWID, and offline leases
- [docs/architecture.md](./docs/architecture.md) — Module boundaries and single-node / cluster design
- [docs/data-model.md](./docs/data-model.md) — Cross-database schema (SQLite / PostgreSQL / MySQL)
- Verification commands: `python3 deploy/verify-deploy.py` · `bash deploy/package-release.sh --skip-web-install --out-dir /tmp/lizen-t09-release-test` · `cargo test --workspace`

## Repository layout

```text
lizen/
├── crates/
│   ├── lizen-proto/       # Shared Wire v1 crypto & Ed25519 offline leases (zero IO, zero async)
│   ├── lizen-domain/      # Subject/Entitlement core, HWID matcher, licensing, sessions, admin 2FA
│   ├── lizen-storage/     # SeaORM entities, SQLite/PostgreSQL/MySQL migrations, in-memory StateStore
│   ├── lizen-cloudfn/     # v0.2 placeholder (QuickJS sandbox planned)
│   ├── lizen-payments/    # v1.0 placeholder (payment drivers planned)
│   ├── lizen-server/      # Single-binary Axum HTTP/WS server, rust-embed UI & CLI
│   └── lizen-sdk-core/    # Zero-tokio Rust client core exposing the C ABI + include/lizen_core.h
├── sdks/                  # Thin wrappers: cpp, csharp, python, epl + ABI parity & E2E runner
├── web/                   # Embedded React + Vite + TypeScript + shadcn/ui dashboard
├── deploy/                # Distroless Dockerfile, Compose overlays, installer, systemd, Baota Nginx
├── docs/                  # Architecture, wire protocol, data model, client hardening & roadmap
└── .github/workflows/     # CI (Rust, PG/MySQL matrix, web, 3-OS SDKs, Docker) & Release pipeline
```

## License

Open-sourced under the [Apache License 2.0](./LICENSE).
