# Lizen

[![CI](https://github.com/tianf1/Lizen/actions/workflows/ci.yml/badge.svg)](https://github.com/tianf1/Lizen/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/tianf1/Lizen)](https://github.com/tianf1/Lizen/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](./LICENSE)

A self-hosted software licensing and auth server in a single binary, written in Rust.

[简体中文](./README.zh-CN.md) · [Quick Start](#quick-start) · [SDKs](#sdks) · [Documentation](#documentation) · [Security](./SECURITY.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/preview-en-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/assets/preview-en-light.png" />
  <img src="./docs/assets/preview-en-light.png" alt="Lizen dashboard" />
</picture>

## Highlights

- **Single binary.** Compiles to a ~6 MB executable (~13 MiB distroless Docker image) with the React dashboard embedded and zero runtime dependencies.
- **Four auth modes.** License keys, user accounts (register, login, key recharge), hybrid mode, and Ed25519-signed offline leases (`LIZEN-LEASE-V1`), configured per application.
- **Encrypted wire protocol.** X25519 ephemeral key exchange, HKDF-SHA256, ChaCha20-Poly1305 AEAD, Ed25519-signed responses, anti-replay nonces, rotating session tokens, and TLS SPKI pinning.
- **Device binding & live control.** Cross-platform HWID fingerprinting with strict or fuzzy matching, concurrency policies (`reject_new` / `evict_oldest`), usage metering, and real-time WebSocket session kick.
- **Hardened admin console.** Argon2id passwords, mandatory TOTP 2FA, append-only audit logs, IP/CIDR/HWID blacklists, light & dark themes, and English / Chinese UI.
- **Multi-database.** SQLite (WAL) out of the box; PostgreSQL 16 and MySQL 8.4 supported with the same migrations.
- **Native client SDKs.** One zero-`tokio`, zero-OpenSSL Rust core behind a small C ABI, wrapped for C/C++, Python, C# (.NET 8), and EPL.

## Quick Start

### Docker

```bash
git clone https://github.com/tianf1/Lizen.git && cd Lizen
cp deploy/.env.example deploy/.env

# 1. Generate a master key and set LIZEN_MASTER_KEY in deploy/.env
docker run --rm ghcr.io/tianf1/lizen:latest keygen

# 2. Initialize the admin account (password read via env, never argv)
mkdir -p deploy/data && sudo chown 65532:65532 deploy/data
read -r -s LIZEN_INIT_PASSWORD && export LIZEN_INIT_PASSWORD
docker compose -f deploy/docker-compose.yml run --rm -e LIZEN_INIT_PASSWORD \
  lizen init --email admin@example.com
unset LIZEN_INIT_PASSWORD

# 3. Start the server
docker compose -f deploy/docker-compose.yml up -d
```

Open `http://127.0.0.1:8080` and complete TOTP 2FA enrollment on first sign-in.

For PostgreSQL 16, MySQL 8.4, `systemd`, and Nginx / Baota reverse-proxy setups, see [deploy/README.md](./deploy/README.md).

### Binary / From Source

Download a prebuilt archive from [Releases](https://github.com/tianf1/Lizen/releases), or build locally with `bash deploy/package-release.sh`:

```bash
export LIZEN_MASTER_KEY="$(./lizen keygen)"
export LIZEN_DATABASE_URL="sqlite://$PWD/lizen.db?mode=rwc"
read -r -s LIZEN_INIT_PASSWORD && export LIZEN_INIT_PASSWORD
./lizen init --email admin@example.com
unset LIZEN_INIT_PASSWORD

./lizen doctor
./lizen serve --cookie-secure=false  # local HTTP preview; use default true behind HTTPS
```

## SDKs

All client SDKs share a single Rust core ([`lizen_core.h`](./crates/lizen-sdk-core/include/lizen_core.h)) with no duplicated cryptography or networking code:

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

| Language | Runtime / Target | Guide |
|---|---|---|
| C11 / C++17 | CMake ≥ 3.16, header-only RAII | [sdks/cpp/README.md](./sdks/cpp/README.md) |
| C# / .NET | .NET 8, NativeAOT-ready, zero NuGet deps | [sdks/csharp/README.md](./sdks/csharp/README.md) |
| Python | Python 3.9+, stdlib `ctypes` only | [sdks/python/README.md](./sdks/python/README.md) |
| EPL (易语言) | Windows 32-bit x86 DLL (i686-pc-windows-msvc), cdecl | [sdks/epl/README.md](./sdks/epl/README.md) |

See [sdks/README.md](./sdks/README.md) for the C ABI specification and cross-language E2E tests.

## Documentation

- [Architecture](./docs/architecture.md) — workspace boundaries and single-node / cluster design
- [Wire Protocol](./docs/protocol.md) — Wire v1 handshake, AEAD framing, HWID, and offline leases
- [Data Model](./docs/data-model.md) — unified SQLite / PostgreSQL / MySQL schema
- [Client Hardening](./docs/client-hardening.md) — defending native apps against patchers and DLL hijacking
- [Deployment](./deploy/README.md) — Docker Compose overlays, `systemd`, and HTTPS reverse proxy
- [Security](./SECURITY.md) — threat model and vulnerability reporting

## Roadmap

- **v0.1** — Encrypted Wire v1 (`/v1/rpc`, `/v1/ws`), four auth modes, HWID binding, embedded dashboard with mandatory TOTP 2FA, SQLite / PostgreSQL / MySQL, and C / C++ / Python / C# / EPL SDKs.
- **v0.2** — QuickJS cloud functions & encrypted remote variables, risk rules engine, scoped developer API keys, webhooks, Prometheus metrics, and multi-admin RBAC.
- **v1.0** — Payment drivers & storefront, agency distribution ledger, Redis / Valkey cluster state store, and multi-tenant SaaS operations.

Details in [docs/roadmap.md](./docs/roadmap.md).

## Development

```bash
cargo test --workspace
python3 sdks/verify_abi_parity.py && python3 sdks/run_e2e.py
python3 deploy/verify-deploy.py
```

## License

Licensed under the [Apache License 2.0](./LICENSE).
