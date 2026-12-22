<div align="center">

# Lizen

**Lightweight, Beautiful, Full-Featured & Cryptographically Hardened Open-Source Software Licensing and Auth Engine.**

*Built with Rust + React. Ships as a single self-contained binary.*

[English](./README.md) · [简体中文](./README.zh-CN.md) · [Architecture](./docs/architecture.md) · [Wire Protocol](./docs/protocol.md) · [Data Model](./docs/data-model.md) · [Roadmap](./docs/roadmap.md)

</div>

---

> **Status**: Early architecture & specification phase (`v0.1` in active design).

## Why Lizen?

Existing software licensing and authentication systems force an uncomfortable compromise:
- Enterprise IAM stacks (e.g. Keycloak) are heavy, complex, and lack software-licensing primitives (license keys, HWID binding, heartbeats, offline leases, cloud functions).
- Legacy licensing / card-key systems suffer from weak custom cryptography, outdated PHP/UI stacks, and painful deployment.

**Lizen** combines the **Zen minimalism** of modern developer tools with **modern applied cryptography** and **complete software commercialization primitives**:

| Pillar | What Lizen Delivers |
|---|---|
| **Light** | Single Rust binary (embedded React dashboard, ~30 MB idle RAM). Zero external dependencies out of the box with bundled SQLite; scales seamlessly to PostgreSQL / MySQL and Redis / Valkey clusters. |
| **Beautiful** | Linear / Vercel inspired minimalist dashboard (React + Vite + TypeScript + shadcn/ui + Tailwind), dark mode, `⌘K` command palette, native English & Chinese UI. |
| **Secure** | Modern cryptography only: **Ed25519** signatures, **X25519** ephemeral key exchange, **ChaCha20-Poly1305** AEAD, nonce/timestamp anti-replay, rotating heartbeat tokens, envelope encryption at rest, and Argon2id + TOTP/Passkey admin auth. |
| **Complete** | Unified Subject & Entitlement model supporting key-only activation, account + key top-up, and hybrid modes; HTTP & WebSocket online control; multi-factor HWID matching; Ed25519 offline leases; QuickJS cloud functions; rule-based risk engine; double-entry agency ledger; built-in payment drivers & storefront; single-tenant or multi-tenant SaaS platform mode from one codebase. |

## Architecture at a Glance

- **Backend**: Rust (`Axum`, `Tokio`, `SeaORM`, `rust-embed`, `QuickJS`)
- **Database**: SQLite (default, WAL mode), PostgreSQL, MySQL
- **State Store**: Lock-free in-memory (`Moka` + `DashMap`) for single-node; optional Redis / Valkey for multi-node clusters
- **Client SDK Core**: Single audited Rust core (`lizen-sdk-core`) exposing a standard C ABI, wrapped thinly for **C/C++**, **C#/.NET**, **Python**, and **EPL (易语言)** in `v0.1`
- **Frontend**: React + Vite + TypeScript + shadcn/ui + Tailwind (Dashboard, Agent Portal, and optional Storefront)

See [docs/architecture.md](./docs/architecture.md) for full system diagrams and module boundaries.

## Repository Layout

```text
lizen/
├── crates/
│   ├── lizen-proto/       # Shared wire protocol, AEAD crypto, Ed25519 offline lease
│   ├── lizen-domain/      # Subject/Entitlement core, HWID matcher, risk engine, ledger
│   ├── lizen-storage/     # SeaORM entities, multi-DB migrations, Memory/Redis StateStore
│   ├── lizen-cloudfn/     # QuickJS sandbox & controlled host KV/variable APIs
│   ├── lizen-payments/    # PaymentProvider trait & Alipay / WeChat / Epay / Stripe drivers
│   ├── lizen-server/      # Single-binary Axum HTTP/WS server, rust-embed UI & CLI
│   └── lizen-sdk-core/    # Rust client core (C ABI + cbindgen headers)
├── sdks/                  # Thin language bindings (cpp, csharp, python, epl)
├── web/                   # Embedded React + shadcn/ui web application
├── deploy/                # Dockerfile, compose, Baota / systemd deployment scripts
└── docs/                  # Architecture, wire protocol, data model & roadmap specs
```

## Documentation

- [System Architecture](./docs/architecture.md) — Deployment modes, dual self-hosted/SaaS tenancy, and crate boundaries
- [Cryptographic Wire Protocol](./docs/protocol.md) — Handshake, HTTP/WS heartbeats, HWID fingerprinting, offline leases, and secrets at rest
- [Data Model](./docs/data-model.md) — Cross-database schema for SQLite, PostgreSQL, and MySQL
- [Roadmap](./docs/roadmap.md) — Three-phase milestone breakdown (`v0.1` → `v0.2` → `v1.0`)
- [Client Hardening Guide](./docs/client-hardening.md) — Defense-in-depth practices against universal patchers & DLL hijacking
- [Security Policy](./SECURITY.md) — Threat model, honest client-tampering boundaries, and vulnerability reporting

## License

Lizen is open-sourced under the [Apache License 2.0](./LICENSE).
