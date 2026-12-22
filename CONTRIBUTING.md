# Contributing to Lizen / 贡献指南

Thank you for your interest in contributing to **Lizen**!

## Design Principles

Before submitting a PR or RFC, keep Lizen's four pillars in mind:
1. **Security first**: Follow every rule in [SECURITY.md](./SECURITY.md). Security regressions block merges.
2. **Stay lightweight**: Avoid heavy runtime dependencies. The server must compile to a single self-contained binary with zero required external services in single-node mode.
3. **Database portability**: Every schema change and query in `crates/lizen-storage` must work identically across **SQLite**, **PostgreSQL**, and **MySQL** (verified via CI matrix).
4. **Craftsmanship in UI & DX**: Keep the React/shadcn dashboard calm, minimal, keyboard-friendly, and fully localized (English + Simplified Chinese).

## Repository Conventions

- **Rust crates** live under `crates/lizen-*`. Shared protocol types and crypto primitives belong exclusively in `crates/lizen-proto` so server and `lizen-sdk-core` remain 100% wire-compatible.
- **Language SDK wrappers** live under `sdks/` and should stay thin wrappers around `lizen-sdk-core`'s C ABI rather than re-implementing cryptography.
- **Web UI** lives under `web/` (React + Vite + TypeScript + shadcn/ui + Tailwind) and is embedded into `lizen-server` at build time.
- **Documentation** lives under `docs/`. Architecture and protocol changes should update the corresponding spec in the same PR.

## Commit Style

We follow [Conventional Commits](https://www.conventionalcommits.org/):
- `feat(proto): add offline lease clock-skew validation`
- `fix(storage): enforce WAL busy_timeout on SQLite pool`
- `docs(protocol): clarify X25519 HKDF info string`
- `sec(domain): use constant-time compare for webhook signatures`
