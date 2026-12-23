# Lizen Feature Guide

This document describes the capabilities shipped in Lizen `v0.1` and how each licensing policy works in practice. For planned `v0.2` and `v1.0` capabilities, see [docs/roadmap.md](./roadmap.md).

---

## 1. Authorization Modes

Every application in Lizen configures its own `auth_mode`:

| Mode | How end users authenticate | Best for |
|---|---|---|
| `license_key` | Activate directly with a license key (no user account required). | Desktop utilities, CLI tools, plugins, one-time or per-seat keys. |
| `account` | Register and sign in with username/password; redeem license keys to top up time or quota. | SaaS-like desktop apps, membership tools, multi-key renewals. |
| `hybrid` | Allows both direct key activation and account login/recharge on the same app. | Products migrating from pure keys to accounts, or offering both tiers. |
| `offline_lease` | Runs against signed `LIZEN-LEASE-V1` offline lease files/strings verified locally without network access. | Air-gapped networks, enterprise on-premise environments, offline tools. |

---

## 2. License Keys & Entitlements

### Entitlement kinds

When minting a batch of license keys, you choose one of four entitlement kinds:

- **`duration`** — Grants a fixed time window (`grant_duration_sec`) upon redemption or recharge.
- **`usage_count`** — Grants a fixed number of metered invocations (`grant_uses`), decremented atomically via `consume_usage`.
- **`permanent`** — Grants a non-expiring lifetime entitlement.
- **`subscription`** — Represents recurring/plan-based time entitlements (`plan_code`, `grant_duration_sec`).

### Key lifecycle & minting security

- **Batch minting**: Configure custom `prefix`, `quantity`, `plan_code`, `max_devices`, and `max_concurrent`.
- **One-time plaintext handling**: Plaintext keys are returned **only once** at mint time (with one-click `.txt` export in the dashboard). Only cryptographic hashes are stored in the database.
- **Status control**: Keys transition through `unused`, `redeemed`, `frozen`, and `revoked`. Revoking or freezing a redeemed key can optionally revoke the linked entitlement immediately.

---

## 3. Device Binding (HWID) & Rebinding

Client SDKs collect platform-specific hardware factors (macOS, Linux, Windows) and hash them locally before sending them to the server.

- **Strict mode (`strict`)**: All hardware factors must match the bound device fingerprint.
- **Fuzzy mode (`fuzzy`)**: Weighted factor comparison using `threshold_pct` (default `70%`), allowing minor hardware upgrades (such as swapping a NIC or secondary drive) without locking out legitimate users.
- **Device limits**: Each entitlement enforces `max_devices`.
- **Rebind policy**: Control how often a device can be unbound (`unbind_max_count`) and optionally deduct remaining time on each unbind (`unbind_deduct_sec`) to deter key sharing. Admins can also view and unbind individual devices from the console.

---

## 4. Online Sessions & Concurrency Control

### Transport modes (`heartbeat_mode`)

- **`http_heartbeat`** — Periodic encrypted RPC heartbeats at `heartbeat_interval_sec`.
- **`websocket`** — Persistent encrypted WebSocket connection (`/v1/ws`) supporting instant server-to-client push commands.
- **`hybrid`** — Supports both HTTP heartbeats and WebSocket connections.

### Concurrency policies (`concurrency_policy`)

When active sessions reach `max_concurrent`:

- **`reject_new`** — Rejects the new login/activation until an existing session logs out or expires.
- **`evict_oldest`** — Automatically kicks the oldest active session and admits the new client.

### Real-time control

- **Instant kick**: Admins can kick any active session (or ban a user and kick all their active sessions simultaneously). Connected WebSocket clients receive a signed `kick` push immediately; HTTP clients receive `SESSION_KICKED` on their next heartbeat.
- **Token rotation**: Every heartbeat rotates the session token atomically, so stolen or replayed tokens fail immediately.

---

## 5. Offline Leases (`LIZEN-LEASE-V1`)

Offline leases allow clients to verify entitlements completely offline using only the application's embedded Ed25519 public key:

- **Two issuance paths**:
  1. Requested automatically during online activation (`request_offline_lease=true`), bounded by the app's `offline_lease_max_sec`.
  2. Issued manually from the admin console for a specific entitlement, with custom HWID factors, custom duration (or `allow_perpetual`), and custom `features` tags.
- **Local verification**: The SDK checks the Ed25519 signature, expiration time, HWID match, and monotonic clock-rollback detection (`high_water_ts` + `max_rollback_jitter_secs`).

---

## 6. App Metadata & Announcements

Each application can store lightweight operational metadata returned alongside policy responses:

- `latest_version` and `min_supported_version` for update prompts or minimum-version enforcement.
- `download_url` pointing to the latest release artifact.
- `announcement_md` for Markdown notices displayed inside your client.

---

## 7. Security & Cryptography

- **Wire v1 gateway (`/v1/rpc`, `/v1/ws`)**: Ephemeral X25519 key exchange, HKDF-SHA256 key derivation, ChaCha20-Poly1305 AEAD framing, Ed25519-signed server responses, timestamp + nonce replay protection, and signed `CLOCK_SKEW` auto-recovery. See [docs/protocol.md](./protocol.md).
- **TLS SPKI pinning**: Client SDKs support pinning primary and backup TLS SubjectPublicKeyInfo hashes.
- **Encryption at rest**: Per-application signing and key-exchange private keys are envelope-encrypted using `LIZEN_MASTER_KEY`, with seamless key rotation via `LIZEN_PREVIOUS_MASTER_KEYS`.
- **Admin authentication**: Argon2id password hashing, mandatory RFC 6238 TOTP 2FA enrollment on first login (with offline QR rendering), `HttpOnly` session cookies, and login rate limiting.
- **Client tamper-resistance**: See [docs/client-hardening.md](./client-hardening.md) and [SECURITY.md](../SECURITY.md) for defense-in-depth practices and honest threat-model boundaries.

---

## 8. Admin Console & CLI

### Embedded web console

Bundled directly into the binary via `rust-embed` (zero separate frontend server):

- **Overview** — Live counts (apps, online sessions, unused/redeemed keys, users), app list, and recent audit activity.
- **Apps** — Create applications, copy Ed25519/X25519 public keys, and configure auth, transport, HWID, concurrency, rebind, offline-lease, version, and announcement policies.
- **Keys** — Filter by app/batch/status, batch-mint keys with one-time plaintext view + `.txt` export, and freeze or revoke keys.
- **Users** — Inspect registered accounts and anonymous key subjects, view entitlements and bound devices, unbind devices, issue manual offline leases, and freeze/ban accounts (with optional session kick).
- **Sessions** — Inspect active sessions (transport, IP, version, rotation sequence, last heartbeat) and kick sessions in one click.
- **Blacklist** — Manage global or per-app deny rules by `ip`, `cidr`, `hwid_factor`, or `subject`, with optional expiration timestamps and reasons.
- **Audit** — Append-only chronological trail of admin and licensing events, filterable by app.
- **Appearance & UX** — Light / dark / system themes, `⌘K` command search, and English / 简体中文 switching.

### Single-binary CLI

- `lizen keygen` — Generate a cryptographically random `LIZEN_MASTER_KEY`.
- `lizen init --email <email>` — Run migrations and bootstrap the initial administrator (password via `LIZEN_INIT_PASSWORD` env only).
- `lizen migrate` — Apply pending SeaORM database migrations.
- `lizen doctor` — Verify database connectivity, migrations, master-key crypto self-test, admin bootstrap state, and embedded UI presence.
- `lizen serve` — Start the HTTP/WebSocket gateway and embedded dashboard.

---

## 9. Databases & Client SDKs

- **Databases**: SQLite (WAL mode, default, zero external dependencies), PostgreSQL 16, and MySQL 8.4 — all sharing one SeaORM schema and migration set ([docs/data-model.md](./data-model.md)).
- **Client SDKs**: One zero-`tokio`, zero-OpenSSL Rust core (`lizen-sdk-core`) exposing a 16-function C ABI with thin wrappers for **C11 / C++17**, **Python 3.9+**, **C# / .NET 8**, and **EPL (易语言)** ([sdks/README.md](../sdks/README.md)).
