# Security Policy / 安全策略

Security is Lizen's highest priority (`Security > Light > Complete`). Because Lizen is a software licensing and authentication engine, we treat every cryptographic, authorization, sandbox, and financial-ledger issue as release-blocking.

## Threat Model & Honest Security Boundaries

### What Lizen Protects Against
1. **Response tampering & fake license servers**: Every server response and offline lease is signed by the application's private **Ed25519** key; clients verify against the pinned public key.
2. **Packet sniffing & MITM**: Every session derives an ephemeral forward-secret key via **X25519 + HKDF-SHA256** and encrypts payloads with **ChaCha20-Poly1305** on top of HTTPS (with optional TLS certificate pinning).
3. **Replay attacks**: Every request carries a bounded timestamp and a 128-bit single-use `client_nonce` tracked atomically in `StateStore` and bound into the server's signed response.
4. **Database exfiltration**:
   - Unredeemed license keys are stored as salted `SHA-256` digests only (never plaintext).
   - Application Ed25519 private keys, payment gateway secrets, and encrypted remote variables are envelope-encrypted at rest using `XChaCha20-Poly1305` derived from an external `MASTER_KEY`.
   - User & admin passwords use **Argon2id**.
5. **Financial / Agency double-spending**: All balance mutations use integer minor currency units (cents), unique idempotency keys, row-level database transactions, and an append-only ledger.
6. **Cloud Function sandbox escape**: User JavaScript runs inside isolated QuickJS runtimes on bounded worker threads with hard memory limits, execution-time interrupt handlers, and zero filesystem/OS access.

### What No Client-Side SDK Alone Can Prevent
Any binary executing on an untrusted end-user machine can be reverse-engineered or patched locally (e.g., patching a conditional jump around `if (lizen_verify())`).

Lizen addresses this honestly through **defense in depth**:
- Unforgeable transport & signed offline leases stop network emulation and keygenning.
- **Cloud Functions & Encrypted Remote Variables** allow software authors to keep critical algorithms, business rules, or secret parameters server-side, ensuring that merely bypassing a local boolean check yields a non-functional client.
- See [docs/client-hardening.md](./docs/client-hardening.md) for concrete client-side integration practices against universal patchers, DLL hijacking, and embedded public-key replacement.

## Cryptographic Rules for Contributors

- **Never invent custom ciphers, obfuscation-as-security protocols, or homegrown AEAD schemes.**
- **Never add deprecated algorithms** (RSA-PKCS1v1.5, RC4, DES/3DES, MD5, SHA-1, AES-ECB, unauthenticated AES-CBC) to the Lizen wire protocol.
- Use constant-time comparison (`subtle`) for all secret, signature, HMAC, and token digest checks.
- Zeroize sensitive key material in memory (`zeroize`) immediately after use.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

- Use GitHub Private Vulnerability Reporting (**Security → Advisories → Report a vulnerability**) once the repository is public, or contact the maintainers directly at `security@lizen.dev` (placeholder — update before public launch).
- Include reproduction steps, affected crate/version, and potential impact.
- We aim to acknowledge reports within **48 hours** and coordinate responsible disclosure after a fix is released.
