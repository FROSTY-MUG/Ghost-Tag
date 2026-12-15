# Ghost-Tag Durable Project Memory (`docs/MEMORY.md`)

> **Canonical Status**: Always defer to [`docs/CANONICAL-STATUS.md`](CANONICAL-STATUS.md) for current version, test counts, coverage, release state, and deployment status.

---

## 1. Project Identity & Purpose
- **Name**: Ghost-Tag (`https://github.com/FROSTY-MUG/Ghost-Tag`)
- **Purpose**: Zero-knowledge, offline-first encrypted NFC vault for ISO 14443-A Type 2 tags, with opt-in cloud recovery and metadata backup.

## 2. Key Architectural Decisions
- [ADR-0001: Cauchy Reed-Solomon Erasure Coding](adr/0001-cauchy-reed-solomon-erasure-coding.md)
- [ADR-0002: Binary Envelope v1/v2 Formats](adr/0002-binary-envelope-v1-v2-formats.md)
- [ADR-0003: Zero-Knowledge Recovery & Argon2id](adr/0003-zero-knowledge-recovery-argon2id.md)
- [ADR-0004: Localhost-Only Ghost Bridge](adr/0004-localhost-only-ghost-bridge.md)
- [ADR-0005: Backend Hosting & Pause Elimination (Supabase Pro)](adr/0005-backend-hosting-and-pause-elimination.md)

## 3. Cryptographic Parameters & Sources
- **Vault KEK**: Argon2id RFC 9106 (`src/crypto/argon2.ts`) — tiers: `16 MiB` (`low`), `32 MiB` (`standard`), `64 MiB` (`high`).
- **Cloud Recovery Verifier**: Two-stage Argon2id (`m=32768 KiB, t=3, p=2, h=32B, v=0x13`) over server-generated 32B CSPRNG `recovery_salt` (`supabase/functions/_shared/recoveryCrypto.ts`).
- **Symmetric AEAD**: AES-256-GCM (`12B` CSPRNG nonce, `16B` auth tag) (`src/crypto/aesGcm.ts`).
- **Erasure Coding**: Cauchy-Vandermonde Reed-Solomon over $\mathrm{GF}(2^8)$ (`src/crypto/erasureCoding.ts`).

## 4. Envelope Formats & Sources
- **Single-Tag `v1`** (`src/contracts/envelope.ts`): `GTAG` (`4B`) + version `0x01` (`1B`) + purpose (`1B`) + `KEY_ID` (`16B`) + `NONCE` (`12B`) + `CIPHERTEXT_LENGTH` (`4B`) + `CIPHERTEXT` + `GCM_TAG` (`16B`). Overhead = **`54B`**, AAD = **`26B`**. MIME: `application/vnd.ghost.secure`.
- **Bulk Distributed `v2`** (`src/contracts/bulkEnvelope.ts`): **`134B`** overhead, **`74B`** AAD (`0..73`), `32B` `SHA-256(CHUNK_CIPHERTEXT)` at `74..105`. MIME: `application/vnd.ghost.bulk`.

## 5. Platform Support & Deployment Architecture
- See [`docs/CANONICAL-STATUS.md`](CANONICAL-STATUS.md) for the verified platform support matrix and live deployment state.
- **Deployment Target**: Cloudflare Pages (`web/dist/`) + Cloudflare Turnstile (Managed) + Supabase (`ap-south-1`, Pro target per ADR-0005) + GitHub Releases (signed Android APK).

## 6. Known Limitations & Secrets Policy
- See [`docs/CANONICAL-STATUS.md`](CANONICAL-STATUS.md#5-known-limitations).
- **Never** store secrets, service-role keys, DB passwords, Turnstile secret keys, recovery phrases, or passphrases in this file.
