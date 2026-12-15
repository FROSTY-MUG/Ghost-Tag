# Ghost-Tag AI Agent & Contributor Governance (`AGENT.md`)

> **Canonical Truth Rule**: [`docs/CANONICAL-STATUS.md`](docs/CANONICAL-STATUS.md) is the **single source of truth** for current version, test counts, coverage, release status, deployment status, and platform support. Never cite stale numbers or contradict `docs/CANONICAL-STATUS.md`.

---

## 1. Repository Purpose
Ghost-Tag is a **local-first encrypted NFC vault** (`AES-256-GCM`, `Argon2id` RFC 9106, Cauchy-Vandermonde Reed-Solomon over $\mathrm{GF}(2^8)$) for ISO 14443-A Type 2 NFC tags (`NTAG213`, `NTAG215`, `NTAG216`), with optional opt-in zero-knowledge cloud recovery via Supabase and Cloudflare Turnstile.

## 2. Architecture Summary
- **`src/contracts/`**: Zero-dependency binary layouts (`54B` v1 single / `26B` AAD; `134B` v2 bulk / `74B` AAD), error codes, tag matrix.
- **`src/crypto/`**: `Argon2id` KDF, `AES-256-GCM`, Cauchy RS erasure coding, 78B wrapped DEK codec.
- **`src/nfc/` & `src/operations/`**: Type 2 NDEF TLV framing (`Page 4+` user memory), single & bulk write/scan/verify/repair state machines.
- **`src/vault/` & `src/security/`**: Encrypted MMKV vault, volatile 72h in-memory `ChunkCacheManager`, 4-pass JS `secureWipeBuffer()`, device integrity checks.
- **`android/`**: React Native Android host, `FLAG_SECURE`, `KeyStoreMasterKey`, C++ `security_core.cpp` & 3-pass `secure_memory.cpp`.
- **`web/`**: Static Vite web companion (`web/dist/`), Turnstile widget (`web/index.html`, `web/supabase.js`), Chrome Web NFC, Ghost Bridge WebSocket client.
- **`desktop/`**: Localhost (`127.0.0.1:41789`) Ghost Bridge for ACR122U PC/SC and ESP32/PN532 serial transport.
- **`supabase/`**: 4 PostgreSQL migrations (`20261115`–`20261126`) + 8 Deno Edge Functions.
- **`ios/`**: Native Swift crypto foundation; CoreNFC scanning (`PR #25`) is read-only and deferred pending macOS (`Issue #38`).

## 3. Coding Standards
- Strict TypeScript (`tsconfig.json`, `npm run typecheck` = `0` errors).
- Explicit Little-Endian encoding for all multi-byte envelope fields.
- Constant-time comparisons (`timingSafeEqual`) for all MAC/verifier/token checks.
- Immediate volatile buffer zeroization (`secureWipeBuffer` in JS, `SecureMemory::wipeBuffer` in C++).
- ESLint 9 flat config (`eslint.config.js`) must pass with `0` errors.

## 4. Engineering Rules
1. Follow [`docs/GHOST_TAG_SYSTEM_MANUAL.md`](docs/GHOST_TAG_SYSTEM_MANUAL.md) and [`docs/CANONICAL-SPECIFICATION.md`](docs/CANONICAL-SPECIFICATION.md) for protocol invariants.
2. Never overwrite NFC Page 3 (Capability Container) or lock bytes; write strictly from Page 4 onwards.
3. Fail closed on invalid GCM tags, Turnstile rejections, root/debugger detection, or missing secrets.
4. Keep `package.json`, `app.json`, `android/app/build.gradle`, `ios/GhostTag.xcodeproj/project.pbxproj`, and `web/package.json` version-synchronized (`scripts/check_version_sync.cjs`).

## 5. Security Rules
- **Zero-Secrets Policy**: Never commit `.env` files, keystores, service-role keys, DB passwords, Turnstile secret keys, recovery phrases, or passphrases.
- **No Plaintext Persistence**: Never log or persist passphrases, KEKs, DEKs, or unencrypted payloads.
- **Defensive Scope Only**: Reject features designed for unauthorized card cloning or access bypass.

## 6. Testing Requirements
Before any PR, run and verify:
- `npm run typecheck`
- `npm run lint`
- `npm test -- --ci --maxWorkers=2` (see [`docs/CANONICAL-STATUS.md`](docs/CANONICAL-STATUS.md) for current suite & test counts)
- `node desktop/test/bridge.test.js`
- `npx jest desktop/test/pn532_serial.test.js`
- `npm --prefix web run build`
- `python scripts/security_audit_agent.py` & `python scripts/quality_audit_agent.py`
- `npm audit --audit-level=moderate` & `npm --prefix web audit --audit-level=moderate`

## 7. Documentation Update & Canonical Status Citation Requirements
- Every document mentioning a version, test count, suite count, coverage figure, release status, or deployment status **must** match and cite [`docs/CANONICAL-STATUS.md`](docs/CANONICAL-STATUS.md).
- Any change to version, tests, or deployment state must update `docs/CANONICAL-STATUS.md` and every dependent document in the same PR.

## 8. Version Bump Requirement
- All 5 version manifests (`package.json`, `app.json`, `android/app/build.gradle`, `ios/GhostTag.xcodeproj/project.pbxproj`, `web/package.json`) must be bumped together and pass `node scripts/check_version_sync.cjs`.
- Never claim a version is released until a signed Git tag and GitHub Release exist.

## 9. Prohibited Claims
- Never claim physical Android, NTAG213/215/216, ACR122U, ESP32/PN532, or Chrome Web NFC validation is complete without real hardware logs/evidence.
- Never claim Supabase, Cloudflare Pages, or Turnstile are live/verified without live integration evidence.
- Never claim iOS is buildable without macOS or supports NFC writing.
- Never claim `100%` code coverage or that Ghost-Tag prevents all attacks.

## 10. Prohibited Actions
- Never push directly to `main`, force-push, use `--admin`, or bypass branch protection.
- Never delete tests or disable security/audit rules to make CI pass.
- Never paste or print secrets in code, logs, or chat.
- Never create Git tags, GitHub Releases, npm publishes, or live cloud deployments without explicit maintainer authorization.

## 11. Pull Request Requirements & Definition of Done
- Work on a dedicated topic branch rebased on `main`.
- All 4 required GitHub checks (`Analyze Code (javascript-typescript)`, `TypeCheck & Automated Test Suite`, `Autonomous Quality Assurance Agent`, `Autonomous Security Auditor Agent`) must pass.
- At least 1 approving review and resolved review conversations are required before merging to `main`.
- **Definition of Done**: Code, tests, `docs/CANONICAL-STATUS.md`, dependent docs, version sync check, and security/quality audits all pass with zero regressions and zero exposed secrets.
