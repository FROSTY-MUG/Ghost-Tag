# Ghost-Tag Project Status

> **Canonical Source of Truth**: [`docs/CANONICAL-STATUS.md`](docs/CANONICAL-STATUS.md). This document mirrors the verified state recorded there; do not cite unverified hardware, deployment, or release claims.

---

## 1. Release & Version State

| Field | Status | Reference |
|---|---|---|
| **Current Development Version** | `2.2.0` (**UNRELEASED** staging) | `package.json`, `app.json`, `android/app/build.gradle` (`versionCode 8`), `ios/GhostTag.xcodeproj/project.pbxproj` (`CURRENT_PROJECT_VERSION = 8`), `web/package.json` |
| **Latest Published Release** | **`v2.0.6`** | [`v2.0.6`](https://github.com/FROSTY-MUG/Ghost-Tag/releases/tag/v2.0.6) |
| **Latest Published Git Tag** | **`v2.0.6`** | `git tag --list` (`v2.0.0`, `v2.0.5`, `v2.0.6`) |
| **v2.1.0 Status** | Superseded unreleased staging | Never tagged or released; superseded on `main` by `v2.2.0` preparation |
| **v2.2.0 Status** | **UNRELEASED** | Requires completion of the Release Gate checklist below |

### Version History

| Version | Status | Build / Code | Notes |
|---|---|---|---|
| `v2.0.0` | Released (`v2.0.0`) | — | Initial v2.0 release tag |
| `v2.0.5` | Released (`v2.0.5`) | — | Patch release tag |
| `v2.0.6` | **Latest Published Release** (`v2.0.6`) | — | Latest Git tag and GitHub Release |
| `v2.1.0` | Superseded staging (never tagged/released) | `versionCode 7` | Local staging APK (`web/assets/release-meta.json`) |
| `v2.2.0` | **UNRELEASED** (current development) | `versionCode 8` | Toolchain upgrade, Turnstile web integration, Cloudflare Pages build, documentation canonicalization |

---

## 2. Measured Verification Summary

See [`docs/CANONICAL-STATUS.md`](docs/CANONICAL-STATUS.md#2-measured-test-coverage-lint--audit-truth) for exact commands and results:
- **Jest Automated Suite (`npm test -- --ci --maxWorkers=2 --coverage`)**: **27/27 suites passed, 349/349 tests passed** (`0` failed, `0` skipped), including `desktop/test/pn532_serial.test.js` (`22/22`), `desktop/test/bridge.test.js`, `src/__tests__/webSyntaxAndBuild.test.ts` (`8/8`), and `src/__tests__/versionConsistency.test.ts` (`1/1`) — not additive.
- **Measured Coverage**: `55.81%` Statements · `46.15%` Branches · `54.52%` Functions · `56.93%` Lines.
- **TypeScript / ESLint**: `0` TypeScript errors; `0` ESLint errors (`2` warnings in `src/ui/screens/HomeScreen.tsx:98,100`).
- **Security Audits**: `0` vulnerabilities across `npm audit --audit-level=moderate`, `npm audit --omit=dev`, and `npm --prefix web audit --audit-level=moderate`; `scripts/security_audit_agent.py` and `scripts/quality_audit_agent.py` pass.

---

## 3. Platform & Cloud Status

- **Core Engine (`src/`)**: Implemented; NFC mocked in Jest. Physical NFC hardware tests pending (`Issue #36`).
- **Android (`android/`)**: Debug APK builds; emulator launch verified; `:app:testDebugUnitTest` is `NO-SOURCE`. Physical Android handset + `logcat` + NFC RF validation pending (`Issue #36`).
- **Web Companion (`web/`)**: `vite build` produces self-contained `web/dist/` (`_headers`, `_redirects`, Turnstile widget); GitHub Pages live; Chrome Android Web NFC physical validation pending; Cloudflare Pages live deployment pending.
- **Desktop Ghost Bridge (`desktop/`)**: Protocol & PN532 serial tests pass; physical ACR122U & ESP32/PN532 hardware validation pending (`Issue #36`).
- **iOS (`ios/`)**: Read-only CoreNFC (`PR #25` open/deferred; `Issue #38`); macOS Xcode build & physical iPhone validation pending.
- **Supabase (`supabase/`)**: Project `jifpzkngvchawqirqnsm` (`ap-south-1`) created; 4 SQL migrations & 8 Edge Functions staged and Jest policy-tested; live deployment & end-to-end verification pending (`Issue #37`). ADR-0005 recommends Supabase Pro to eliminate 7-day Free-tier pausing.

---

## 4. v2.2.0 Release Gate Checklist

`v2.2.0` must **not** be tagged or released until every item below is verified with real evidence:
1. Documentation & version canonicalization PR merged to `main` and `node scripts/check_version_sync.cjs` passing in CI.
2. Live Supabase migrations (`db push`), Edge Functions (`functions deploy`), secrets, and live integration tests verified (`Issue #37`).
3. Live Cloudflare Pages + Cloudflare Turnstile end-to-end browser validation verified.
4. Physical Android handset installation, `logcat` stability, and physical NTAG213/215/216 RF read/write validation verified (`Issue #36`).
5. Desktop Ghost Bridge physical ACR122U / ESP32-PN532 validation verified (`Issue #36`).
6. Fresh signed release APK built and `web/assets/release-meta.json` updated for `v2.2.0`.
