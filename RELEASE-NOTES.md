# Ghost-Tag Release Notes — v2.2.0 (Unreleased Staging)

> **Status**: **UNRELEASED**. The latest published GitHub Release and Git tag remain **`v2.0.6`** ([`v2.0.6`](https://github.com/FROSTY-MUG/Ghost-Tag/releases/tag/v2.0.6)). See [`docs/CANONICAL-STATUS.md`](docs/CANONICAL-STATUS.md) for the authoritative release gate and verification status.

---

## What Changed Since `v2.0.6` (Staged on `main` / `v2.2.0` Prep)

1. **Toolchain & Dependency Security Remediation (`0` Vulnerabilities)**:
   - Upgraded Jest (`29.x` → `30.x`) and ESLint (`8.x` → `9.x`) ecosystems, eliminating all 29 npm audit advisories (`npm audit --audit-level=moderate`, `npm audit --omit=dev`, and `npm --prefix web audit --audit-level=moderate` all report `0` vulnerabilities).
2. **Self-Contained Web Build & Cloudflare Pages Readiness (`web/dist/`)**:
   - Refactored `web/` Vite build so `web/dist/` includes `index.html`, `app/*.html`, `technical.html`, `app.js`, `supabase.js`, `wordlist.js`, `vendor/argon2.umd.min.js`, `_headers`, and `_redirects`.
   - Added Cloudflare Turnstile widget integration (`VITE_TURNSTILE_SITE_KEY`) to the web recovery/account flow.
3. **Version & Documentation Canonicalization (`2.2.0` / build `8`)**:
   - Synchronized `package.json`, `app.json`, `android/app/build.gradle` (`versionCode 8`), `ios/GhostTag.xcodeproj/project.pbxproj` (`CURRENT_PROJECT_VERSION = 8`), and `web/package.json` to `2.2.0`.
   - Added [`docs/CANONICAL-STATUS.md`](docs/CANONICAL-STATUS.md), [`docs/adr/0005-backend-hosting-and-pause-elimination.md`](docs/adr/0005-backend-hosting-and-pause-elimination.md), `scripts/check_version_sync.cjs`, and CI enforcement.

## Remaining Gates Before `v2.2.0` Tag / Release

- Physical Android handset launch, `logcat`, and NTAG213/215/216 RF validation (`Issue #36`).
- Physical Ghost Bridge ACR122U / ESP32-PN532 validation (`Issue #36`).
- Live Supabase migrations, Edge Functions, and Cloudflare Pages + Turnstile integration verification (`Issue #37`).
- iOS CoreNFC remains read-only and deferred (`PR #25`, `Issue #38`) until macOS Xcode hardware is available.
