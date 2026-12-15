# Ghost-Tag Canonical Status (`docs/CANONICAL-STATUS.md`)

> **Single Source of Truth**: This file is the authoritative status record for the Ghost-Tag repository. All other documents (`README.md`, `PROJECT-STATUS.md`, `RELEASE-NOTES.md`, `FAQ.md`, `AGENT.md`, `docs/*.md`, `docs/wiki/*.md`) must cite this file rather than restating bare numbers or unverified deployment claims.

---

## 1. Versioning & Release State

| Field | Canonical Value | Source / Evidence |
|---|---|---|
| **Current Development Version** | `2.2.0` (**UNRELEASED** staging) | `package.json`, `app.json`, `android/app/build.gradle` (`versionCode 8`), `ios/GhostTag.xcodeproj/project.pbxproj` (`CURRENT_PROJECT_VERSION = 8`), `web/package.json` |
| **Latest Published GitHub Release** | **`v2.0.6`** | `https://github.com/FROSTY-MUG/Ghost-Tag/releases/tag/v2.0.6` |
| **Latest Published Git Tag** | **`v2.0.6`** | `git tag --list` (`v2.0.0`, `v2.0.5`, `v2.0.6`) |
| **v2.1.0 Status** | Never tagged or released | Superseded on `main` by `v2.2.0` preparation |
| **v2.2.0 Status** | **UNRELEASED** (no tag, no GitHub Release, no npm publish) | Release Gate in Section 7 |
| **Last Verified Baseline Commit** | `7fa6519404e1d5abb7a4a1e3237a76fad7b49ce3` (pre-bump `main`) | `git rev-parse HEAD` (`2026-12-15`) |

---

## 2. Measured Test, Coverage, Lint & Audit Truth

| Check | Exact Command | Measured Result |
|---|---|---|
| **Jest Automated Suite** | `npm test -- --ci --maxWorkers=2 --coverage` | **27/27 suites passed, 349/349 tests passed** (`0` failed, `0` skipped) |
| **Included Desktop & Web Suites** | `npx jest desktop/test/pn532_serial.test.js`, `node desktop/test/bridge.test.js`, `npx jest src/__tests__/webSyntaxAndBuild.test.ts`, `npx jest src/__tests__/versionConsistency.test.ts` | `22/22` PN532 serial tests, standalone Ghost Bridge pass, `8/8` web syntax/build/Turnstile tests, `1/1` version consistency test (**included inside the 27 Jest suites / 349 tests above; not additive**) |
| **Measured Jest Coverage** | `npm test -- --ci --maxWorkers=2 --coverage --coverageReporters=text-summary` | **Statements**: `55.81%` (`3479/6233`) · **Branches**: `46.15%` (`1802/3904`) · **Functions**: `54.52%` (`434/796`) · **Lines**: `56.93%` (`3362/5905`) |
| **TypeScript Strict Check** | `npm run typecheck` (`tsc --noEmit`) | **0 errors** |
| **ESLint Quality Gate** | `npm run lint` (`eslint .`) | **0 errors**, `2` warnings (`src/ui/screens/HomeScreen.tsx:98,100`) |
| **Web Production Build** | `npm --prefix web run build` | **PASS** (`vite v6.4.6`, self-contained `web/dist/` with `_headers` & `_redirects`) |
| **Dependency Security Audits** | `npm audit --audit-level=moderate`, `npm audit --omit=dev`, `npm --prefix web audit --audit-level=moderate` | **`0` vulnerabilities** across all three checks |
| **Audit Agents & Unused Scan** | `python scripts/security_audit_agent.py`, `python scripts/quality_audit_agent.py`, `node tests/scan-unused.cjs` | **PASS** (exit `0`) |

---

## 3. Canonical Platform Support Matrix

| Platform | Code Status | Verification Status | Hardware / Remaining Gate |
|---|---|---|---|
| **Core Engine (`src/`)** | Implemented | Jest (`349/349` across `27` suites, NFC mocked via `__mocks__/react-native-nfc-manager.ts`) | Physical NFC hardware tests pending (`Issue #36`) |
| **Android (`android/`)** | Implemented | Gradle debug APK build passes; emulator launch verified (`Medium_Phone_API_37.0`); `:app:testDebugUnitTest NO-SOURCE` | Physical Android handset launch, `logcat`, and NTAG213/215/216 RF validation pending (`Issue #36`) |
| **Web Companion (`web/`)** | Implemented | `vite build` passes (`web/dist/`); GitHub Pages live (`https://frosty-mug.github.io/Ghost-Tag/`) | Chrome Android physical Web NFC pending (`Issue #36`); Cloudflare Pages deployment pending |
| **Desktop Ghost Bridge (`desktop/`)** | Implemented | Protocol (`bridge.test.js`) & PN532 serial (`22/22` in `pn532_serial.test.js`) pass | Physical ACS ACR122U PC/SC & ESP32/PN532 UART hardware validation pending (`Issue #36`) |
| **iOS (`ios/`)** | Partial (`PR #25` open/deferred) | Swift crypto unit scaffolding exists; CoreNFC PR `#25` conflicted & deferred; **read-only** (no NFC write) | macOS Xcode build, entitlements, `XCTest`, and physical iPhone validation pending (`Issue #38`) |

---

## 4. Canonical Cloud Deployment Status

| Service | Configuration / Code Status | Live Deployment Status |
|---|---|---|
| **Supabase (`supabase/`)** | Project `jifpzkngvchawqirqnsm` (`ap-south-1`) created; 4 SQL migrations & 8 Edge Functions staged in Git and Jest policy-tested | **UNVERIFIED / PENDING** — live `supabase db push`, `functions deploy`, secrets, and live integration tests not yet completed (`Issue #37`); backend hosting ADR recommends Supabase Pro to eliminate 7-day Free-tier pausing (`docs/adr/0005-backend-hosting-and-pause-elimination.md`) |
| **Cloudflare Pages** | `web/dist/` self-contained build + `_headers` + `_redirects` merged on `main` | **UNVERIFIED / PENDING** — live Cloudflare Pages deployment & browser validation pending |
| **Cloudflare Turnstile** | Public site key `0x4AAAAAAGg2-n3rZKRq_Yy6` created; web widget & fail-closed Edge Function verification implemented | **UNVERIFIED / PENDING** — live end-to-end verification against deployed Pages + Supabase pending |

---

## 5. Known Limitations

1. **Physical NFC & Handset Validation**: Physical Android launch (`adb`/`logcat`), NTAG213/215/216 RF read/write, ACR122U, ESP32/PN532, and Chrome Android Web NFC remain pending.
2. **Android JVM Unit Tests**: `:app:testDebugUnitTest` currently reports `NO-SOURCE`.
3. **iOS Read-Only & macOS Gate**: CoreNFC writing is not implemented; `PR #25` is deferred pending macOS + Xcode + physical iPhone.
4. **Cloud Services Undeployed**: Live Supabase, Cloudflare Pages, and Turnstile end-to-end integration tests have not been executed.
5. **Physical Tag Properties**: Ghost-Tag cannot prevent physical cloning, overwriting, or destruction of passive NFC Type 2 tags.
6. **Client Device Compromise**: Client-side hardening (`FLAG_SECURE`, `mlock`, `ptrace` checks) does not protect plaintext on a rooted or compromised device.

---

## 6. Release Gate Checklist (`v2.2.0`)

- [x] `npm run typecheck`, `npm run lint`, `npm test`, `npm audit`, security/quality agents pass on `main`
- [x] Branch protection enabled on `main`
- [ ] All open PRs resolved with explicit decisions
- [ ] Physical Android launch, `logcat`, and verified NTAG hardware tests (`Issue #36`)
- [ ] Live Supabase deployment & integration tests (`Issue #37`)
- [ ] Live Cloudflare Pages + Turnstile deployment & browser validation
- [ ] Explicit maintainer authorization to tag `v2.2.0` and publish GitHub Release
