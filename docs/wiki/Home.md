<p align="center">
  <img src="../../web/assets/logo.svg" alt="Ghost-Tag Brutalist Logo" width="64" height="64" />
</p>

# Ghost-Tag Wiki

Welcome to the official **Ghost-Tag** (`v2.2.0` unreleased staging) wiki. Notice that the latest published GitHub Release is **`v2.0.6`**; physical NFC handset, ACR122U, ESP32/PN532, iOS CoreNFC, live hosted Supabase deployment, and Cloudflare Pages live deployment remain open release gates ([CANONICAL-STATUS.md](../CANONICAL-STATUS.md), [PROJECT-STATUS.md](../../PROJECT-STATUS.md)).

> **Core Promise**:
> Encrypted NFC storage.
> Create. Encrypt. Scan. Decrypt.

---

## Implemented vs. Proposed & Offline vs. Cloud Boundaries
- **Offline Implemented**: Client-side Argon2id / AES-256-GCM encryption (`54B` v1 single-tag & `134B` v2 Cauchy RS bulk), Android native UI/NDK (`emulator-verified`, physical NFC pending), Web Companion (`live GitHub Pages verified`, Chrome WebNFC hardware pending), and Desktop Ghost Bridge (`mock PC/SC + PN532 verified`, physical readers pending).
- **Cloud-Dependent & Undeployed (`supabase/`)**: Opt-in cross-device recovery (`account-auth`, `recover-vault`, `verify-captcha`, `sync-vault-metadata`) is implemented and verified under mocked Jest suites, **not yet deployed to live hosted Supabase** (Free Tier target `ap-south-1`, anonymous/phrase-based flow with email verification disabled).
- **Deferred (`iOS Beta`)**: iOS CoreNFC PR `#25` remains deferred pending macOS build, entitlements, `.ipa` packaging fix, and physical iPhone testing.

---

## Complete Wiki Index (35 Pages)

| Category | Page | Focus & Verification State |
| :--- | :--- | :--- |
| **Overview** | **[What Is Ghost-Tag](What-Is-Ghost-Tag.md)** | Core purpose, what you can store, and explicit non-goals |
| **Overview** | **[Getting Started](Getting-Started.md)** | Offline setup, core concepts, and client selection |
| **Overview** | **[Architecture](Architecture.md)** | Strict `contracts` → core → `operations` → `ui` / native C++ topology |
| **Security** | **[Security Model](Security-Model.md)** | Argon2id tiers, AES-256-GCM, C++ `mlock`/`ptrace`, and limitations |
| **Security** | **[Threat Model](Threat-Model.md)** | Protected assets, trust boundaries, and out-of-scope risks |
| **Security** | **[Encryption](Encryption.md)** | Argon2id + AES-256-GCM + `v1`/`v2` envelope framing |
| **Security** | **[Key Hierarchy](Key-Hierarchy.md)** | Passphrase, master key, per-envelope IV, and recovery verifier |
| **Accounts** | **[Creating an Account](Creating-an-Account.md)** | Local `>=16`-char passphrase and identity initialization |
| **Accounts** | **[Passphrase](Passphrase.md)** | 16-character minimum, local-only derivation, zero fallback |
| **Accounts** | **[Recovery](Recovery.md)** | Offline restoration vs. `v2.1.0` Turnstile + HMAC challenge-proof recovery |
| **Accounts** | **[Recovery Phrase](Recovery-Phrase.md)** | Canonical 12-word BIP-39 phrase (`24`-word local unwrapping compat) |
| **NFC** | **[NFC Tags](NFC-Tags.md)** | ISO 14443-A NTAG213/215/216 overview & NDEF MIME format |
| **NFC** | **[NFC Compatibility](NFC-Compatibility.md)** | Exact framed limits (`NTAG213` v1-only, `NTAG215`/`216` v1+v2) |
| **NFC** | **[Technical Format](Technical-Format.md)** | Little-Endian `GTAG` headers, AAD offsets, and MIME types |
| **Vaults** | **[Single-Tag Vaults](Single-Tag-Vaults.md)** | Ghost `v1` (`54B` overhead) single-tag storage |
| **Vaults** | **[Multi-Tag Vaults](Multi-Tag-Vaults.md)** | Ghost `v2` (`134B` overhead) order-independent multi-tag storage |
| **Vaults** | **[Reed-Solomon Erasure Coding](Reed-Solomon-Erasure-Coding.md)** | Cauchy `K`-of-`K+M` parity reconstruction over `GF(2^8)` |
| **Vaults** | **[Bulk Verification](Bulk-Verification.md)** | `32B` SHA-256 `CHUNK_HASH` and read-back verification |
| **Vaults** | **[Encrypt Flow](Encrypt.md)** | Single-tag `v1` encryption and read-back verification |
| **Vaults** | **[Decrypt Flow](Decrypt.md)** | Tag scanning, constant-time GCM verification, and decryption |
| **Vaults** | **[Batch Write](Batch-Write.md)** | Multi-tag `v2` distribution (`NTAG215`/`NTAG216` only) |
| **Vaults** | **[Batch Read](Batch-Read.md)** | Order-independent scanning and 72h volatile RAM cache |
| **Platforms** | **[Android Installation](Android-Installation.md)** | Signed APK installation (`v2.0.6` release / `v2.2.0` staging; emulator-verified; physical handset pending) |
| **Platforms** | **[iOS Status](iOS-Status.md)** | `v2.2.0` Xcode foundation & deferred PR `#25` CoreNFC checklist (`iOS Beta`) |
| **Platforms** | **[Web App](Web-App.md)** | GitHub Pages companion, WASM Argon2id, and Web NFC boundaries |
| **Platforms** | **[Ghost Bridge](Ghost-Bridge.md)** | Authenticated `127.0.0.1:41789` PC/SC & ESP32/PN532 desktop bridge (hardware pending) |
| **Cloud** | **[Supabase Backend](Supabase-Backend.md)** | Undeployed SQL migrations, RLS lockdown, Free-Tier policy (`mock-tested`) |
| **Cloud** | **[Cloud Recovery](Cloud-Recovery.md)** | Turnstile + `76B` HMAC challenge/proof flow (`mock-tested`) |
| **Cloud** | **[Account Deletion](Account-Deletion.md)** | 48-hour grace period & `process-account-deletions` worker (`mock-tested`) |
| **Quality** | **[Testing & CI](Testing-and-CI.md)** | Automated Jest/CodeQL/audit coverage vs. unexecuted hardware tests |
| **Quality** | **[Physical Hardware Validation](Physical-Hardware-Validation.md)** | Verified vs. pending physical NFC/ACR122U/PN532/iOS gates |
| **Quality** | **[Known Limitations](Known-Limitations.md)** | Hardware, recovery, and Supabase Free-Tier boundaries |
| **Project** | **[Roadmap](Roadmap.md)** | `Planned`/`Blocked`/`Proposed` matrix for `v2.2.0` and `v2.3+` |
| **Project** | **[Future Prospects](Future-Prospects.md)** | Exploratory long-term ideas (no committed timelines) |
| **Project** | **[Contributing](Contributing.md)** | PR workflow, branch protection, and verification gates |
| **Project** | **[Security Reporting](Security-Reporting.md)** | Private coordinated disclosure & zero-secrets rules (`72h` SLA) |
| **Project** | **[Release History](Release-History.md)** | Published `v2.0.6` baseline vs. unreleased `v2.2.0` staging state |
| **Support** | **[FAQ](FAQ.md)** | Pointer to root [FAQ.md](../../FAQ.md) |
| **Support** | **[Glossary](Glossary.md)** | Canonical cryptography, NFC, and architecture terms |
| **Support** | **[Troubleshooting](Troubleshooting.md)** | Common NFC, bridge, and recovery diagnostics |

---

## Live Links
- **Web App**: [https://frosty-mug.github.io/Ghost-Tag/](https://frosty-mug.github.io/Ghost-Tag/)
- **Technical Specifications**: [https://frosty-mug.github.io/Ghost-Tag/technical.html](https://frosty-mug.github.io/Ghost-Tag/technical.html)
- **Releases & APK Downloads**: [https://github.com/FROSTY-MUG/Ghost-Tag/releases](https://github.com/FROSTY-MUG/Ghost-Tag/releases)
- **Repository**: [https://github.com/FROSTY-MUG/Ghost-Tag](https://github.com/FROSTY-MUG/Ghost-Tag)
