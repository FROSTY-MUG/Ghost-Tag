# Release History & Staging State

> **Honest Release Baseline**: The latest published GitHub Release is **`v2.0.6`**. Version **`v2.2.0`** is currently **unreleased staging software** (`v2.1.0` was superseded without a tag or release; no `v2.1.0` or `v2.2.0` Git tag, GitHub Release, npm package, or live Supabase deployment exists). See [CANONICAL-STATUS.md](../CANONICAL-STATUS.md).

| Version | State | Highlights |
| :--- | :--- | :--- |
| **`v2.2.0`** | **Unreleased Staging (`main`)** | Jest 30 / ESLint 9 toolchain upgrade (`0` npm audit vulnerabilities), self-contained `web/dist/` + Turnstile widget, `check_version_sync.cjs`, and documentation canonicalization. Pending physical Android device, NFC hardware, and live Supabase / Cloudflare Pages gates. |
| **`v2.1.0`** | **Superseded Staging (Never Tagged/Released)** | Two-stage server-salt Turnstile + challenge/proof cloud recovery (`supabase/`), `ghost_vaults` RLS lockdown, Ghost Bridge CodeQL `#75/#76/#78/#79` fixes, UI stub removal, `v1`/`v2` NTAG21x framing accuracy, and canonical brutalist branding sync. |
| **`v2.0.6`** | **Published Release** | ReDoS linear URL sanitization (`sanitizeUrlInput`), CI agent gates, CodeQL remediations. |
| **`v2.0.5` / `v2.0.0`** | **Historical Releases** | Initial `GTAG` v1/v2 distributed Cauchy Reed-Solomon engine and NTAG21x support. |

See [`CHANGELOG.md`](../../CHANGELOG.md) and [`RELEASE-NOTES.md`](../../RELEASE-NOTES.md).
