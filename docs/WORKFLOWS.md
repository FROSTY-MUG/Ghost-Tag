# Ghost-Tag Engineering & Operations Workflows (`docs/WORKFLOWS.md`)

> **Canonical Status**: Always verify current test/version state against [`docs/CANONICAL-STATUS.md`](CANONICAL-STATUS.md) and [`AGENT.md`](../AGENT.md).

---

## 1. Development & Branch Naming Workflow
- Never commit directly to `main`. Create a topic branch from `origin/main`:
  - `feat/<scope>` — new features
  - `fix/<scope>` — bug or security fixes
  - `docs/<scope>` — documentation & canonicalization
  - `chore/<scope>` — toolchain, CI, or dependency maintenance

## 2. Commit Conventions
- Use Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`, `security:`, `ci:`).
- Never amend or rewrite pushed history.

## 3. Pull Request Workflow
1. Rebase onto latest `origin/main` before opening a PR (`git rebase origin/main`).
2. Run the full local testing workflow before pushing.
3. Ensure all 4 required checks pass: `Analyze Code (javascript-typescript)`, `TypeCheck & Automated Test Suite`, `Autonomous Quality Assurance Agent`, `Autonomous Security Auditor Agent`.
4. Obtain at least 1 approving review and resolve all review conversations; never use `--admin` or bypass branch protection.

## 4. Testing Workflow
```bash
npm ci
npm run typecheck
npm run lint
npm test -- --ci --maxWorkers=2
node desktop/test/bridge.test.js
npx jest desktop/test/pn532_serial.test.js
npm --prefix web run build
python scripts/security_audit_agent.py
python scripts/quality_audit_agent.py
node tests/scan-unused.cjs
npm audit --audit-level=moderate
npm --prefix web audit --audit-level=moderate
```

## 5. Debugging Workflow
- **TypeScript / Jest**: Run `npx jest <test-file> --no-color` for isolated failures.
- **Android**: Use `adb -s <SERIAL> logcat -c` then `adb -s <SERIAL> logcat -v time -s AndroidRuntime:E ReactNative:V ReactNativeJS:V GhostTag:V DEBUG:F`.
- **Web**: Inspect `web/dist/` build output and browser DevTools console/network tabs.

## 6. Release Workflow
1. Confirm all Release Gate items in [`docs/CANONICAL-STATUS.md`](CANONICAL-STATUS.md#6-release-gate-checklist-v220) are complete.
2. Verify `node scripts/check_version_sync.cjs` passes across all 5 version manifests.
3. Only after explicit maintainer authorization, create signed tag `v<version>` to trigger `.github/workflows/release.yml`.

## 7. Deployment Workflow
- **Web (Cloudflare Pages)**: Build root `web`, command `npm run build`, output `dist`, branch `main` (with public `VITE_*` env vars).
- **Backend (Supabase)**: Trigger `.github/workflows/supabase-deploy.yml` (`confirm_deploy=DEPLOY`) only after secrets are configured and authorized.

## 8. Documentation Update Workflow
1. Update [`docs/CANONICAL-STATUS.md`](CANONICAL-STATUS.md) first.
2. Update `PROJECT-STATUS.md`, `README.md`, `RELEASE-NOTES.md`, `CHANGELOG.md`, and any referencing docs (including `docs/wiki/*.md`) in the same PR.
3. After PR merge to `main`, regenerate and preview the GitHub Wiki from canonical `docs/wiki/` using:
   ```bash
   node scripts/sync_wiki.cjs --target <wiki-checkout-dir> --dry-run
   node scripts/sync_wiki.cjs --target <wiki-checkout-dir> --push
   ```
   (`scripts/sync_wiki.cjs` preserves `_Sidebar.md` and `Ghost‐Tag-Wiki.md` on the live wiki.)

## 9. Hotfix & Rollback Workflow
- **Hotfix**: Branch `fix/<issue>` from `main`, apply minimal fix + regression test, pass all 4 CI checks, merge via PR.
- **Rollback**: Revert the offending merge commit via a new PR (`git revert -m 1 <merge-sha>`); never force-push `main`. For Cloudflare Pages, roll back to the previous verified deployment in the Cloudflare Dashboard.

## 10. Secret Handling Workflow
- **Never** commit or paste secrets in chat or PRs.
- Store secrets exclusively in local `web/.env.local` (gitignored), GitHub Encrypted Secrets, Supabase Edge Function Secrets, or a password manager.
