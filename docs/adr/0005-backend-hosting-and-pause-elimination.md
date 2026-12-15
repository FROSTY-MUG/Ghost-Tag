# ADR-0005: Backend Hosting and Elimination of Manual Supabase Restarts

- **Status**: Accepted (`v2.2.0` Planning)
- **Date**: `2026-12-15`
- **Deciders**: Ghost-Tag Maintainers

---

## 1. Context

Ghost-Tag is local-first for all NFC vault operations, with opt-in zero-knowledge cloud recovery powered by:
- PostgreSQL schema & Row-Level Security (RLS) (`supabase/migrations/20261115`–`20261126`)
- Supabase Auth (anonymous/phrase-bound sessions)
- 8 Deno Edge Functions (`supabase/functions/*`) using `check_rate_limit`, `consume_recovery_challenge`, and `turnstile_consumed_tokens`

On the **Supabase Free plan**, projects pause automatically after **7 days of inactivity** and require manual restoration from the Supabase Dashboard before cloud recovery or metadata sync requests succeed. In addition, automated daily database backups and Point-in-Time Recovery (PITR) are unavailable on the Free plan.

---

## 2. Options Considered

### Option A: Supabase Pro (Recommended & Selected)
- **Architecture impact**: Zero code, SQL, RLS, Auth, or Edge Function changes. Keeps PostgreSQL 15, `user_accounts`, `vault_metadata`, `recovery_challenges`, `turnstile_consumed_tokens`, `audit_events`, and all 8 Deno Edge Functions intact.
- **Pause behavior**: Eliminates the 7-day inactivity pause completely.
- **Additional benefits**: Includes automated daily backups and optional PITR add-on.
- **Tradeoff**: Requires a paid Supabase Pro subscription (\$25/month per project at standard pricing).

### Option B: Neon Postgres
- **Architecture impact**: Compatible with PostgreSQL and RLS policies (`supabase/migrations/*.sql`), and scales to zero with automatic wake-up on connection (no manual restart).
- **Breaking changes**: Neon provides Postgres only — it does **not** include Supabase Auth (`auth.users`, `auth.uid()`) or the Supabase Deno Edge Function runtime (`supabase/functions/*`). Adopting Neon requires replacing Supabase Auth and rewriting/rehosting all 8 Edge Functions on another runtime.
- **Tradeoff**: High engineering & security re-verification cost for `v2.2.0` with zero functional gain over Supabase Pro.

### Option C: Cloudflare D1 with Cloudflare Workers (Rejected)
- **Architecture impact**: D1 uses SQLite semantics rather than PostgreSQL (`BYTEA`, `TIMESTAMPTZ`, `pgcrypto`, `pg_advisory_xact_lock`, JSONB recursive triggers, and Postgres RLS do not exist in D1).
- **Breaking changes**: Requires rewriting all 4 SQL migrations to SQLite, replacing database-enforced RLS with application-level authorization, replacing Supabase Auth, and rewriting all 8 Edge Functions as Cloudflare Workers.
- **Tradeoff**: Unacceptable rewrite scope and regression risk on security-critical RLS/rate-limit/anti-enumeration guarantees.

---

## 3. Decision

1. **Adopt Supabase Pro** for `v2.2.0` production hosting to eliminate the 7-day inactivity pause with zero rewrite risk.
2. **Revisit Neon Postgres** only if future billing or pause-behavior constraints require migrating off Supabase (documented as a future option in `docs/DECISIONS.md`, not an active work item).
3. **Reject Cloudflare D1 + Workers** for `v2.2.0`.
4. **No code changes** are made for this decision in Phase 1; existing staged Supabase migrations and Edge Functions remain unchanged, and the current Supabase project (`jifpzkngvchawqirqnsm`) is retained.
