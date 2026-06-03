# Database & infrastructure exposure — provider guide

This is usually the highest-severity issue and it lives in the provider dashboard, not the
code. You (the agent) generally cannot verify it directly — guide the user and have them
report back. Identify the provider from dependencies/config first.

## Why this matters
Backend-as-a-service platforms expose an auto-generated API over the database, authenticated
by a key that is meant to be public (it ships in the frontend). Per-row access rules ("Row
Level Security", RLS) are the *only* thing protecting the data. RLS off + public API on =
anyone with the public key reads/writes every row. No exploit needed — it's a `GET`.

## Supabase
- **Data API toggle:** Project Settings → API → "Data API". If the backend connects via the
  Postgres connection string directly (it does, if it uses `pg`/Prisma/Drizzle with a
  `postgresql://...` URL), the Data API can often be **disabled** entirely. Off = safest.
- **RLS:** Table Editor shows an `UNRESTRICTED` badge on tables without RLS. Enable on EVERY
  table: `ALTER TABLE <t> ENABLE ROW LEVEL SECURITY;` with no permissive policies = deny by
  default for the API. The owner-role backend connection bypasses RLS, so this is safe for the
  app. A dynamic loop over `pg_tables WHERE schemaname='public'` catches tables not in the repo.
- **Keys:** `publishable`/`anon` = public, RLS-gated. `secret`/`service_role` = bypasses RLS,
  server-only. Rotate/disable anything leaked. The account-level **Personal Access Token**
  (`sbp_...`) is the highest-value secret — revoke at Account → Access Tokens if exposed.

## Firebase / Firestore
- **Security Rules** are the equivalent of RLS. Default-deny (`allow read, write: if false;`)
  and open up explicitly per collection with `request.auth` checks. A wide-open
  `allow read, write: if true;` is the classic disaster.
- The Firebase web config (apiKey etc.) is *expected* to be public — security is the Rules,
  not the config. Test rules in the Rules Playground / emulator.

## Generic (self-hosted Postgres/MySQL/Mongo)
- The database port should **not** be reachable from the public internet — only from the app.
  Check firewall/security-group rules: bind to localhost or a private network, not `0.0.0.0`.
- No default/weak DB credentials. Connection strings out of the client bundle and out of git.
- Mongo specifically: ensure auth is enabled (historically defaulted off → mass breaches).

## Tokens & rotation (all providers)
- Distinguish **account-wide** tokens (administer everything) from **project-scoped** ones.
- Rotate any secret that may have leaked: commits, logs, screenshots, chat transcripts, and
  the machine's process list — CLI args like `--token sbp_...` are visible to any local `ps`.

## Origin reachability
If a CDN/edge (Cloudflare etc.) fronts the app for DDoS protection, confirm the origin isn't
*also* directly reachable on a public IP/hostname, which would let an attacker bypass the edge.

## How to report
Everything here becomes a **human-only checklist item** — you can't see their dashboard, so
never mark it "fixed." Phrase as: "Check X; if Y, do Z," and let the user confirm.
