# Attack surfaces — what each category looks like in real code

Use this when running Part 1. For each category: the pattern to grep for, what makes it a
real finding, and the common false positives to refute in the adversarial pass.

## Injection (SQL / shell / path)
**Look for:** string concatenation or template literals inside `query(...)`, `execute(...)`,
`exec`, `spawn`, `child_process`, `fs` calls, `path.join` with request-derived values.
**Real when:** an untrusted value reaches the sink without parameterization/escaping.
**False positives:** parameterized queries (`$1`, `?`, `.bind(...)`) — safe even if the SQL is
a template literal. Values from env/CLI/config are trusted. ORM calls are usually safe.

## Broken authorization (IDOR) — highest yield
**Look for:** handlers that take an `id`/reference from params/body and immediately
`SELECT/UPDATE/DELETE ... WHERE id = $1` **without** also constraining `user_id`/owner.
**Real when:** changing the id to another user's record returns or mutates it.
**False positives:** the query also filters by the authenticated user; the id is a random
UUID *and* ownership is still checked server-side (UUID-unguessability alone is not
authorization, but it lowers practical risk); the route is admin-only with a real check.

## Auth bypass / fail-open
**Look for:** `if (env.SOME_SECRET) { verify... }` with no `else` that denies; signature checks
that are skipped when the secret is empty; middleware that `return next()` when a token is
absent.
**Real when:** with the secret unset, the endpoint processes the request anyway.
**Fix pattern:** invert it — if the secret is missing, return 503/deny; only proceed when
present AND valid.

## Secrets exposure
**Look for:** literal keys/tokens in source, `console.log` of auth headers/tokens, secrets in
client-side bundles (anything under a frontend/`public` build), tokens passed as CLI args.
**Real when:** a non-public secret is readable by the client or committed.
**Not a finding (per common review scope):** logging URLs or non-PII; a *publishable*/anon key
in the frontend IS expected — its risk is the RLS question (Part 2), not the exposure itself.

## Output injection (XSS / template / PDF / email)
**Look for:** `dangerouslySetInnerHTML`, raw/triple-brace template output (`{{{ }}}`),
`Handlebars.SafeString`, building HTML by concatenation, user fields in PDF templates, user
input in email subject/body, newlines in email headers (`To`/`Bcc` smuggling).
**Real when:** attacker-controlled text reaches the output unescaped.
**False positives:** frameworks that auto-escape (React/JSX text nodes, Angular bindings) —
safe unless using the unsafe escape hatches above. Server-side templating with auto-escape on.

## Webhook signature verification
**Look for:** webhook handlers that parse the body and act before verifying a signature;
`==`/`===` comparisons on signature/secret instead of a constant-time compare; verification
gated on a secret being configured (fail-open).
**Real when:** a forged request without a valid signature is processed.
**Good pattern:** verify raw body against the provider secret with a timing-safe compare,
reject on mismatch, and 503 when the secret is unconfigured.

## SSRF / outbound requests
**Look for:** `fetch`/`axios`/`http` where the URL **host or protocol** comes from user input.
**Real when:** the attacker controls host/scheme (can hit internal services / metadata).
**Not in scope (low value):** the attacker only controls a path segment on a fixed host.
