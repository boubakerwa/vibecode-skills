---
name: security-audit
description: >-
  Run a practical security audit of the user's OWN application — static code review,
  safe read-only dynamic probes, database-exposure checks, and a filled-in
  SECURITY-CHECKLIST.md. Use this whenever the user asks to "audit my app", "is my app
  secure", "security review", "check for vulnerabilities", "pentest my app", "someone
  said they found a vuln", "did I leave my database open", "check my RLS / row level
  security", "is my Supabase/Firebase exposed", "test my webhooks", or otherwise wants
  to know whether a fast-built / "vibe-coded" app is safe to ship. Especially useful for
  solo founders who didn't hand-write the code and won't read it line by line — this
  skill makes the agent do the audit and hands back a checklist of the human-only steps.
  Trigger even when the user doesn't say the word "security" but is clearly worried about
  exposure, leaked keys, an open database, or a stranger claiming to have found a bug.
---

# Security audit for a vibe-coded app

## What this is and what it is NOT

This skill runs a *practical* security audit of an app **the user owns**. It is designed
for people who built fast (often with an AI agent) and never reviewed the result — they
won't read their own code, so the agent does the work and hands back plain-language
findings plus a checklist of the things only a human can do (dashboard settings, key
rotation).

The single most important framing, repeated to the user at the end: **a passing audit is
NOT a guarantee of security.** It means "no known issues on the paths we checked." Absence
of evidence is not evidence of absence. Never tell the user they are "secure" or "safe" —
say what was checked and what held up. Overclaiming here is the exact false confidence the
whole exercise exists to fight.

## Hard rules (these protect the user — do not bend them)

- **Only test systems the user owns.** Before ANY dynamic test that sends network traffic,
  get explicit confirmation that the target URL belongs to the user. If there's any doubt,
  do not test it.
- **Read-only / non-destructive only.** Never send requests that delete or modify data,
  send real emails/SMS, create charges, or could take the service down. No load testing,
  no flooding, no actual injection payloads against a live datastore. Probes confirm
  *behavior* (does it reject a forged request?), they do not exploit.
- **Static review is always safe** — reading code never touches production. Start there.
- **Don't exfiltrate or paste secrets.** If the audit surfaces a real key/token, refer to
  it by name and location, never reprint its value. Recommend rotation.

## The audit has four parts. Run them in order.

1. **Static code review** (always; safe)
2. **Database / infrastructure exposure** (guided — mostly human-driven)
3. **Dynamic probes** (optional; only with ownership confirmation; read-only)
4. **Produce the filled-in checklist + honest verdict**

Adapt depth to the app. A tiny static site needs less than a backend with auth, webhooks,
a database, and payment integration. Tell the user what you're skipping and why.

---

## Part 1 — Static code review (by attack surface, with an adversarial second pass)

Don't do one giant "find all bugs" pass — it over-reports and buries the real issues.
Review **one category at a time**, then take a second pass that actively tries to *disprove*
each finding. Most plausible-looking findings don't survive a genuine refutation attempt;
that pass is what separates signal from noise.

Explore the codebase first (entry points, routes, DB access layer, auth, any webhook
handlers, templating, file handling). Then work through these categories. For each real
finding give: **file:line, the untrusted input source, the sink, how an attacker triggers
it, severity, and the fix.**

### Categories

- **Injection** — user/external input concatenated into SQL, shell commands, or file paths
  instead of parameterized/safe APIs. Trace every query builder. String-built SQL with
  interpolated values is the red flag.
- **Broken authorization (IDOR)** — *the most common serious bug in shipped apps.* Any
  handler that loads or mutates a record by an ID from the request without checking the
  record belongs to the authenticated user. Authentication ≠ authorization: being logged
  in doesn't mean you may touch record #1234. Check every lookup-by-id / lookup-by-reference
  for user-scoping.
- **Auth bypass / fail-open** — any auth or signature check wrapped in
  `if (secretIsConfigured) { ...verify... }` so that a *missing* secret silently *allows*
  everything. Security must fail **closed** (deny) when config is absent, not open. This is
  subtle and high-impact — call it out specifically.
- **Secrets exposure** — keys/tokens/passwords hardcoded, logged in plaintext, or shipped to
  the browser/client bundle. Anything the client can read is public.
- **Output injection (XSS / template / PDF / email)** — user-supplied text rendered into
  HTML, a PDF, or an email without escaping. Check templating engines (raw/triple-brace
  output, `SafeString`, `dangerouslySetInnerHTML`), PDF generation, and email bodies/headers
  (newline injection → header smuggling).
- **Webhook signature verification** — inbound webhooks (Stripe, Meta/WhatsApp, GitHub, etc.)
  must verify the cryptographic signature, in constant time, before acting. Check for missing
  verification, non-constant-time compares on secrets, and fail-open-when-unconfigured.
- **SSRF / outbound requests** — any outbound HTTP where the *host or protocol* is built from
  untrusted input (path-only is low risk).

### The adversarial pass

After listing candidate findings, go through each and argue the *opposite*: is the input
actually attacker-controllable? Is the query actually parameterized? Is the field actually
escaped downstream? Is there an auth check earlier in the path you missed? Drop or downgrade
anything that doesn't survive. Report only what holds up, with confidence. See
`references/attack-surfaces.md` for what each category looks like in real code and common
false positives.

---

## Part 2 — Database & infrastructure exposure (the one people get most wrong)

This is often the highest-severity issue and it usually **isn't in the code** — it's a
provider setting. A wide-open database needs no exploit: the attacker just reads the data.

Many backend-as-a-service platforms (Supabase, Firebase, etc.) auto-generate a **public API
over the database**, reachable with a key that is *designed to be public* (it ships in the
frontend). The only thing protecting the data is per-row access rules (Row Level Security).
If those are off, that public key reads/writes every row.

You usually **cannot** verify this from the code alone — guide the user through it. Determine
their provider (from deps/config), then walk them through, and have them report back:

- **Is a public data API exposed, and is it even needed?** If the backend connects to the DB
  directly (its own connection string), the public API may be safe to disable entirely. Off
  is the safest setting.
- **Is Row Level Security enabled on EVERY table?** Not most — every. New tables often default
  to unprotected. The desired state is deny-by-default: a table with no policies should deny.
- **What does the public/anon/publishable key grant?** Assume an attacker has it. Its safety
  must rest entirely on RLS, not on the key being secret.
- **Token blast radius & rotation.** Distinguish account-wide tokens from project-scoped ones.
  Recommend rotating anything that may have leaked — including in screenshots, logs, chat
  transcripts, or the machine's process list (CLI args are visible to `ps`).
- **Origin reachability.** If a CDN/edge fronts the app for DDoS protection, confirm the origin
  server isn't *also* directly reachable, bypassing it.

See `references/db-exposure.md` for provider-specific dashboard steps (Supabase, Firebase, and
the generic case). Report findings as checklist items the user must action — never claim it's
fixed, since you can't see their dashboard.

---

## Part 3 — Dynamic probes (optional, read-only, owner-confirmed)

Static review says what the code *should* do; probes confirm what the running app *actually*
does. **Gate this behind ownership.** Ask plainly: *"What's the URL, and do you confirm you
own it and authorize testing?"* If they can't confirm ownership, skip this part.

Prefer a **staging / pre-launch** target. Warn explicitly: dynamic tests send real traffic;
against production with live users they can create junk data, real emails, or downtime. Keep
everything **non-destructive** — confirm rejection behavior, never exploit.

Probes worth running (use `curl`; report status + whether behavior is correct):

- **Health/status endpoints** — reachable? leak anything sensitive (versions, stack traces,
  DB status beyond a boolean)?
- **Auth boundary** — send requests with **no**, **wrong**, and **malformed** credentials;
  confirm each is *denied* (fails closed). Explicitly probe the "what if the secret is unset"
  intuition by checking the documented behavior, not by unsetting prod config.
- **Webhook forgery** — POST a webhook with no signature and a wrong signature; confirm both
  are rejected (401/400). Do not send a validly-signed malicious payload.
- **Malformed input** — broken JSON, empty body, wrong content-type, deeply nested JSON;
  confirm clean rejections (no crash, no 500 leaking a stack trace).
- **Method/path probes** — wrong HTTP verbs, unknown paths, traversal-looking paths; confirm
  no unintended routes respond.
- **Timing intuition** — if a finding hinges on a non-constant-time compare, you can *measure*
  it (a few dozen samples) to show it's buried in network jitter rather than asserting it
  theoretically.

See `references/dynamic-probes.md` for ready-to-run, non-destructive `curl` recipes.

If the app is conversation-driven (a chat bot) or otherwise not reachable by HTTP, the deepest
checks (IDOR across two users, confirmation-gate bypass, prompt-injection → unsafe action,
end-to-end PDF/email injection) require the **user** to drive a real session. Hand them exact
step-by-step scripts to run and report back, rather than attempting it yourself.

---

## Part 4 — Produce the checklist and an honest verdict

Fill in `assets/SECURITY-CHECKLIST.md` for this app: tick what passed, flag what failed with
the fix, and clearly mark the **human-only** items (dashboard settings, key rotation, manual
conversation tests) as TODO for the user. Save it to the user's repo root as
`SECURITY-CHECKLIST.md`.

Then give the honest verdict, in this spirit:

> Here's what was checked and how it held up. This is **not** a guarantee you're secure — it
> means no known issues on the paths examined. Untested surfaces remain (list them). Security
> is a posture, not a finish line: fail closed everywhere, keep the blast radius small, rotate
> leaked secrets, and re-run this whenever something changes.

Never end with "your app is secure." End with what you checked, what's still open, and the
human-only TODOs.

## Output structure

Use this shape for the final report:

```
# Security Audit — <app name>

## Summary
<one paragraph: what was audited, headline findings>

## Findings
### [SEVERITY] <title> — `file:line` (or "infrastructure")
- What / How it's exploited / Fix / Confidence

## Human-only TODOs (I can't do these for you)
- [ ] <dashboard / key-rotation / manual-test items>

## What was NOT tested
<honest list of untested surfaces and methods>

## Verdict
<the "not a guarantee" framing above>
```
