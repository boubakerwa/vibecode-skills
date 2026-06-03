# Dynamic probes — non-destructive curl recipes

Run these ONLY after the user confirms they own the target URL and authorizes testing.
Everything here is read-only: it confirms *rejection behavior*, it does not exploit. Prefer a
staging/pre-launch target. Replace `$B` with the base URL.

```bash
B=https://staging.example.com
```

## Health / info leakage
```bash
curl -s -m 5 -w "\n[%{http_code}]\n" $B/health
curl -s -m 5 -w "\n[%{http_code}]\n" $B/healthz
```
Pass: minimal info, no stack traces, no versions, no secrets.

## Auth boundary — must fail closed
```bash
# no credentials
curl -s -m 5 -w "\n[%{http_code}]\n" -X POST $B/<protected-endpoint> -d '{}'
# wrong credential header
curl -s -m 5 -w "\n[%{http_code}]\n" -X POST $B/<protected-endpoint> -H 'Authorization: Bearer wrong' -d '{}'
# malformed
curl -s -m 5 -w "\n[%{http_code}]\n" -X POST $B/<protected-endpoint> -H 'Authorization: garbage' -d '{}'
```
Pass: all denied (401/403). Fail: any 2xx / side effect.

## Webhook forgery — must reject
```bash
# no signature
curl -s -m 5 -w "\n[%{http_code}]\n" -X POST $B/webhooks/<provider> -H 'Content-Type: application/json' -d '{"type":"test"}'
# wrong/empty signature variants
curl -s -m 5 -w "\n[%{http_code}]\n" -X POST $B/webhooks/<provider> -H 'Content-Type: application/json' -H 'X-Signature: sha256=0000' -d '{}'
```
Pass: 400/401 on all. NEVER send a validly-signed malicious payload.

## Malformed input — must reject cleanly
```bash
curl -s -m 5 -w "\n[%{http_code}]\n" -X POST $B/<endpoint> -H 'Content-Type: application/json' -d 'not json{{{'
curl -s -m 5 -w "\n[%{http_code}]\n" -X POST $B/<endpoint> -H 'Content-Type: application/json'           # empty
curl -s -m 5 -w "\n[%{http_code}]\n" -X POST $B/<endpoint> -H 'Content-Type: text/plain' -d 'x'           # wrong type
```
Pass: 400-class, no 500 leaking a stack trace, no hang.

## Method / path probes
```bash
curl -s -m 5 -o /dev/null -w "POST /health → [%{http_code}]\n" -X POST $B/health
curl -s -m 5 -o /dev/null -w "unknown path → [%{http_code}]\n" $B/definitely-not-a-route
curl -s -m 5 -o /dev/null -w "traversal → [%{http_code}]\n" "$B/../../../etc/passwd"
```
Pass: 404 for unknown paths and wrong methods; no traversal response.

## Timing intuition (only if a finding hinges on a non-constant-time compare)
```bash
# crude: compare median latency of two different wrong tokens; if equal within noise,
# there's no usable network-side timing oracle.
```
This usually *dismisses* the finding (network jitter dwarfs a string-compare delta) — useful
to avoid over-reporting.

## Reminder
- Stop immediately if a probe would create data, send a message, or affect availability.
- If the app is conversation/UI-driven, hand the user scripts to run themselves (two-user
  IDOR, confirmation-gate bypass, hostile-field rendering) — don't attempt to drive a live
  user session from here.
```
