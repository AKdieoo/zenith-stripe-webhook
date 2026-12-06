# Zenith SaaS - Stripe Checkout Webhook Integration

A secure webhook listener that receives Stripe `checkout.session.completed`
events, verifies the signature, and forwards a structured 7-field JSON
payload to the internal logging endpoint.

- Python 3.10+, **standard library only** (no `pip install` needed)
- No Stripe account needed for local verification

## Project status

| Phase | Content | Status |
|---|---|---|
| 1.1 | Repo structure, config template, setup guide | Done |
| 1.2 | Run logger + webhook, health checks | Done (verified: 501 from stub) |
| 2.1 | `verify_signature()` with unit tests | Done |
| 2.2 | Bounded raw read, JSON parse, HTTP error handling | Done |
| 3.1 | `map_payment()`: filter paid events, 7-field mapping | Done |
| 3.2 | `forward_payment()`: POST to logger, 502/503 on failure, safe startup | Done |
| 4.1 | `tools/run_test_cases.py`: runs the nine cases, records actual results | Done (run it on your laptop) |
| 4.2 | Postman collection, technical summary, completion note, final ZIP | Done |

The handler now verifies signatures and parses JSON. Verified events are now filtered and mapped. A **paid** checkout completion is forwarded to the logging endpoint; if delivery fails the webhook answers 502/503, never a false success.

## Folder layout

```
zenith-stripe-webhook/
  README.md
  .gitignore          (blocks secrets and logs)
  .env.example        (safe template, no real values)
  starter/
    logger.py         internal logging endpoint, port 8001 (as supplied)
    send_fixture.py   signed local event sender (as supplied)
    webhook.py        webhook listener, port 8000 (implemented in later phases)
  tests/
    test_signature.py unit tests for signature verification (30)
    test_mapping.py   unit tests for filtering and field mapping (33)
    test_forwarding.py unit tests for forward_payment (11)
    test_http.py      HTTP-level tests, using the real logger.py (37)
    test_startup.py   startup/config and port-in-use tests (4)
    helpers.py        fake logging endpoint used by the tests
  submission/
    Payment_Log.postman_collection.json  Postman v2.1 collection (POST to the logger, expects 200)
    Technical_Summary.md                 payload mapping, security, setup, nine actual results
    COMPLETION_NOTE.txt                  repo URL and completion status
  tools/
    run_test_cases.py runs the nine supplied cases, writes docs/TEST_RESULTS.md
  fixtures/           supplied test events + checkout_missing_amount.json (case 09)
  docs/supplied/      original task files (contract, test cases, setup)
```

## Setup on Windows (PowerShell)

### 1. Check Python

```powershell
python --version
```

It must show 3.10 or higher. If `python` is not found, try `py --version`
and use `py` instead of `python` everywhere below.

### 2. Go to the project folder

```powershell
cd path\to\zenith-stripe-webhook
```

### 3. Create your local signing secret (once)

This saves a random secret in `.secret` (git-ignored) so all terminals can
use the same value.

```powershell
python -c "import secrets; print(secrets.token_hex(32))" | Set-Content .secret
```

### 4. Environment variables (repeat in EVERY new terminal)

Terminals for the **webhook** and the **sender** need the secret.
The webhook terminal also needs `LOG_ENDPOINT`.

```powershell
cd starter
$env:STRIPE_WEBHOOK_SECRET = (Get-Content ..\.secret).Trim()
$env:LOG_ENDPOINT = "http://127.0.0.1:8001/internal/payment-log"
```

Variables last only for that terminal window.

### 5. Run (three terminals, all inside `starter`)

| Terminal | Command |
|---|---|
| 1 - logger | `python logger.py` |
| 2 - webhook | `python webhook.py` (needs both variables) |
| 3 - sender | `python send_fixture.py ..\fixtures\checkout_completed.json --mode valid` (needs the secret) |

Health checks:

```powershell
curl.exe http://127.0.0.1:8000/health
curl.exe http://127.0.0.1:8001/health
```

Both should return `{"status": "ok"}`.

## Run the unit tests (no servers needed)

From the project root:

```powershell
python -m unittest discover -s tests -v
```

Expected: `Ran 117 tests ... OK`.

## Run the nine test cases (Sub-phase 4.1)

One command, no servers or secrets needed beforehand (the script starts its own
copy of the logger and the webhook on free ports with a one-off secret, so it
never touches your own `received.jsonl` or running servers):

```powershell
python tools\run_test_cases.py
```

It uses the real, unmodified `send_fixture.py`, measures the HTTP status and
the change in the logger's line count for every case (including stopping and
restarting the logger for case 08), and writes the **observed** results to
`docs\TEST_RESULTS.md` and `docs\test_results.json`. Nothing is prefilled, and
PASS/FAIL is computed from what was observed.

## Signature verification (Sub-phase 2.1)

`verify_signature(raw_body, signature_header, secret)` in `starter/webhook.py`:

- Recomputes HMAC-SHA256 over `<timestamp>.<raw bytes>` with the secret from the environment
- Compares in constant time (`hmac.compare_digest`); accepts if any `v1` matches
- Rejects missing, malformed, non-matching and stale/future (more than 300 s) signatures
- Error reasons never contain the secret, body or digests

## Request handling (Sub-phase 2.2)

`POST /webhook` processes a request in this fixed order:

1. Read the **raw** body with a size limit (64 KiB)
2. Verify the signature on the raw bytes
3. Only then parse JSON
4. Filter and map (3.1), then forward (3.2)

| Situation | Status | Response body |
|---|---|---|
| Missing / invalid / stale / malformed signature | 400 | `{"error": "invalid signature"}` |
| Malformed JSON or invalid UTF-8 (valid signature) | 400 | `{"error": "malformed JSON"}` |
| JSON is not an object | 400 | `{"error": "event must be a JSON object"}` |
| Body larger than 64 KiB | 413 | `{"error": "request body too large"}` |
| No Content-Length / chunked encoding | 411 | `{"error": "Content-Length required"}` |
| Invalid or duplicate Content-Length, short body | 400 | generic message |
| Slow client | 408 | `{"error": "request timed out"}` |
| `GET/PUT/PATCH/DELETE /webhook` | 405 | `Allow: POST` header |
| Unknown path | 404 | `{"error": "not found"}` |
| Server secret missing / unexpected error | 500 | generic message, no details |

Every failure reason is generic for the caller; the server log holds only a
short reason code (never the secret, body or digests).

## Event filtering and field mapping (Sub-phase 3.1)

Only `checkout.session.completed` events with `payment_status` = `paid` are
mapped. The payload contains **exactly seven fields** and nothing else:

| Output field | Source in the Stripe event | Rule |
|---|---|---|
| `event_id` | `id` | non-empty string |
| `session_id` | `data.object.id` | non-empty string |
| `amount_total` | `data.object.amount_total` | integer >= 0, minor units, **not divided by 100** |
| `currency` | `data.object.currency` | 3 ASCII letters, lowercased |
| `payment_status` | `data.object.payment_status` | must equal `paid` |
| `customer_email` | `data.object.customer_details.email` | non-empty string |
| `plan` | `data.object.metadata.plan` | non-empty string |

| Event | Result |
|---|---|
| Other event type (e.g. `checkout.session.expired`) | 200 `{"status": "ignored"}`, nothing forwarded |
| `checkout.session.completed`, not `paid` | 200 `{"status": "ignored"}`, nothing forwarded |
| Paid, but a required field is missing/invalid | 400 `{"error": "missing or invalid field: <name>"}`, nothing forwarded |
| Paid and valid | mapped and forwarded; 200 `{"status": "forwarded"}` |

The error message names only the contract field, never the received value.

## Forwarding to the logging endpoint (Sub-phase 3.2)

A paid, valid event is sent as JSON (`Content-Type: application/json`) with
`POST` to `LOG_ENDPOINT`, with a 5-second timeout.

| Logging endpoint result | Webhook answers | Why |
|---|---|---|
| HTTP 200 | 200 `{"status": "forwarded"}` | delivered |
| Not running / refused / timeout / unreachable | **503** `logging endpoint unavailable` | retry later; never a false success |
| Replies with anything other than 200 (400, 500, 201...) or garbage | **502** | upstream problem |
| Redirect (3xx) | **502** | redirects are never followed |
| `LOG_ENDPOINT` missing or not an http(s) URL | 500 `server misconfigured` | our configuration error |

- Internal call: system/environment proxies are ignored
- Failure responses and server logs hold only a short reason code, never the URL, payload or email
- Stripe retries non-2xx deliveries, so a 503 does not lose the event

### Safe startup

`webhook.py` prints a banner (listen address and where it forwards), stops
cleanly on Ctrl+C, and **refuses to start** with a clear message if port 8000
is already in use (so an old copy cannot silently keep answering). It also
exits with a message if `STRIPE_WEBHOOK_SECRET` or `LOG_ENDPOINT` is missing
or `LOG_ENDPOINT` is not an http(s) URL.

## Security rules

- Never commit `.secret`, `.env` or `received.jsonl` (all git-ignored).
- Never use a live Stripe key; this project is local and test-only.
- Secrets come from environment variables only; nothing is hardcoded.
