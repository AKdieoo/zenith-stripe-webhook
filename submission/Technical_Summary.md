# Technical Summary: Stripe Webhook Integration (Zenith SaaS)

## 1. What was built

A local webhook listener (`starter/webhook.py`, port 8000) that receives
Stripe-compatible `checkout.session.completed` events, verifies the signature,
filters for paid sessions, maps exactly seven fields, and forwards the result as
JSON to the internal logging endpoint (`starter/logger.py`, port 8001,
`POST /internal/payment-log`).

- Python 3.10+, standard library only (no installs, no Stripe account needed)
- `logger.py`, `send_fixture.py` and the fixtures are used exactly as supplied
- Configuration only through environment variables: `STRIPE_WEBHOOK_SECRET`, `LOG_ENDPOINT`

## 2. Request flow

`POST /webhook` is processed in this fixed order:

1. Read the **raw** body bytes (limit 64 KiB)
2. Verify the signature on the raw bytes (before any JSON parsing)
3. Parse JSON
4. Filter and map to the seven fields
5. POST to `LOG_ENDPOINT` (5 second timeout) and report the real outcome

## 3. Payload mapping

| Forwarded field | Source in the Stripe event | Rule | Example (fixture) |
|---|---|---|---|
| `event_id` | `id` | non-empty string | `evt_zenith_001` |
| `session_id` | `data.object.id` | non-empty string | `cs_test_zenith_001` |
| `amount_total` | `data.object.amount_total` | integer, minor units, **not divided by 100** | `4900` |
| `currency` | `data.object.currency` | 3 ASCII letters, lowercased | `usd` |
| `payment_status` | `data.object.payment_status` | must equal `paid` | `paid` |
| `customer_email` | `data.object.customer_details.email` | non-empty string | `billing@example.com` |
| `plan` | `data.object.metadata.plan` | non-empty string | `starter_monthly` |

Nothing else from the event is copied (no card data, no secrets, no whole event).

| Incoming event | Webhook response | Forwarded? |
|---|---|---|
| `checkout.session.completed`, `paid`, all fields present | 200 `{"status": "forwarded"}` | yes |
| Other event type | 200 `{"status": "ignored"}` | no |
| `checkout.session.completed`, not paid | 200 `{"status": "ignored"}` | no |
| Paid but a required field missing/invalid | 400 `{"error": "missing or invalid field: <name>"}` | no |

## 4. Error handling

| Situation | Status |
|---|---|
| Missing, invalid, malformed or stale signature | 400 `invalid signature` |
| Malformed JSON or non-object JSON (valid signature) | 400 |
| Body larger than 64 KiB | 413 |
| Missing Content-Length / chunked body | 411 |
| Slow client | 408 |
| Wrong method on `/webhook` | 405 with `Allow: POST` |
| Unknown path | 404 |
| Logging endpoint stopped, refused or timed out | 503 `logging endpoint unavailable` |
| Logging endpoint answers anything other than 200, or a redirect | 502 |
| Server misconfigured / unexpected fault | 500, generic message |

A failed delivery is never reported as success.

## 5. Security

- **Signature:** HMAC-SHA256 over `<timestamp>.<raw body>` with the secret from the
  environment, compared in constant time (`hmac.compare_digest`)
- **Header rules:** header must contain exactly one `t` and at least one `v1`;
  accepts the request if **any** `v1` matches; unknown schemes are ignored
- **Replay protection:** absolute clock difference must be 300 seconds or less
- **Order:** signature verified on raw bytes **before** JSON parsing, so a bad
  signature always wins over bad JSON
- **No hardcoded secrets:** the secret comes from `STRIPE_WEBHOOK_SECRET`; the local
  `.secret` file, `.env` and `received.jsonl` are git-ignored
- **No leakage:** responses and server logs contain only short generic reasons, never
  the secret, raw body, digests, endpoint URL or customer email
- **Internal call hardening:** redirects are never followed and system proxies are
  ignored for the call to the logger
- **Windows port safety:** `webhook.py` refuses to start if port 8000 is already in
  use, so a stale copy cannot silently keep answering

## 6. Setup and run (Windows PowerShell)

```powershell
cd path\to\zenith-stripe-webhook
python -c "import secrets; print(secrets.token_hex(32))" | Set-Content .secret

# Terminal 1 (logger)
cd starter
python logger.py

# Terminal 2 (webhook)
cd starter
$env:STRIPE_WEBHOOK_SECRET = (Get-Content ..\.secret).Trim()
$env:LOG_ENDPOINT = "http://127.0.0.1:8001/internal/payment-log"
python webhook.py

# Terminal 3 (sender)
cd starter
$env:STRIPE_WEBHOOK_SECRET = (Get-Content ..\.secret).Trim()
python send_fixture.py ..\fixtures\checkout_completed.json --mode valid
```

Automated checks:

```powershell
python -m unittest discover -s tests      # 117 unit/HTTP tests
python tools\run_test_cases.py            # the nine supplied cases, real processes
```

## 7. The nine test cases: actual observed results

Observed on Windows (Python 3.13.3) on 06 Dec 2026 with
`python tools\run_test_cases.py`, using the real `logger.py`, `webhook.py` and
`send_fixture.py`. The full machine-generated record is in `docs/TEST_RESULTS.md`.

| Case | Input | Expected | Observed status | New log lines | Result |
|---|---|---|---|---|---|
| 01 | paid fixture, valid signature | 200, one line, seven fields | 200 `{"status": "forwarded"}` | 1 (matches all seven fields) | PASS |
| 02 | paid fixture, invalid signature | 400, none | 400 `{"error": "invalid signature"}` | 0 | PASS |
| 03 | paid fixture, stale signature | 400, none | 400 `{"error": "invalid signature"}` | 0 | PASS |
| 04 | paid fixture, missing signature | 400, none | 400 `{"error": "invalid signature"}` | 0 | PASS |
| 05 | malformed.json, valid signature | 400, none | 400 `{"error": "malformed JSON"}` | 0 | PASS |
| 06 | ignored_event.json, valid signature | 200, none | 200 `{"status": "ignored"}` | 0 | PASS |
| 07 | checkout_unpaid.json, valid signature | 200, none | 200 `{"status": "ignored"}` | 0 | PASS |
| 08 | logger stopped, paid fixture | 502 or 503, no false success | 503 `{"error": "logging endpoint unavailable"}` | 0 | PASS |
| 09 | paid fixture without `amount_total` | 400, none | 400 `{"error": "missing or invalid field: amount_total"}` | 0 | PASS |

Result: 9 of 9 cases matched the expected outcome. No unresolved failures.

The unit and HTTP test suite (117 tests) also passed on the same Windows machine.
It found one real Windows-only problem during development (a TCP reset destroying the
413 reply after an oversized body), which was fixed in `webhook.py` and covered by new tests.

## 8. Postman confirmation of the logging endpoint

Collection: `Payment_Log.postman_collection.json` (Postman v2.1). It sends the
seven-field payload to `POST http://127.0.0.1:8001/internal/payment-log` and has two
tests: status is 200, and the response contains `"accepted": true`.

Observed POST status in Postman: **200 OK** (13 ms; response `{"accepted": true, "event_id": "evt_zenith_001"}`; 2 of 2 Postman tests passed)
