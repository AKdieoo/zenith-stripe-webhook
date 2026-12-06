import hashlib
import hmac
import http.client
import json
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ---------------------------------------------------------------------------
# Signature verification (Stripe-compatible)
# ---------------------------------------------------------------------------
# Stripe signs "<timestamp>.<raw body>" with HMAC-SHA256 and sends:
#     Stripe-Signature: t=<unix timestamp>,v1=<hex digest>[,v1=<hex digest>...]
# We recompute the digest from the RAW bytes (never re-serialised JSON) using
# the secret from the environment, and compare in constant time.

# Maximum allowed clock difference (seconds) between sender and this server.
SIGNATURE_TOLERANCE_SECONDS = 300


class SignatureError(Exception):
    """Raised when a webhook signature is missing, malformed, stale or wrong.

    The message is a short internal reason code. It never contains the secret,
    the raw body or the expected digest, so it is safe to log.
    """


def parse_signature_header(signature_header):
    """Parse 'Stripe-Signature' into (timestamp:int, [v1 digests]).

    Raises SignatureError for a missing or malformed header. Unknown schemes
    (for example v0) and unknown keys are ignored, as Stripe's libraries do.
    """
    if not signature_header or not isinstance(signature_header, str):
        raise SignatureError("missing signature header")

    timestamps = []
    digests = []
    for part in signature_header.split(","):
        key, sep, value = part.strip().partition("=")
        if not sep:
            raise SignatureError("malformed signature header")
        if key == "t":
            timestamps.append(value)
        elif key == "v1":
            digests.append(value)

    # Exactly one timestamp is required, and at least one v1 digest.
    if len(timestamps) != 1 or not digests:
        raise SignatureError("malformed signature header")

    raw_ts = timestamps[0]
    # Plain ASCII digits only, with a sane length (blocks '-1', '1e5', ' 12').
    if not (raw_ts.isascii() and raw_ts.isdigit() and len(raw_ts) <= 12):
        raise SignatureError("malformed timestamp")

    return int(raw_ts), digests


def verify_signature(raw_body, signature_header, secret, tolerance=SIGNATURE_TOLERANCE_SECONDS, now=None):
    """Verify a Stripe-compatible signature on the raw request bytes.

    Returns None when valid; raises SignatureError otherwise.
    Call this BEFORE parsing the body as JSON.

    raw_body         bytes exactly as received on the wire
    signature_header value of the 'Stripe-Signature' header (or None)
    secret           signing secret from the environment (str)
    tolerance        allowed absolute clock difference in seconds (default 300)
    now              override for the current unix time (used by unit tests)
    """
    if not secret:
        # Server misconfiguration, not a client error: do not report as 400.
        raise ValueError("signing secret is not configured")
    if not isinstance(raw_body, (bytes, bytearray)):
        raise TypeError("raw_body must be bytes")

    timestamp, candidates = parse_signature_header(signature_header)

    # Reject stale or future timestamps (replay protection), |now - t| <= 300.
    current = int(time.time()) if now is None else int(now)
    if abs(current - timestamp) > tolerance:
        raise SignatureError("timestamp outside tolerance")

    signed_payload = str(timestamp).encode("ascii") + b"." + bytes(raw_body)
    expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest().encode("ascii")

    # Accept if ANY supplied v1 matches (Stripe sends several during secret
    # rotation). Every candidate is checked with a constant-time comparison.
    matched = False
    for candidate in candidates:
        try:
            candidate_bytes = candidate.encode("ascii")
        except UnicodeEncodeError:
            continue  # non-ASCII can never match a hex digest
        if hmac.compare_digest(expected, candidate_bytes):
            matched = True
    if not matched:
        raise SignatureError("signature mismatch")


# ---------------------------------------------------------------------------
# Request reading and parsing helpers
# ---------------------------------------------------------------------------

# Upper bound for the request body (64 KiB, same limit as the logger).
MAX_BODY_BYTES = 65536


class RequestError(Exception):
    """A client/server problem that maps directly to an HTTP error response.

    `message` is a short, generic text that is safe to return to the caller.
    """

    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def read_raw_body(headers, rfile, max_bytes=MAX_BODY_BYTES):
    """Read the request body as RAW bytes, enforcing a size limit.

    The body is read exactly as sent, because the signature is computed over
    these bytes (re-serialised JSON would not match).

    411 Content-Length missing (or chunked encoding, which we do not support)
    400 Content-Length invalid/duplicated, or body shorter than declared
    413 body larger than max_bytes (rejected BEFORE reading it)
    408 client too slow to send the body
    """
    if headers.get("Transfer-Encoding"):
        raise RequestError(411, "Content-Length required")

    values = headers.get_all("Content-Length") or []
    if not values:
        raise RequestError(411, "Content-Length required")
    if len(values) > 1:
        raise RequestError(400, "invalid Content-Length")

    declared = values[0].strip()
    if not (declared.isascii() and declared.isdigit() and len(declared) <= 10):
        raise RequestError(400, "invalid Content-Length")

    length = int(declared)
    if length > max_bytes:
        raise RequestError(413, "request body too large")

    try:
        raw = rfile.read(length)
    except TimeoutError:
        raise RequestError(408, "request timed out")
    except OSError:
        raise RequestError(400, "could not read request body")

    if len(raw) != length:
        raise RequestError(400, "incomplete request body")
    return raw


def parse_event(raw_body):
    """Parse VERIFIED raw bytes as JSON and require a JSON object.

    Only call this after verify_signature() has succeeded.
    Raises RequestError(400) for malformed JSON or a non-object payload.
    """
    try:
        event = json.loads(raw_body.decode("utf-8"))
    except (ValueError, RecursionError):
        # ValueError covers invalid JSON and invalid UTF-8; RecursionError
        # covers absurdly deep nesting. The parser's message is not returned.
        raise RequestError(400, "malformed JSON")
    if not isinstance(event, dict):
        raise RequestError(400, "event must be a JSON object")
    return event


# ---------------------------------------------------------------------------
# Event filtering and field mapping (payload contract)
# ---------------------------------------------------------------------------
# Contract: docs/supplied/PAYLOAD_CONTRACT.txt. The forwarded JSON has EXACTLY
# these seven fields, derived from the incoming event:
#
#   event_id        <- event.id
#   session_id      <- event.data.object.id
#   amount_total    <- event.data.object.amount_total        (int, minor units)
#   currency        <- event.data.object.currency            (lowercase, 3 letters)
#   payment_status  <- event.data.object.payment_status      (must be "paid")
#   customer_email  <- event.data.object.customer_details.email
#   plan            <- event.data.object.metadata.plan

HANDLED_EVENT_TYPE = "checkout.session.completed"


class MappingError(Exception):
    """A verified paid checkout event is missing or has an invalid field.

    The message names only OUR contract field (never the received value), so it
    is safe to return to the caller with HTTP 400.
    """


def _get_path(obj, *keys):
    """Safely walk nested dicts; return None if any step is missing/not a dict."""
    for key in keys:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj


def _require_text(value, field):
    """Return `value` if it is a non-empty string (not blank), else raise."""
    if not isinstance(value, str) or not value.strip():
        raise MappingError(f"missing or invalid field: {field}")
    return value


def map_payment(event):
    """Filter a verified event and map it to the 7-field payload.

    Returns
        dict  the payload to forward (paid checkout.session.completed)
        None  the event is acknowledged but NOT forwarded (other event type,
              or a session that is not paid)
    Raises
        MappingError  a paid completion is missing/invalid a required field
                      (the caller answers 400 and forwards nothing)

    The input event is never modified, and only the seven contract fields are
    copied out, so no other data (card data, secrets, whole event) is leaked.
    """
    # Other event types are acknowledged and ignored.
    if event.get("type") != HANDLED_EVENT_TYPE:
        return None

    session = _get_path(event, "data", "object")
    if not isinstance(session, dict):
        raise MappingError("missing or invalid field: data.object")

    # Unpaid (or unknown / missing status) sessions are acknowledged and ignored.
    if session.get("payment_status") != "paid":
        return None

    # --- paid completion: every field below is required ---
    amount = session.get("amount_total")
    # bool is a subclass of int in Python, so exclude it explicitly.
    if type(amount) is not int or amount < 0:
        raise MappingError("missing or invalid field: amount_total")

    currency = session.get("currency")
    if not (isinstance(currency, str) and len(currency) == 3
            and currency.isascii() and currency.isalpha()):
        raise MappingError("missing or invalid field: currency")

    return {
        "event_id": _require_text(event.get("id"), "event_id"),
        "session_id": _require_text(session.get("id"), "session_id"),
        "amount_total": amount,                      # minor units, NOT divided by 100
        "currency": currency.lower(),                # contract: lowercase
        "payment_status": "paid",
        "customer_email": _require_text(
            _get_path(session, "customer_details", "email"), "customer_email"),
        "plan": _require_text(_get_path(session, "metadata", "plan"), "plan"),
    }


# ---------------------------------------------------------------------------
# Forwarding to the internal logging endpoint
# ---------------------------------------------------------------------------

# Seconds to wait for the logging endpoint (connect and each read).
FORWARD_TIMEOUT_SECONDS = 5


class ForwardError(Exception):
    """The payment could NOT be delivered to the logging endpoint.

    status   HTTP status for OUR response (502 or 503, or 500 if misconfigured)
    message  short generic text that is safe to return to the caller
    reason   short internal code for the server log (never the URL or payload)
    """

    def __init__(self, status, message, reason):
        super().__init__(message)
        self.status = status
        self.message = message
        self.reason = reason


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: a redirected POST could land somewhere unintended."""

    def redirect_request(self, *args, **kwargs):
        return None


# ProxyHandler({}) = never use a system/environment proxy for this INTERNAL call.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def forward_payment(payload, url, timeout=None):
    """POST the mapped payload as JSON to the logging endpoint.

    Returns None only when the endpoint answers HTTP 200 (the contract's
    success response). Otherwise raises ForwardError, so a failure is never
    reported to the caller as success:

        503  endpoint unreachable, refused or timed out (try again later)
        502  endpoint answered with anything other than 200, or garbage
        500  LOG_ENDPOINT is missing or not an http(s) URL (our misconfiguration)
    """
    parts = urllib.parse.urlsplit(url or "")
    try:
        parts.port  # reading it raises ValueError for a non-numeric/out-of-range port
        usable = parts.scheme in ("http", "https") and bool(parts.hostname)
    except ValueError:
        usable = False
    if not usable:
        raise ForwardError(500, "server misconfigured", "invalid LOG_ENDPOINT")

    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"}, method="POST")

    try:
        with _OPENER.open(request, timeout=timeout or FORWARD_TIMEOUT_SECONDS) as response:
            status = response.status
            response.read(MAX_BODY_BYTES)  # drain a bounded amount; body is never returned
    except urllib.error.HTTPError as exc:       # endpoint replied 3xx/4xx/5xx
        exc.close()
        raise ForwardError(502, "logging endpoint rejected the request", f"upstream HTTP {exc.code}")
    except http.client.HTTPException as exc:    # malformed reply / dropped connection
        raise ForwardError(502, "invalid response from logging endpoint", type(exc).__name__)
    except ValueError:                          # unusable URL (for example a bad port)
        raise ForwardError(500, "server misconfigured", "invalid LOG_ENDPOINT")
    except OSError as exc:                      # refused, unreachable, timeout, reset
        cause = getattr(exc, "reason", exc)
        raise ForwardError(503, "logging endpoint unavailable", type(cause).__name__)

    if status != 200:
        raise ForwardError(502, "unexpected response from logging endpoint", f"upstream HTTP {status}")


def process_event(event, log_url):
    """Turn a verified event into an HTTP result: (status, response_dict).

    200 ignored    other event type, or session not paid (nothing forwarded)
    400            paid completion with a missing/invalid required field
    200 forwarded  paid completion delivered to the logging endpoint
    502/503/500    raised as ForwardError when delivery failed (see forward_payment)
    """
    try:
        payload = map_payment(event)
    except MappingError as exc:
        return 400, {"error": str(exc)}

    if payload is None:
        return 200, {"status": "ignored"}

    forward_payment(payload, log_url)   # raises ForwardError on any failure
    return 200, {"status": "forwarded"}


# After an early error reply, discard at most this much unread request data,
# for at most this many seconds, before closing (see Handler.linger_close).
LINGER_MAX_BYTES = 1024 * 1024
LINGER_SECONDS = 2


class Handler(BaseHTTPRequestHandler):
    # Seconds a client may stall while connecting/sending (slow-client guard).
    timeout = 10
    # True while the request body may not have been fully read yet.
    body_unread = False

    def handle(self):
        """Serve the connection; a client that resets/aborts it is not an error.

        A reset can happen while the request line is still being read, which is
        outside do_POST, so it is caught here instead of printing a traceback.
        """
        try:
            super().handle()
        except (ConnectionError, TimeoutError):
            self.close_connection = True

    def reply(self, status, data, extra_headers=None):
        """Send a JSON response."""
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if self.close_connection:
            self.send_header("Connection", "close")
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        try:
            self.end_headers()
            self.wfile.write(body)
        except (ConnectionError, TimeoutError):
            # The client disconnected before reading the reply (on Windows this
            # is ConnectionAbortedError). Nothing more can be sent: just stop.
            self.close_connection = True
            self.log_message("client disconnected before the response was sent")

    def linger_close(self):
        """Discard a bounded amount of unread request data before closing.

        If we answer early (for example 413) while the client is still sending,
        closing the socket with unread data makes the OS send a TCP reset, and
        on Windows that reset can destroy the response before the client reads
        it. So: half-close our sending side (the response is delivered), then
        read and throw away what is left, bounded in bytes and in time.
        """
        try:
            self.connection.settimeout(LINGER_SECONDS)
            self.connection.shutdown(socket.SHUT_WR)
            discarded = 0
            while discarded < LINGER_MAX_BYTES:
                chunk = self.connection.recv(65536)
                if not chunk:
                    break
                discarded += len(chunk)
        except OSError:
            pass  # already closed, reset or timed out: nothing left to protect

    def route(self):
        """Request path without any query string."""
        return self.path.split("?", 1)[0]

    def method_not_allowed(self):
        """405 with the Allow header, as REST practice requires."""
        if self.route() == "/webhook":
            self.reply(405, {"error": "method not allowed"}, {"Allow": "POST"})
        elif self.route() == "/health":
            self.reply(405, {"error": "method not allowed"}, {"Allow": "GET"})
        else:
            self.reply(404, {"error": "not found"})

    do_PUT = do_PATCH = do_DELETE = method_not_allowed

    def do_GET(self):
        if self.route() == "/health":
            self.reply(200, {"status": "ok"})
        else:
            self.method_not_allowed()

    def do_POST(self):
        if self.route() != "/webhook":
            return self.method_not_allowed()
        self.body_unread = True
        try:
            # 1. Read bounded RAW bytes.
            raw = read_raw_body(self.headers, self.rfile)
            self.body_unread = False

            # 2. Verify the signature BEFORE any JSON parsing.
            secret = os.environ.get("STRIPE_WEBHOOK_SECRET")
            if not secret:
                raise RequestError(500, "server misconfigured")
            try:
                verify_signature(raw, self.headers.get("Stripe-Signature"), secret)
            except SignatureError as exc:
                # Log only the short reason code; tell the caller nothing more.
                self.log_message("rejected request: %s", exc)
                raise RequestError(400, "invalid signature")

            # 3. Only now parse the (trusted) body.
            event = parse_event(raw)

            # 4. Filter, map and forward to the logging endpoint.
            try:
                status, body = process_event(event, os.environ.get("LOG_ENDPOINT"))
            except ForwardError as exc:
                # Log only the short reason code (no URL, no payload, no email).
                self.log_message("forwarding failed: %s", exc.reason)
                raise RequestError(exc.status, exc.message)
            self.reply(status, body)

        except RequestError as err:
            self.close_connection = True  # do not reuse a connection after an error
            self.reply(err.status, {"error": err.message})
            if self.body_unread:
                self.linger_close()
        except Exception as exc:  # last resort: never leak internals
            self.close_connection = True
            self.log_message("internal error: %s", type(exc).__name__)
            self.reply(500, {"error": "internal error"})
            if self.body_unread:
                self.linger_close()


class WebhookServer(ThreadingHTTPServer):
    # On Windows, SO_REUSEADDR lets a SECOND process bind a port that is already
    # in use, so an old copy could silently keep answering. Disable it there so
    # starting a second copy fails loudly instead.
    allow_reuse_address = os.name != "nt"


def main():
    """Validate configuration, then run the server until Ctrl+C."""
    log_url = os.environ.get("LOG_ENDPOINT")
    if not os.environ.get("STRIPE_WEBHOOK_SECRET") or not log_url:
        raise SystemExit("Set STRIPE_WEBHOOK_SECRET and LOG_ENDPOINT before startup")

    target = urllib.parse.urlsplit(log_url)
    try:
        target.port  # reading it raises ValueError for an invalid port number
        valid_target = target.scheme in ("http", "https") and bool(target.hostname)
    except ValueError:
        valid_target = False
    if not valid_target:
        raise SystemExit("LOG_ENDPOINT must be an http(s) URL, e.g. http://127.0.0.1:8001/internal/payment-log")

    try:
        port = int(os.getenv("WEBHOOK_PORT", "8000"))
        server = WebhookServer(("127.0.0.1", port), Handler)
    except ValueError:
        raise SystemExit("WEBHOOK_PORT must be a number")
    except OSError as exc:
        raise SystemExit(
            f"Cannot listen on 127.0.0.1:{port} ({exc.strerror}). "
            "Is another webhook.py already running? Stop it and try again.")

    # Print host/port/path only (never credentials, never the signing secret).
    shown = f"{target.scheme}://{target.hostname}" + (f":{target.port}" if target.port else "") + target.path
    print(f"Webhook listening on http://127.0.0.1:{port}/webhook", flush=True)
    print(f"Forwarding paid events to {shown}", flush=True)
    print("Press Ctrl+C to stop.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nWebhook stopped.", flush=True)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
