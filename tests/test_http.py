"""HTTP-level tests for the webhook handler (Sub-phase 2.2).

Starts the real Handler on a random local port and sends real requests.
Run from the project root:   python -m unittest discover -s tests -v
Standard library only; the logger does not need to be running.
"""
import hashlib
import hmac
import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "starter"))
import logger  # noqa: E402  (the supplied, unmodified logging endpoint)
import webhook  # noqa: E402
from helpers import FakeUpstream, free_port  # noqa: E402

SECRET = "http_test_secret_not_real"
FIXTURES = ROOT / "fixtures"


def sign(body, ts=None, secret=SECRET):
    ts = int(time.time()) if ts is None else ts
    mac = hmac.new(secret.encode(), str(ts).encode() + b"." + body, hashlib.sha256).hexdigest()
    return f"t={ts},v1={mac}"


class WebhookHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._old_secret = os.environ.get("STRIPE_WEBHOOK_SECRET")
        cls._old_endpoint = os.environ.get("LOG_ENDPOINT")
        os.environ["STRIPE_WEBHOOK_SECRET"] = SECRET
        # Keep test output quiet.
        webhook.Handler.log_message = lambda *a, **k: None
        logger.Handler.log_message = lambda *a, **k: None
        # Start the REAL logger.py (unmodified) writing to a temporary file.
        cls.tmpdir = tempfile.TemporaryDirectory()
        logger.LOG = Path(cls.tmpdir.name) / "received.jsonl"
        cls.logger_server = ThreadingHTTPServer(("127.0.0.1", 0), logger.Handler)
        cls.logger_url = f"http://127.0.0.1:{cls.logger_server.server_address[1]}/internal/payment-log"
        threading.Thread(target=cls.logger_server.serve_forever, daemon=True).start()
        os.environ["LOG_ENDPOINT"] = cls.logger_url
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), webhook.Handler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.logger_server.shutdown()
        cls.logger_server.server_close()
        cls.tmpdir.cleanup()
        for name, old in (("STRIPE_WEBHOOK_SECRET", cls._old_secret), ("LOG_ENDPOINT", cls._old_endpoint)):
            if old is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = old

    # -- helpers ----------------------------------------------------------
    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        return resp.status, json.loads(raw), resp

    def post(self, body, signature="valid"):
        headers = {"Content-Type": "application/json"}
        if signature == "valid":
            headers["Stripe-Signature"] = sign(body)
        elif signature is not None:
            headers["Stripe-Signature"] = signature
        return self.request("POST", "/webhook", body, headers)

    def raw_socket(self, data):
        """Send raw bytes, return the status code of the response."""
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(data)
            s.shutdown(socket.SHUT_WR)
            reply = b""
            while chunk := s.recv(4096):
                reply += chunk
        return int(reply.split(b" ", 2)[1]), reply

    def fixture(self, name):
        return (FIXTURES / name).read_bytes()

    def log_lines(self):
        """Lines currently in the logger's received.jsonl."""
        if not logger.LOG.exists():
            return []
        return logger.LOG.read_text(encoding="utf-8").splitlines()

    # -- signature failures (test cases 02, 03, 04) -------------------------
    def test_02_invalid_signature_400(self):
        body = self.fixture("checkout_completed.json")
        status, data, _ = self.post(body, f"t={int(time.time())},v1={'0' * 64}")
        self.assertEqual((status, data), (400, {"error": "invalid signature"}))

    def test_03_stale_signature_400(self):
        body = self.fixture("checkout_completed.json")
        status, data, _ = self.post(body, sign(body, ts=int(time.time()) - 600))
        self.assertEqual((status, data), (400, {"error": "invalid signature"}))

    def test_04_missing_signature_400(self):
        body = self.fixture("checkout_completed.json")
        status, data, _ = self.post(body, signature=None)
        self.assertEqual((status, data), (400, {"error": "invalid signature"}))

    def test_garbage_signature_header_400(self):
        status, data, _ = self.post(b"{}", signature="garbage")
        self.assertEqual((status, data), (400, {"error": "invalid signature"}))

    # -- malformed JSON (test case 05) --------------------------------------
    def test_05_malformed_json_valid_signature_400(self):
        status, data, _ = self.post(self.fixture("malformed.json"))
        self.assertEqual((status, data), (400, {"error": "malformed JSON"}))

    def test_json_array_is_rejected_400(self):
        status, data, _ = self.post(b"[1, 2, 3]")
        self.assertEqual((status, data), (400, {"error": "event must be a JSON object"}))

    def test_invalid_utf8_valid_signature_400(self):
        status, data, _ = self.post(b'{"a": "\xff\xfe"}')
        self.assertEqual((status, data), (400, {"error": "malformed JSON"}))

    def test_deeply_nested_json_400_not_500(self):
        status, data, _ = self.post(b"[" * 60000)
        self.assertEqual(status, 400)

    def test_empty_body_with_valid_signature_400(self):
        status, data, _ = self.post(b"")
        self.assertEqual((status, data), (400, {"error": "malformed JSON"}))

    # -- signature is checked BEFORE parsing --------------------------------
    def test_bad_signature_wins_over_malformed_json(self):
        status, data, _ = self.post(self.fixture("malformed.json"), signature=None)
        self.assertEqual(data, {"error": "invalid signature"})

    # -- filtering and mapping (test cases 06, 07, 09) ----------------------
    def test_06_ignored_event_200(self):
        status, data, _ = self.post(self.fixture("ignored_event.json"))
        self.assertEqual((status, data), (200, {"status": "ignored"}))

    def test_07_unpaid_session_200(self):
        status, data, _ = self.post(self.fixture("checkout_unpaid.json"))
        self.assertEqual((status, data), (200, {"status": "ignored"}))

    def test_09_missing_amount_total_400(self):
        status, data, _ = self.post(self.fixture("checkout_missing_amount.json"))
        self.assertEqual(status, 400)
        self.assertEqual(data, {"error": "missing or invalid field: amount_total"})

    # -- forwarding (test cases 01 and 08) -----------------------------------
    def test_01_paid_event_forwarded_and_logged(self):
        before = len(self.log_lines())
        status, data, _ = self.post(self.fixture("checkout_completed.json"))
        self.assertEqual((status, data), (200, {"status": "forwarded"}))
        lines = self.log_lines()
        self.assertEqual(len(lines), before + 1)
        self.assertEqual(json.loads(lines[-1]), {
            "event_id": "evt_zenith_001",
            "session_id": "cs_test_zenith_001",
            "amount_total": 4900,
            "currency": "usd",
            "payment_status": "paid",
            "customer_email": "billing@example.com",
            "plan": "starter_monthly",
        })

    def test_logged_line_has_exactly_seven_fields(self):
        self.post(self.fixture("checkout_completed.json"))
        self.assertEqual(len(json.loads(self.log_lines()[-1])), 7)

    def test_every_negative_case_adds_no_log_line(self):
        paid = self.fixture("checkout_completed.json")
        cases = [
            ("02 invalid", paid, f"t={int(time.time())},v1={'0' * 64}"),
            ("03 stale", paid, sign(paid, ts=int(time.time()) - 600)),
            ("04 missing", paid, None),
            ("05 malformed", self.fixture("malformed.json"), "valid"),
            ("06 ignored", self.fixture("ignored_event.json"), "valid"),
            ("07 unpaid", self.fixture("checkout_unpaid.json"), "valid"),
            ("09 no amount", self.fixture("checkout_missing_amount.json"), "valid"),
        ]
        before = len(self.log_lines())
        for name, body, sig in cases:
            with self.subTest(case=name):
                self.post(body, sig)
                self.assertEqual(len(self.log_lines()), before)

    def _with_endpoint(self, url):
        old = os.environ["LOG_ENDPOINT"]
        os.environ["LOG_ENDPOINT"] = url
        self.addCleanup(os.environ.__setitem__, "LOG_ENDPOINT", old)

    def test_08_logger_down_is_503_no_false_success_then_recovers(self):
        before = len(self.log_lines())
        self._with_endpoint(f"http://127.0.0.1:{free_port()}/internal/payment-log")
        status, data, _ = self.post(self.fixture("checkout_completed.json"))
        self.assertEqual((status, data), (503, {"error": "logging endpoint unavailable"}))
        self.assertEqual(len(self.log_lines()), before)
        os.environ["LOG_ENDPOINT"] = self.logger_url          # "restart the logger"
        status, data, _ = self.post(self.fixture("checkout_completed.json"))
        self.assertEqual((status, data), (200, {"status": "forwarded"}))
        self.assertEqual(len(self.log_lines()), before + 1)

    def test_logger_rejecting_payload_is_502(self):
        up = FakeUpstream("status:400")
        self.addCleanup(up.close)
        self._with_endpoint(up.url)
        status, data, _ = self.post(self.fixture("checkout_completed.json"))
        self.assertEqual((status, data), (502, {"error": "logging endpoint rejected the request"}))

    def test_logger_server_error_is_502(self):
        up = FakeUpstream("status:500")
        self.addCleanup(up.close)
        self._with_endpoint(up.url)
        self.assertEqual(self.post(self.fixture("checkout_completed.json"))[0], 502)

    def test_missing_log_endpoint_is_generic_500_for_paid_but_not_ignored(self):
        old = os.environ.pop("LOG_ENDPOINT")
        self.addCleanup(os.environ.__setitem__, "LOG_ENDPOINT", old)
        status, data, _ = self.post(self.fixture("checkout_completed.json"))
        self.assertEqual((status, data), (500, {"error": "server misconfigured"}))
        self.assertEqual(self.post(self.fixture("ignored_event.json"))[0], 200)

    def test_failure_responses_never_leak_url_or_email(self):
        self._with_endpoint(f"http://127.0.0.1:{free_port()}/internal/payment-log")
        _, data, _ = self.post(self.fixture("checkout_completed.json"))
        text = json.dumps(data)
        for leaked in ("127.0.0.1", "payment-log", "billing@example.com", "evt_zenith_001"):
            self.assertNotIn(leaked, text)

    # -- body size and framing ---------------------------------------------
    def test_oversized_body_413(self):
        body = b"x" * (webhook.MAX_BODY_BYTES + 1)
        status, data, _ = self.post(body)
        self.assertEqual((status, data), (413, {"error": "request body too large"}))

    def test_much_larger_body_still_gets_413_response(self):
        # The client really sends ~600 KB. The server must still deliver the 413
        # (lingering close) instead of resetting the connection (seen on Windows).
        body = b"x" * (600 * 1024)
        for _ in range(5):
            status, data, resp = self.post(body)
            self.assertEqual((status, data), (413, {"error": "request body too large"}))
            self.assertEqual(resp.getheader("Connection"), "close")

    def test_client_disconnect_before_reply_does_not_break_server(self):
        # Send a request, then drop the socket without reading the reply.
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
        s.sendall(b"POST /webhook HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}")
        s.close()
        status, data, _ = self.request("GET", "/health")
        self.assertEqual((status, data), (200, {"status": "ok"}))

    def test_body_exactly_at_limit_is_read(self):
        body = b" " * webhook.MAX_BODY_BYTES  # valid signature, but not JSON
        status, data, _ = self.post(body)
        self.assertEqual((status, data), (400, {"error": "malformed JSON"}))

    def test_missing_content_length_411(self):
        status, _ = self.raw_socket(b"POST /webhook HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        self.assertEqual(status, 411)

    def test_chunked_encoding_411(self):
        status, _ = self.raw_socket(
            b"POST /webhook HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
        self.assertEqual(status, 411)

    def test_non_numeric_content_length_400(self):
        status, _ = self.raw_socket(
            b"POST /webhook HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n")
        self.assertEqual(status, 400)

    def test_negative_content_length_400(self):
        status, _ = self.raw_socket(
            b"POST /webhook HTTP/1.1\r\nHost: x\r\nContent-Length: -5\r\n\r\n")
        self.assertEqual(status, 400)

    def test_duplicate_content_length_400(self):
        status, _ = self.raw_socket(
            b"POST /webhook HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}")
        self.assertEqual(status, 400)

    def test_body_shorter_than_declared_400(self):
        status, _ = self.raw_socket(
            b"POST /webhook HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nshort")
        self.assertEqual(status, 400)

    # -- routing / REST ------------------------------------------------------
    def test_health_200(self):
        status, data, _ = self.request("GET", "/health")
        self.assertEqual((status, data), (200, {"status": "ok"}))

    def test_get_webhook_405_with_allow_header(self):
        status, data, resp = self.request("GET", "/webhook")
        self.assertEqual(status, 405)
        self.assertEqual(resp.getheader("Allow"), "POST")

    def test_put_and_delete_webhook_405(self):
        for method in ("PUT", "DELETE", "PATCH"):
            status, _, resp = self.request(method, "/webhook", body=b"{}")
            self.assertEqual(status, 405, method)

    def test_unknown_path_404(self):
        self.assertEqual(self.request("POST", "/nope", b"{}")[0], 404)
        self.assertEqual(self.request("GET", "/nope")[0], 404)

    def test_query_string_is_ignored_for_routing(self):
        body = self.fixture("malformed.json")
        status, data, _ = self.request(
            "POST", "/webhook?x=1", body, {"Stripe-Signature": sign(body)})
        self.assertEqual(data, {"error": "malformed JSON"})

    def test_responses_are_json(self):
        _, _, resp = self.post(b"{}", signature=None)
        self.assertEqual(resp.getheader("Content-Type"), "application/json")

    # -- no leakage ---------------------------------------------------------
    def test_responses_never_contain_secret_or_body(self):
        body = self.fixture("checkout_completed.json")
        for sig in (None, "garbage", f"t={int(time.time())},v1={'0' * 64}", "valid"):
            _, data, resp = self.post(body, sig)
            text = json.dumps(data)
            self.assertNotIn(SECRET, text)
            self.assertNotIn("billing@example.com", text)
            self.assertNotIn("evt_zenith_001", text)

    def test_missing_server_secret_returns_generic_500(self):
        os.environ.pop("STRIPE_WEBHOOK_SECRET")
        try:
            status, data, _ = self.post(b"{}")
        finally:
            os.environ["STRIPE_WEBHOOK_SECRET"] = SECRET
        self.assertEqual((status, data), (500, {"error": "server misconfigured"}))


if __name__ == "__main__":
    unittest.main()
