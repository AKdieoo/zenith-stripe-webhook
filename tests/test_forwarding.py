"""Unit tests for forward_payment (Sub-phase 3.2).

Run from the project root:   python -m unittest discover -s tests -v
Uses a local fake logging endpoint; no real servers need to be running.
"""
import json
import os
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "starter"))
from helpers import FakeUpstream, free_port  # noqa: E402
from webhook import ForwardError, forward_payment  # noqa: E402

PAYLOAD = {
    "event_id": "evt_zenith_001", "session_id": "cs_test_zenith_001",
    "amount_total": 4900, "currency": "usd", "payment_status": "paid",
    "customer_email": "billing@example.com", "plan": "starter_monthly",
}


class ForwardPaymentTests(unittest.TestCase):
    def forward_to(self, behavior, timeout=2):
        up = FakeUpstream(behavior)
        self.addCleanup(up.close)
        return up, lambda: forward_payment(PAYLOAD, up.url, timeout=timeout)

    def assertFails(self, call, status):
        with self.assertRaises(ForwardError) as ctx:
            call()
        self.assertEqual(ctx.exception.status, status)
        return ctx.exception

    # -- success ------------------------------------------------------------
    def test_success_200_posts_exact_json(self):
        up, call = self.forward_to("ok")
        self.assertIsNone(call())
        self.assertEqual(len(up.requests), 1)
        req = up.requests[0]
        self.assertEqual(req["method"], "POST")
        self.assertEqual(req["path"], "/internal/payment-log")
        self.assertEqual(req["content_type"], "application/json")
        self.assertEqual(json.loads(req["body"]), PAYLOAD)

    def test_proxy_environment_is_ignored(self):
        old = {k: os.environ.get(k) for k in ("HTTP_PROXY", "http_proxy")}
        os.environ["HTTP_PROXY"] = os.environ["http_proxy"] = "http://127.0.0.1:9"
        try:
            up, call = self.forward_to("ok")
            self.assertIsNone(call())
            self.assertEqual(len(up.requests), 1)
        finally:
            for k, v in old.items():
                os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)

    # -- logger unavailable -> 503 -----------------------------------------
    def test_connection_refused_is_503(self):
        url = f"http://127.0.0.1:{free_port()}/internal/payment-log"
        err = self.assertFails(lambda: forward_payment(PAYLOAD, url, timeout=2), 503)
        self.assertEqual(err.message, "logging endpoint unavailable")

    def test_timeout_is_503(self):
        up, call = self.forward_to("slow:1.5", timeout=0.2)
        self.assertFails(call, 503)

    # -- logger answered, but not with 200 -> 502 ------------------------------
    def test_upstream_400_is_502(self):
        up, call = self.forward_to("status:400")
        self.assertFails(call, 502)

    def test_upstream_500_is_502(self):
        up, call = self.forward_to("status:500")
        self.assertFails(call, 502)

    def test_upstream_201_is_not_accepted_as_success(self):
        up, call = self.forward_to("status:201")
        self.assertFails(call, 502)

    def test_redirect_is_not_followed(self):
        up, call = self.forward_to("redirect")
        self.assertFails(call, 502)
        self.assertEqual([r["method"] for r in up.requests], ["POST"])  # no follow-up request

    def test_dropped_connection_is_502_or_503(self):
        up, call = self.forward_to("drop")
        with self.assertRaises(ForwardError) as ctx:
            call()
        self.assertIn(ctx.exception.status, (502, 503))

    # -- misconfiguration -> 500, nothing is sent -----------------------------
    def test_invalid_urls_are_500(self):
        for bad in (None, "", "ftp://127.0.0.1/x", "file:///etc/passwd", "http://",
                    "127.0.0.1:8001/x", "http://127.0.0.1:notaport/x"):
            with self.subTest(url=bad):
                self.assertFails(lambda: forward_payment(PAYLOAD, bad, timeout=1), 500)

    # -- no leakage -----------------------------------------------------------
    def test_error_text_never_contains_url_or_payload(self):
        url = f"http://user:pass@127.0.0.1:{free_port()}/internal/payment-log"
        err = self.assertFails(lambda: forward_payment(PAYLOAD, url, timeout=1), 503)
        text = f"{err.message} {err.reason}"
        for secret in ("user:pass", "billing@example.com", "evt_zenith_001", "payment-log"):
            self.assertNotIn(secret, text)


if __name__ == "__main__":
    unittest.main()
