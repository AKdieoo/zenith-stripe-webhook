"""Unit tests for signature verification (Sub-phase 2.1).

Run from the project root:   python -m unittest discover -s tests -v
Standard library only; no servers need to be running.
"""
import hashlib
import hmac
import sys
import unittest
from pathlib import Path

# Make starter/webhook.py importable.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "starter"))
import webhook  # noqa: E402
from webhook import SignatureError, verify_signature  # noqa: E402

SECRET = "test_secret_not_real"
NOW = 1_800_000_000
BODY = b'{"id": "evt_test", "type": "checkout.session.completed"}'


def digest(body, ts, secret=SECRET):
    """Same formula as send_fixture.py: HMAC-SHA256 of '<ts>.<body>'."""
    return hmac.new(secret.encode(), str(ts).encode() + b"." + body, hashlib.sha256).hexdigest()


def header(body=BODY, ts=NOW, secret=SECRET):
    return f"t={ts},v1={digest(body, ts, secret)}"


class ValidSignatures(unittest.TestCase):
    def test_valid_signature_passes(self):
        self.assertIsNone(verify_signature(BODY, header(), SECRET, now=NOW))

    def test_boundary_300_seconds_old_passes(self):
        self.assertIsNone(verify_signature(BODY, header(ts=NOW - 300), SECRET, now=NOW))

    def test_boundary_300_seconds_future_passes(self):
        self.assertIsNone(verify_signature(BODY, header(ts=NOW + 300), SECRET, now=NOW))

    def test_multiple_v1_one_valid_passes(self):
        h = f"t={NOW},v1={'0' * 64},v1={digest(BODY, NOW)}"
        self.assertIsNone(verify_signature(BODY, h, SECRET, now=NOW))

    def test_unknown_scheme_v0_is_ignored(self):
        h = f"t={NOW},v0={'f' * 64},v1={digest(BODY, NOW)}"
        self.assertIsNone(verify_signature(BODY, h, SECRET, now=NOW))

    def test_spaces_after_commas_are_tolerated(self):
        h = f"t={NOW}, v1={digest(BODY, NOW)}"
        self.assertIsNone(verify_signature(BODY, h, SECRET, now=NOW))

    def test_uses_real_clock_by_default(self):
        import time
        t = int(time.time())
        self.assertIsNone(verify_signature(BODY, header(ts=t), SECRET))


class RejectedSignatures(unittest.TestCase):
    def assertRejected(self, h, body=BODY, secret=SECRET):
        with self.assertRaises(SignatureError):
            verify_signature(body, h, secret, now=NOW)

    def test_invalid_signature(self):
        self.assertRejected(f"t={NOW},v1={'0' * 64}")

    def test_stale_signature_600s(self):
        self.assertRejected(header(ts=NOW - 600))

    def test_boundary_301_seconds_old_rejected(self):
        self.assertRejected(header(ts=NOW - 301))

    def test_future_timestamp_301_rejected(self):
        self.assertRejected(header(ts=NOW + 301))

    def test_missing_header_none(self):
        self.assertRejected(None)

    def test_missing_header_empty(self):
        self.assertRejected("")

    def test_tampered_body(self):
        self.assertRejected(header(), body=BODY + b" ")

    def test_wrong_secret(self):
        self.assertRejected(header(secret="another_secret"))

    def test_all_v1_wrong(self):
        self.assertRejected(f"t={NOW},v1={'0' * 64},v1={'1' * 64}")

    def test_no_v1_present(self):
        self.assertRejected(f"t={NOW}")

    def test_no_timestamp(self):
        self.assertRejected(f"v1={digest(BODY, NOW)}")

    def test_duplicate_timestamp(self):
        self.assertRejected(f"t={NOW},t={NOW},v1={digest(BODY, NOW)}")

    def test_garbage_header(self):
        self.assertRejected("garbage")

    def test_non_numeric_timestamp(self):
        self.assertRejected(f"t=abc,v1={digest(BODY, NOW)}")

    def test_negative_timestamp(self):
        self.assertRejected(f"t=-5,v1={digest(BODY, NOW)}")

    def test_float_timestamp(self):
        self.assertRejected(f"t=1.5e9,v1={digest(BODY, NOW)}")

    def test_huge_timestamp(self):
        self.assertRejected(f"t={'9' * 40},v1={digest(BODY, NOW)}")

    def test_non_ascii_digest_rejected_safely(self):
        self.assertRejected(f"t={NOW},v1=\u00e9\u00e9\u00e9")

    def test_non_ascii_digit_timestamp_rejected(self):
        self.assertRejected(f"t=\u0661\u0662\u0663,v1={digest(BODY, NOW)}")

    def test_valid_digest_with_other_timestamp_rejected(self):
        # Digest was made for NOW but header claims a different (in-window) time.
        self.assertRejected(f"t={NOW - 10},v1={digest(BODY, NOW)}")


class Misconfiguration(unittest.TestCase):
    def test_empty_secret_is_server_error_not_signature_error(self):
        with self.assertRaises(ValueError):
            verify_signature(BODY, header(), "", now=NOW)

    def test_non_bytes_body_rejected(self):
        with self.assertRaises(TypeError):
            verify_signature("text", header(), SECRET, now=NOW)

    def test_error_message_does_not_leak_secret_or_body(self):
        try:
            verify_signature(BODY, f"t={NOW},v1={'0' * 64}", SECRET, now=NOW)
        except SignatureError as exc:
            msg = str(exc)
            self.assertNotIn(SECRET, msg)
            self.assertNotIn("evt_test", msg)
            self.assertNotIn(digest(BODY, NOW), msg)


if __name__ == "__main__":
    unittest.main()
