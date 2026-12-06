"""Startup tests: configuration errors and the port-already-in-use guard (3.2).

Run from the project root:   python -m unittest discover -s tests -v
Starts webhook.py as a real subprocess on a free local port.
"""
import http.client
import os
import subprocess
import sys
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
STARTER = HERE.parent / "starter"
sys.path.insert(0, str(HERE))
from helpers import free_port  # noqa: E402


def env(**extra):
    e = {k: v for k, v in os.environ.items() if k not in ("STRIPE_WEBHOOK_SECRET", "LOG_ENDPOINT", "WEBHOOK_PORT")}
    e.update(extra)
    return e


def start(**extra):
    return subprocess.Popen([sys.executable, "webhook.py"], cwd=STARTER, env=env(**extra),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def wait_until_up(port, timeout=8):
    end = time.time() + timeout
    while time.time() < end:
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
            c.request("GET", "/health")
            if c.getresponse().status == 200:
                return True
        except OSError:
            time.sleep(0.1)
    return False


GOOD = dict(STRIPE_WEBHOOK_SECRET="not_a_real_secret", LOG_ENDPOINT="http://127.0.0.1:9/internal/payment-log")


class StartupTests(unittest.TestCase):
    def run_expect_exit(self, **extra):
        p = start(**extra)
        try:
            out, err = p.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
            self.fail("server did not exit")
        return p.returncode, out + err

    def test_missing_configuration_exits_with_message(self):
        code, text = self.run_expect_exit()
        self.assertNotEqual(code, 0)
        self.assertIn("Set STRIPE_WEBHOOK_SECRET and LOG_ENDPOINT", text)

    def test_invalid_log_endpoint_exits_with_message(self):
        for bad in ("ftp://x/y", "not a url", "http://127.0.0.1:abc/x"):
            with self.subTest(url=bad):
                code, text = self.run_expect_exit(STRIPE_WEBHOOK_SECRET="x", LOG_ENDPOINT=bad)
                self.assertNotEqual(code, 0)
                self.assertIn("LOG_ENDPOINT must be an http(s) URL", text)

    def test_second_copy_on_same_port_refuses_to_start(self):
        port = free_port()
        first = start(WEBHOOK_PORT=str(port), **GOOD)
        try:
            self.assertTrue(wait_until_up(port), "first copy did not start")
            code, text = self.run_expect_exit(WEBHOOK_PORT=str(port), **GOOD)
            self.assertNotEqual(code, 0)
            self.assertIn("Is another webhook.py already running?", text)
        finally:
            first.kill()
            first.communicate()

    def test_startup_banner_never_prints_the_secret(self):
        port = free_port()
        p = start(WEBHOOK_PORT=str(port), STRIPE_WEBHOOK_SECRET="TOPSECRETVALUE",
                  LOG_ENDPOINT="http://user:pw@127.0.0.1:9/internal/payment-log")
        try:
            self.assertTrue(wait_until_up(port))
        finally:
            p.kill()
            out, err = p.communicate()
        self.assertIn(f"listening on http://127.0.0.1:{port}/webhook", out)
        for hidden in ("TOPSECRETVALUE", "user:pw", "pw@"):
            self.assertNotIn(hidden, out + err)


if __name__ == "__main__":
    unittest.main()
