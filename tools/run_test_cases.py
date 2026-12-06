"""Run the nine supplied test cases against the REAL logger.py, webhook.py and
send_fixture.py, and record what was actually observed.

    python tools/run_test_cases.py

Nothing here is prefilled: each row is the HTTP status the sender printed and
the change in the logger's line count, measured during this run. PASS/FAIL is
computed by comparing those observations with the expectations in
docs/supplied/TEST_CASES.txt.

Isolation (so it never disturbs servers you already have running):
  * logger.py is COPIED to a temp folder, so its received.jsonl is a fresh log
    and your own received.jsonl is untouched;
  * both servers use free local ports, and a random one-off signing secret.

Results are written to docs/TEST_RESULTS.md and docs/test_results.json.
Standard library only.
"""
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STARTER = ROOT / "starter"
FIXTURES = ROOT / "fixtures"
DOCS = ROOT / "docs"

SEVEN_FIELDS = ["event_id", "session_id", "amount_total", "currency",
                "payment_status", "customer_email", "plan"]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_healthy(port, seconds=10):
    """True once GET /health answers 200 on the given port."""
    end = time.time() + seconds
    while time.time() < end:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1) as r:
                if r.status == 200:
                    return True
        except OSError:
            time.sleep(0.2)
    return False


class Stack:
    """The logger (from a temp copy) and the webhook, as real processes."""

    def __init__(self, workdir):
        self.workdir = Path(workdir)
        self.logger_port = free_port()
        self.webhook_port = free_port()
        self.secret = os.urandom(32).hex()
        self.log_file = self.workdir / "received.jsonl"
        self.logger = self.webhook = None
        shutil.copy(STARTER / "logger.py", self.workdir / "logger.py")

    def env(self):
        env = dict(os.environ)
        env["STRIPE_WEBHOOK_SECRET"] = self.secret
        env["LOG_ENDPOINT"] = f"http://127.0.0.1:{self.logger_port}/internal/payment-log"
        env["LOGGER_PORT"] = str(self.logger_port)
        env["WEBHOOK_PORT"] = str(self.webhook_port)
        return env

    def _spawn(self, script, cwd):
        return subprocess.Popen(
            [sys.executable, "-I", script], cwd=str(cwd), env=self.env(),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def start_logger(self):
        self.logger = self._spawn("logger.py", self.workdir)
        if not wait_healthy(self.logger_port):
            raise SystemExit("logger did not start")

    def stop_logger(self):
        if self.logger:
            self.logger.terminate()
            self.logger.wait(timeout=10)
            self.logger = None

    def start_webhook(self):
        self.webhook = self._spawn("webhook.py", STARTER)
        if not wait_healthy(self.webhook_port):
            raise SystemExit("webhook did not start")

    def stop_all(self):
        self.stop_logger()
        if self.webhook:
            self.webhook.terminate()
            self.webhook.wait(timeout=10)
            self.webhook = None

    def log_lines(self):
        if not self.log_file.exists():
            return []
        return [ln for ln in self.log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]

    def send(self, fixture, mode):
        """Run the UNMODIFIED supplied sender; return (status, body_text)."""
        out = subprocess.run(
            [sys.executable, str(STARTER / "send_fixture.py"), str(fixture), "--mode", mode,
             "--url", f"http://127.0.0.1:{self.webhook_port}/webhook"],
            env=self.env(), capture_output=True, text=True, timeout=30)
        line = out.stdout.strip()
        status, _, body = line.partition(" ")
        return (int(status) if status.isdigit() else None), body or out.stderr.strip()[-200:]


def expected_payload(fixture_path):
    """The seven fields computed independently from the fixture (contract rules)."""
    ev = json.loads(Path(fixture_path).read_text(encoding="utf-8"))
    obj = ev["data"]["object"]
    return {
        "event_id": ev["id"],
        "session_id": obj["id"],
        "amount_total": obj["amount_total"],
        "currency": obj["currency"].lower(),
        "payment_status": obj["payment_status"],
        "customer_email": obj["customer_details"]["email"],
        "plan": obj["metadata"]["plan"],
    }


def main():
    paid = FIXTURES / "checkout_completed.json"
    for needed in (paid, FIXTURES / "malformed.json", FIXTURES / "ignored_event.json",
                   FIXTURES / "checkout_unpaid.json", STARTER / "webhook.py"):
        if not needed.exists():
            raise SystemExit(f"missing file: {needed}")

    rows = []

    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        stack = Stack(tmp)
        # Case 09 input: a LOCAL copy of the paid fixture with amount_total removed.
        no_amount = tmp / "paid_without_amount_total.json"
        ev = json.loads(paid.read_text(encoding="utf-8"))
        ev["data"]["object"].pop("amount_total")
        no_amount.write_text(json.dumps(ev), encoding="utf-8")

        stack.start_logger()
        stack.start_webhook()
        try:
            def run(case, title, fixture, mode, accept, expect_new, check_line=False, note=""):
                before = len(stack.log_lines())
                status, body = stack.send(fixture, mode)
                after_lines = stack.log_lines()
                new = len(after_lines) - before
                ok = status in accept and new == expect_new
                detail = note
                if check_line and ok:
                    try:
                        got = json.loads(after_lines[-1])
                        match = got == expected_payload(fixture) and list(got) == SEVEN_FIELDS
                    except (ValueError, IndexError):
                        match = False
                    ok = match
                    detail = "new log line matches all seven fields" if match else "new log line does NOT match"
                rows.append({
                    "case": case, "description": title,
                    "expected_status": "/".join(str(a) for a in sorted(accept)),
                    "expected_new_log_lines": expect_new,
                    "observed_status": status, "observed_response": body,
                    "observed_new_log_lines": new,
                    "result": "PASS" if ok else "FAIL", "detail": detail})

            run("01", "paid fixture, valid signature", paid, "valid", {200}, 1, check_line=True)
            run("02", "paid fixture, invalid signature", paid, "invalid", {400}, 0)
            run("03", "paid fixture, stale signature", paid, "stale", {400}, 0)
            run("04", "paid fixture, missing signature", paid, "missing", {400}, 0)
            run("05", "malformed.json, valid signature", FIXTURES / "malformed.json", "valid", {400}, 0)
            run("06", "ignored_event.json, valid signature", FIXTURES / "ignored_event.json", "valid", {200}, 0)
            run("07", "checkout_unpaid.json, valid signature", FIXTURES / "checkout_unpaid.json", "valid", {200}, 0)

            # Case 08: stop the logger, send the paid fixture, then restart the logger.
            stack.stop_logger()
            run("08", "logger stopped, paid fixture, valid signature", paid, "valid", {502, 503}, 0,
                note="logger stopped for this case")
            stack.start_logger()
            recovered = wait_healthy(stack.logger_port)
            rows[-1]["detail"] += "; logger restarted " + ("and healthy" if recovered else "but NOT healthy")
            if not recovered:
                rows[-1]["result"] = "FAIL"

            run("09", "paid fixture without amount_total, valid signature", no_amount, "valid", {400}, 0)
        finally:
            stack.stop_all()

    passed = sum(r["result"] == "PASS" for r in rows)
    meta = {
        "run_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "passed": passed, "total": len(rows),
    }

    DOCS.mkdir(exist_ok=True)
    (DOCS / "test_results.json").write_text(
        json.dumps({"meta": meta, "cases": rows}, indent=2), encoding="utf-8")

    lines = [
        "# Test results (observed)",
        "",
        "Generated by `python tools/run_test_cases.py` against the real `logger.py`,",
        "`webhook.py` and `send_fixture.py`. Nothing is prefilled.",
        "",
        f"- Run at (UTC): {meta['run_at_utc']}",
        f"- Python: {meta['python']}",
        f"- Platform: {meta['platform']}",
        f"- Result: **{passed} of {len(rows)} cases passed**",
        "",
        "| Case | Description | Expected status | Observed status | Expected new log lines | Observed new log lines | Result |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| {r['case']} | {r['description']} | {r['expected_status']} | {r['observed_status']} "
            f"| {r['expected_new_log_lines']} | {r['observed_new_log_lines']} | {r['result']} |")
    lines += ["", "## Observed responses", ""]
    for r in rows:
        extra = f" ({r['detail']})" if r["detail"] else ""
        lines.append(f"- Case {r['case']}: `{r['observed_status']} {r['observed_response']}`{extra}")
    lines.append("")
    (DOCS / "TEST_RESULTS.md").write_text("\n".join(lines), encoding="utf-8")

    for r in rows:
        print(f"Case {r['case']}: {r['observed_status']} {r['observed_response']}  "
              f"new log lines: {r['observed_new_log_lines']}  -> {r['result']}")
    print(f"\n{passed} of {len(rows)} cases passed. Written to docs\\TEST_RESULTS.md")
    return 0 if passed == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
