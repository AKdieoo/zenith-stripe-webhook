"""Shared test helpers: a controllable fake logging endpoint."""
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def free_port():
    """A local port that is currently NOT listening (for 'logger is down')."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class FakeUpstream:
    """A tiny local HTTP server standing in for the logging endpoint.

    behavior: "ok" (200), "status:<code>", "redirect", "slow:<seconds>", "drop"
    Every request received is recorded in .requests.
    """

    def __init__(self, behavior="ok"):
        self.behavior = behavior
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a, **k):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(n)
                outer.requests.append({
                    "method": "POST", "path": self.path,
                    "content_type": self.headers.get("Content-Type"), "body": body})
                b = outer.behavior
                if b == "drop":
                    self.connection.close()
                    return
                if b.startswith("slow:"):
                    time.sleep(float(b.split(":")[1]))
                if b == "redirect":
                    self.send_response(302)
                    self.send_header("Location", "/elsewhere")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                code = int(b.split(":")[1]) if b.startswith("status:") else 200
                out = json.dumps({"accepted": code == 200}).encode()
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(out)))
                    self.end_headers()
                    self.wfile.write(out)
                except (ConnectionError, TimeoutError):  # includes Windows ConnectionAbortedError
                    pass  # client already gave up (timeout tests)

            def do_GET(self):  # a redirect must NOT cause a follow-up GET
                outer.requests.append({"method": "GET", "path": self.path})
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/internal/payment-log"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
