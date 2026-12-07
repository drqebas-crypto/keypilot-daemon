#!/usr/bin/env python3
"""stub_daemon.py — fake ~/kb_driver.py for supervisor host tests.

Serves GET /status on $KB_SUP_PORT (default 8773) with the shape the
supervisor reads: {"epoch_live": <value>, "version": "stub", ...}.

Behaviour is driven by $STUB_CONTROL, a JSON file re-read on every
request:
  {"epoch_live": 0}        healthy (epoch non-null)
  {"epoch_live": null}     HTTP 200 with epoch_live null (degraded path)
  {"mode": "exit"}         exit immediately at startup (circuit test)
  {"mode": "ok"}           serve normally (default)

The supervisor spawns this exactly as it spawns the real daemon
([sys.executable, <path>], own process group, stdout/stderr to
daemon.log), so kill -9 / kill -STOP against its PID exercise the
real crash/wedged paths. Stdlib only.
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("KB_SUP_PORT", "8773"))
CONTROL = os.environ.get("STUB_CONTROL", "")


def read_control():
    try:
        with open(CONTROL, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.startswith("/status"):
            ctl = read_control()
            body = {"service": "kb_driver_stub", "port": PORT,
                    "version": "stub",
                    "epoch_live": ctl.get("epoch_live", 0)}
            payload = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        self.send_response(404)
        self.end_headers()


def main():
    ctl = read_control()
    if ctl.get("mode") == "exit":
        sys.exit(3)
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()


if __name__ == "__main__":
    main()
