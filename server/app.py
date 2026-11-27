import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import subprocess
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs


SERVICE_IP = "172.28.0.30"
HMAC_SECRET = os.environ.get("HMAC_SECRET", "")


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def canonical(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def add_service_ip(active):
    if not active:
        return
    result = subprocess.run(
        ["ip", "addr", "add", f"{SERVICE_IP}/24", "dev", "eth0"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode not in (0, 2) and "File exists" not in result.stderr:
        raise RuntimeError(result.stderr.strip())


class Handler(BaseHTTPRequestHandler):
    server_version = "ARP-Demo/1.0"

    def log_message(self, fmt, *args):
        return

    def send_json(self, status, payload, sign=False):
        body = canonical(payload)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        if sign:
            signature = hmac.new(HMAC_SECRET.encode(), body, hashlib.sha256).hexdigest()
            self.send_header("X-Response-HMAC", signature)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            body = b"<html><body><h1>ARP IDS demo server</h1><p>Server A/B service</p></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_json(404, {"error": "not_found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        if self.path == "/login":
            values = parse_qs(raw.decode(errors="replace"))
            username = values.get("username", [""])[0]
            self.send_json(200, {
                "login": "accepted" if username == "demo_user" else "rejected",
                "username": username,
                "timestamp": utc_now(),
            })
            return
        if self.path == "/transaction":
            try:
                request = json.loads(raw)
            except json.JSONDecodeError:
                self.send_json(400, {"error": "invalid_json"})
                return
            payload = {
                "transaction_id": request.get("transaction_id", "TX-DEMO-001"),
                "amount": int(request.get("amount", 1000)),
                "currency": request.get("currency", "IDR"),
                "timestamp": utc_now(),
                "status": "accepted",
            }
            self.send_json(200, payload, sign=True)
            return
        self.send_json(404, {"error": "not_found"})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--active", action="store_true")
    parser.add_argument("--server-id", required=True)
    args = parser.parse_args()
    if not HMAC_SECRET:
        raise RuntimeError("HMAC_SECRET is required")
    add_service_ip(args.active)
    ThreadingHTTPServer(("0.0.0.0", 80), Handler).serve_forever()


if __name__ == "__main__":
    main()
