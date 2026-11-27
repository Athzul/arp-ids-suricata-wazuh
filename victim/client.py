import argparse
import hashlib
import hmac
import json
import os
import urllib.parse
import urllib.request
from datetime import datetime, timezone


SERVICE_URL = "http://172.28.0.30"
SECRET = os.environ.get("HMAC_SECRET", "")
LOG_PATH = os.environ.get("CLIENT_LOG", "/var/log/victim-app.json")


def get_dummy_credentials():
    # Check config file mount or local path
    paths = [
        os.environ.get("CREDENTIALS_FILE", ""),
        "/var/lib/arp-ids/dummy-credentials.json",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "config", "dummy-credentials.json"),
        "./config/dummy-credentials.json"
    ]
    for p in paths:
        if p and os.path.exists(p):
            try:
                with open(p, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    return data.get("username", "demo_user"), data.get("password", "DummyPass123!")
            except Exception:
                pass
    return os.environ.get("DUMMY_USERNAME", "demo_user"), os.environ.get("DUMMY_PASSWORD", "DummyPass123!")


def now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def log_event(event):
    with open(LOG_PATH, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, separators=(",", ":")) + "\n")


def request(path, data, content_type):
    body = data.encode() if isinstance(data, str) else json.dumps(data).encode()
    req = urllib.request.Request(
        SERVICE_URL + path,
        data=body,
        headers={"Content-Type": content_type},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as response:
        return response.status, response.read(), response.headers


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("login", "transaction"))
    parser.add_argument("--test-id", required=True)
    args = parser.parse_args()
    if args.operation == "login":
        user, pwd = get_dummy_credentials()
        login_body = f"username={urllib.parse.quote(user)}&password={urllib.parse.quote(pwd)}"
        status, body, _ = request(
            "/login", login_body, "application/x-www-form-urlencoded"
        )
        log_event({
            "timestamp": now(), "test_id": args.test_id, "event_type": "dummy_login",
            "status": status, "credential_captured": False, "username": user
        })
        print(json.dumps({"status": status, "body": body.decode()}))
        return
    status, body, headers = request(
        "/transaction",
        {"transaction_id": "TX-DEMO-001", "amount": 1000, "currency": "IDR"},
        "application/json",
    )
    expected = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
    actual = headers.get("X-Response-HMAC", "")
    valid = hmac.compare_digest(expected, actual)
    event_type = "transaction_hmac_valid" if valid else "hmac_mismatch"
    log_event({
        "timestamp": now(), "test_id": args.test_id, "event_type": event_type,
        "status": status, "hmac_valid": valid,
    })
    print(json.dumps({"status": status, "hmac_valid": valid, "body": body.decode()}))
    if not valid:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
