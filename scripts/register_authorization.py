#!/usr/bin/env python3
"""
Mendaftarkan perubahan MAC sah ke config/authorized-changes.json dan menyinkronkan ke Wazuh CDB list.
"""

import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.environ.get("ARP_IDS_PROJECT_ROOT", os.path.dirname(SCRIPTS_DIR))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from wazuh_sync_lists import sync_lists

CONFIG_DIR = os.path.join(PROJECT_ROOT, "config")
AUTH_JSON_PATH = os.path.join(CONFIG_DIR, "authorized-changes.json")


def clean_mac(mac_str):
    return mac_str.lower().replace(":", "").replace("-", "")


def register_authorization(test_id, service_ip, old_mac, new_mac, duration_minutes=30):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    now = datetime.now(timezone.utc)
    entry = {
        "test_id": test_id,
        "service_ip": service_ip,
        "old_mac": old_mac,
        "new_mac": new_mac,
        "valid_from": now.isoformat().replace("+00:00", "Z"),
        "valid_until": (now + timedelta(minutes=duration_minutes)).isoformat().replace("+00:00", "Z"),
    }

    authorizations = []
    if os.path.isfile(AUTH_JSON_PATH):
        try:
            with open(AUTH_JSON_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                authorizations = data.get("authorizations", []) if isinstance(data, dict) else data
        except Exception:
            authorizations = []

    authorizations = [a for a in authorizations if a.get("test_id") != test_id]
    authorizations.append(entry)

    with open(AUTH_JSON_PATH, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"authorizations": authorizations}, f, indent=2)

    return entry


def reload_wazuh_manager_if_running():
    return sync_lists(reload_manager=True)


def main():
    parser = argparse.ArgumentParser(description="Daftarkan perubahan MAC yang diotorisasi")
    parser.add_argument("--test-id", default=f"auth-n1-{datetime.now().strftime('%Y%m%d%H%M%S')}")
    parser.add_argument("--service-ip", default="172.28.0.30")
    parser.add_argument("--old-mac", default="02:42:ac:1c:00:1e")
    parser.add_argument("--new-mac", required=True)
    parser.add_argument("--duration", type=int, default=30)
    parser.add_argument("--reload", action="store_true")
    args = parser.parse_args()

    entry = register_authorization(args.test_id, args.service_ip, args.old_mac, args.new_mac, args.duration)
    sync_res = sync_lists(reload_manager=args.reload)
    print(json.dumps({"status": "registered", "entry": entry, "wazuh_sync": sync_res}, indent=2))


if __name__ == "__main__":
    main()
