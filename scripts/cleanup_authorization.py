#!/usr/bin/env python3
"""
Membersihkan otorisasi kedaluwarsa atau mereset ke baseline permanen Server A.
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.environ.get("ARP_IDS_PROJECT_ROOT", os.path.dirname(SCRIPTS_DIR))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from wazuh_sync_lists import sync_lists

CONFIG_DIR = os.path.join(PROJECT_ROOT, "config")
AUTH_JSON_PATH = os.path.join(CONFIG_DIR, "authorized-changes.json")

BASELINE_ENTRY = {
    "test_id": "server-a-initial",
    "service_ip": "172.28.0.30",
    "old_mac": "02:42:ac:1c:00:1e",
    "new_mac": "02:42:ac:1c:00:1e",
    "valid_from": "2026-01-01T00:00:00Z",
    "valid_until": "permanent",
}


def cleanup(reset_all=False, reload_manager=True):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    active_auths = [BASELINE_ENTRY]
    if not reset_all and os.path.isfile(AUTH_JSON_PATH):
        now_utc = datetime.now(timezone.utc)
        try:
            with open(AUTH_JSON_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                entries = data.get("authorizations", []) if isinstance(data, dict) else data
            for entry in entries:
                if entry.get("test_id") == "server-a-initial":
                    continue
                v_until = entry.get("valid_until")
                if v_until == "permanent":
                    active_auths.append(entry)
                elif v_until:
                    if datetime.fromisoformat(v_until.replace("Z", "+00:00")) > now_utc:
                        active_auths.append(entry)
        except Exception:
            pass

    with open(AUTH_JSON_PATH, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"authorizations": active_auths}, f, indent=2)

    sync_res = sync_lists(reload_manager=reload_manager)
    return {"status": "cleaned", "active_count": len(active_auths), "authorizations": active_auths, "wazuh_sync": sync_res}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--reset-all", action="store_true")
    parser.add_argument("--no-reload", action="store_true")
    args = parser.parse_args()
    res = cleanup(reset_all=args.reset_all, reload_manager=not args.no_reload)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
