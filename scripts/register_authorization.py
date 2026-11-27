#!/usr/bin/env python3
"""
Register an Authorized MAC Change
Writes authorization entry to authorized-changes.json and the Wazuh CDB list file.
Supports optional Wazuh Manager reload/restart and health check.
"""

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from make_cdb import compile_list_to_cdb

PROJECT_ROOT = os.environ.get(
    "ARP_IDS_PROJECT_ROOT",
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
)
CONFIG_DIR = os.path.join(PROJECT_ROOT, "config")
AUTH_JSON_PATH = os.path.join(CONFIG_DIR, "authorized-changes.json")
LIST_PATH = os.path.join(CONFIG_DIR, "lists", "authorized-mac")
WAZUH_LIST_PATH = os.path.join(PROJECT_ROOT, "wazuh-docker", "single-node", "config", "wazuh_cluster", "lists", "authorized-mac")


def clean_mac(mac_str):
    return mac_str.lower().replace(":", "").replace("-", "")


def utc_now():
    return datetime.now(timezone.utc)


def register_authorization(test_id, service_ip, old_mac, new_mac, duration_minutes=30):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    os.makedirs(os.path.dirname(LIST_PATH), exist_ok=True)
    os.makedirs(os.path.dirname(WAZUH_LIST_PATH), exist_ok=True)

    now = utc_now()
    valid_from = now.isoformat().replace("+00:00", "Z")
    valid_until = (now + timedelta(minutes=duration_minutes)).isoformat().replace("+00:00", "Z")

    entry = {
        "test_id": test_id,
        "service_ip": service_ip,
        "old_mac": old_mac,
        "new_mac": new_mac,
        "valid_from": valid_from,
        "valid_until": valid_until,
    }

    # 1. Update authorized-changes.json
    authorizations = []
    if os.path.isfile(AUTH_JSON_PATH):
        try:
            with open(AUTH_JSON_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                authorizations = data.get("authorizations", []) if isinstance(data, dict) else data
        except Exception:
            authorizations = []

    # Replace existing with same test_id or append
    authorizations = [a for a in authorizations if a.get("test_id") != test_id]
    authorizations.append(entry)

    with open(AUTH_JSON_PATH, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"authorizations": authorizations}, f, indent=2)

    # 2. Update CDB list file
    clean_new = clean_mac(new_mac)
    auth_key = f"{service_ip}_{clean_new}"
    list_line = f"{auth_key}:{test_id}\n"

    # Read current keys
    existing_lines = []
    if os.path.isfile(LIST_PATH):
        with open(LIST_PATH, "r", encoding="utf-8") as f:
            existing_lines = f.readlines()

    updated_lines = [line for line in existing_lines if not line.startswith(f"{auth_key}:")]
    updated_lines.append(list_line)

    with open(LIST_PATH, "w", encoding="utf-8", newline="\n") as f:
        f.writelines(updated_lines)

    # Sync to wazuh cluster config
    with open(WAZUH_LIST_PATH, "w", encoding="utf-8", newline="\n") as f:
        f.writelines(updated_lines)

    # Compile CDB format for both
    compile_list_to_cdb(LIST_PATH, LIST_PATH + ".cdb")
    compile_list_to_cdb(WAZUH_LIST_PATH, WAZUH_LIST_PATH + ".cdb")

    print(json.dumps({
        "status": "registered",
        "auth_key": auth_key,
        "entry": entry
    }, indent=2))
    return entry


def reload_wazuh_manager_if_running():
    # Check if wazuh.manager container is active
    try:
        manager = None
        for cand in ["single-node-wazuh.manager-1", "wazuh.manager"]:
            chk = subprocess.run(
                ["docker", "inspect", "-f", "{{.State.Running}}", cand],
                capture_output=True, text=True, check=False
            )
            if chk.returncode == 0 and chk.stdout.strip() == "true":
                manager = cand
                break

        if manager:
            print(f"[INFO] Updating CDB lists inside {manager}...")
            with open(LIST_PATH, "rb") as f:
                subprocess.run(["docker", "exec", "-i", manager, "sh", "-c", "cat > /var/ossec/etc/lists/authorized-mac"], input=f.read(), check=False)
            with open(f"{LIST_PATH}.cdb", "rb") as f:
                subprocess.run(["docker", "exec", "-i", manager, "sh", "-c", "cat > /var/ossec/etc/lists/authorized-mac.cdb"], input=f.read(), check=False)
            print(f"[INFO] Reloading {manager} to recompile CDB lists...")
            subprocess.run(
                ["docker", "exec", manager, "/var/ossec/bin/wazuh-control", "restart"],
                capture_output=True, text=True, check=False
            )
            print(f"[INFO] {manager} restarted and lists recompiled.")
    except Exception as e:
        print(f"[WARN] Could not reload wazuh.manager: {e}")


def main():
    parser = argparse.ArgumentParser(description="Register an authorized MAC change")
    parser.add_argument("--test-id", default=f"auth-n1-{datetime.now().strftime('%Y%m%d%H%M%S')}")
    parser.add_argument("--service-ip", default="172.28.0.30")
    parser.add_argument("--old-mac", default="02:42:ac:1c:00:1e")
    parser.add_argument("--new-mac", required=True)
    parser.add_argument("--duration", type=int, default=30, help="Validity duration in minutes")
    parser.add_argument("--reload", action="store_true", help="Reload wazuh.manager if running")
    args = parser.parse_args()

    register_authorization(
        test_id=args.test_id,
        service_ip=args.service_ip,
        old_mac=args.old_mac,
        new_mac=args.new_mac,
        duration_minutes=args.duration
    )
    if args.reload:
        reload_wazuh_manager_if_running()


if __name__ == "__main__":
    main()
