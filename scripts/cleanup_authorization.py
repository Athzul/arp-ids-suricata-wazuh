#!/usr/bin/env python3
"""
Cleanup Expired or Reset Authorized MAC Changes
"""

import argparse
import json
import os
from datetime import datetime, timezone
from make_cdb import compile_list_to_cdb

PROJECT_ROOT = os.environ.get(
    "ARP_IDS_PROJECT_ROOT",
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
)
CONFIG_DIR = os.path.join(PROJECT_ROOT, "config")
AUTH_JSON_PATH = os.path.join(CONFIG_DIR, "authorized-changes.json")
LIST_PATH = os.path.join(CONFIG_DIR, "lists", "authorized-mac")
WAZUH_LIST_PATH = os.path.join(PROJECT_ROOT, "wazuh-docker", "single-node", "config", "wazuh_cluster", "lists", "authorized-mac")

BASELINE_ENTRY = {
    "test_id": "server-a-initial",
    "service_ip": "172.28.0.30",
    "old_mac": "02:42:ac:1c:00:1e",
    "new_mac": "02:42:ac:1c:00:1e",
    "valid_from": "2026-01-01T00:00:00Z",
    "valid_until": "2030-01-01T00:00:00Z"
}
BASELINE_KEY = "172.28.0.30_0242ac1c001e:server-a-initial\n"


def cleanup(reset_all=False):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    os.makedirs(os.path.dirname(LIST_PATH), exist_ok=True)
    os.makedirs(os.path.dirname(WAZUH_LIST_PATH), exist_ok=True)

    if reset_all:
        active_auths = [BASELINE_ENTRY]
    else:
        now_utc = datetime.now(timezone.utc)
        active_auths = [BASELINE_ENTRY]
        if os.path.isfile(AUTH_JSON_PATH):
            try:
                with open(AUTH_JSON_PATH, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    entries = data.get("authorizations", []) if isinstance(data, dict) else data
                    for entry in entries:
                        if entry.get("test_id") == "server-a-initial":
                            continue
                        valid_until = entry.get("valid_until")
                        if valid_until:
                            dt_until = datetime.fromisoformat(valid_until.replace("Z", "+00:00"))
                            if dt_until > now_utc:
                                active_auths.append(entry)
            except Exception:
                pass

    with open(AUTH_JSON_PATH, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"authorizations": active_auths}, f, indent=2)

    lines = []
    for entry in active_auths:
        clean_mac = entry.get("new_mac", "").lower().replace(":", "").replace("-", "")
        lines.append(f"{entry.get('service_ip')}_{clean_mac}:{entry.get('test_id')}\n")

    with open(LIST_PATH, "w", encoding="utf-8", newline="\n") as f:
        f.writelines(lines)
    with open(WAZUH_LIST_PATH, "w", encoding="utf-8", newline="\n") as f:
        f.writelines(lines)

    compile_list_to_cdb(LIST_PATH, LIST_PATH + ".cdb")
    compile_list_to_cdb(WAZUH_LIST_PATH, WAZUH_LIST_PATH + ".cdb")

    try:
        import subprocess
        for cand in ["single-node-wazuh.manager-1", "wazuh.manager"]:
            chk = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", cand], capture_output=True, text=True, check=False)
            if chk.returncode == 0 and chk.stdout.strip() == "true":
                with open(LIST_PATH, "rb") as f:
                    subprocess.run(["docker", "exec", "-i", cand, "sh", "-c", "cat > /var/ossec/etc/lists/authorized-mac"], input=f.read(), check=False)
                with open(f"{LIST_PATH}.cdb", "rb") as f:
                    subprocess.run(["docker", "exec", "-i", cand, "sh", "-c", "cat > /var/ossec/etc/lists/authorized-mac.cdb"], input=f.read(), check=False)
                subprocess.run(["docker", "exec", cand, "/var/ossec/bin/wazuh-control", "restart"], capture_output=True, check=False)
                break
    except Exception:
        pass

    print(json.dumps({
        "status": "cleaned",
        "active_count": len(active_auths),
        "authorizations": active_auths
    }, indent=2))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--reset-all", action="store_true", help="Reset all to initial baseline")
    args = parser.parse_args()
    cleanup(reset_all=args.reset_all)


if __name__ == "__main__":
    main()
