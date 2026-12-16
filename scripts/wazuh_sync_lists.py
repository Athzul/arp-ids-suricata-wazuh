#!/usr/bin/env python3
"""
Sinkronisasi CDB list authorized-mac dari config/authorized-changes.json ke Wazuh Manager.
Host hanya menulis ke config/lists/ (milik host), lalu mengirim ke container manager via docker exec.
"""

import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.environ.get("ARP_IDS_PROJECT_ROOT", os.path.dirname(SCRIPTS_DIR))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from make_cdb import compile_list_to_cdb

CONFIG_DIR = os.path.join(PROJECT_ROOT, "config")
AUTH_JSON_PATH = os.path.join(CONFIG_DIR, "authorized-changes.json")
LIST_PATH = os.path.join(CONFIG_DIR, "lists", "authorized-mac")
MANAGER_CANDIDATES = ("single-node-wazuh.manager-1", "wazuh.manager")


def find_manager_container():
    for cand in MANAGER_CANDIDATES:
        chk = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", cand],
            capture_output=True, text=True, check=False,
        )
        if chk.returncode == 0 and chk.stdout.strip() == "true":
            return cand
    return None


def wait_manager_ready(manager, timeout=45):
    deadline = time.time() + timeout
    while time.time() < deadline:
        chk = subprocess.run(
            ["docker", "exec", manager, "/var/ossec/bin/wazuh-control", "status"],
            capture_output=True, text=True, check=False,
        )
        out = chk.stdout or ""
        if "wazuh-analysisd is running" in out and "wazuh-remoted is running" in out:
            return True
        time.sleep(1.5)
    return False


def build_local_list():
    os.makedirs(os.path.dirname(LIST_PATH), exist_ok=True)
    entries = []
    if os.path.isfile(AUTH_JSON_PATH):
        with open(AUTH_JSON_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
            entries = data.get("authorizations", []) if isinstance(data, dict) else data

    now_utc = datetime.now(timezone.utc)
    lines = []
    seen_keys = set()
    for entry in entries:
        v_until = entry.get("valid_until")
        if v_until and v_until != "permanent":
            try:
                if datetime.fromisoformat(v_until.replace("Z", "+00:00")) <= now_utc:
                    continue
            except Exception:
                pass
        svc_ip = entry.get("service_ip", "172.28.0.30")
        mac = (entry.get("new_mac") or "").lower().replace(":", "").replace("-", "")
        tid = entry.get("test_id", "authorized")
        key = f"{svc_ip}_{mac}"
        if mac and key not in seen_keys:
            seen_keys.add(key)
            lines.append(f"{key}:{tid}\n")

    if "172.28.0.30_0242ac1c001e" not in seen_keys:
        lines.insert(0, "172.28.0.30_0242ac1c001e:server-a-initial\n")

    with open(LIST_PATH, "w", encoding="utf-8", newline="\n") as f:
        f.writelines(lines)
    compile_list_to_cdb(LIST_PATH, LIST_PATH + ".cdb")
    return LIST_PATH, LIST_PATH + ".cdb", len(lines)


def wait_agents_active(manager, expected=("suricata-sensor", "victim-arp-monitor", "control-node"), timeout=45):
    deadline = time.time() + timeout
    while time.time() < deadline:
        chk = subprocess.run(
            ["docker", "exec", manager, "/var/ossec/bin/agent_control", "-l"],
            capture_output=True, text=True, check=False,
        )
        out = chk.stdout or ""
        if all(f"Name: {n}," in out and "Active" in [l for l in out.splitlines() if f"Name: {n}," in l][0] for n in expected):
            return True
        time.sleep(2.0)
    return False


def sync_lists(reload_manager=True):
    list_file, cdb_file, count = build_local_list()
    manager = find_manager_container()
    if not manager:
        return {"synced": False, "entries": count, "error": "Wazuh Manager belum berjalan"}

    with open(list_file, "rb") as f:
        new_list_bytes = f.read()
    cur = subprocess.run(
        ["docker", "exec", manager, "cat", "/var/ossec/etc/lists/authorized-mac"],
        capture_output=True, check=False,
    )
    unchanged = (cur.returncode == 0 and cur.stdout == new_list_bytes)

    if not unchanged:
        p1 = subprocess.run(
            ["docker", "exec", "-i", manager, "sh", "-c",
             "cat > /var/ossec/etc/lists/authorized-mac && chown wazuh:wazuh /var/ossec/etc/lists/authorized-mac && chmod 660 /var/ossec/etc/lists/authorized-mac"],
            input=new_list_bytes, capture_output=True, check=False,
        )
        with open(cdb_file, "rb") as f:
            p2 = subprocess.run(
                ["docker", "exec", "-i", manager, "sh", "-c",
                 "cat > /var/ossec/etc/lists/authorized-mac.cdb && chown wazuh:wazuh /var/ossec/etc/lists/authorized-mac.cdb && chmod 660 /var/ossec/etc/lists/authorized-mac.cdb"],
                input=f.read(), capture_output=True, check=False,
            )
        if p1.returncode != 0 or p2.returncode != 0:
            return {"synced": False, "entries": count, "error": "Gagal menyalin CDB list ke Wazuh Manager"}

    ready = True
    if reload_manager and not unchanged:
        subprocess.run(
            ["docker", "exec", manager, "/var/ossec/bin/wazuh-control", "restart"],
            capture_output=True, text=True, check=False,
        )
        ready = wait_manager_ready(manager, timeout=60) and wait_agents_active(manager, timeout=90)
    elif reload_manager:
        ready = wait_agents_active(manager, timeout=60)

    return {"synced": ready, "entries": count, "manager": manager, "changed": not unchanged}


def main():
    no_reload = "--no-reload" in sys.argv
    res = sync_lists(reload_manager=not no_reload)
    print(json.dumps(res, indent=2))
    sys.exit(0 if res.get("synced") else 1)


if __name__ == "__main__":
    main()
