#!/usr/bin/env python3
"""
Bootstrap idempotent Wazuh Manager & Agents:
1. Menunggu Wazuh Manager API siap & mengautentikasi JWT.
2. Menunggu agent control-node terdaftar dan mengambil agent_id via Wazuh API.
3. Memperbarui blok <active-response> di /var/ossec/etc/ossec.conf manager
   agar memakai <location>defined-agent</location> dan <agent_id> milik control-node.
4. Menyinkronkan CDB list authorized-mac dan menunggu seluruh 3 agent aktif.
"""

import json
import os
import re
import subprocess
import sys
import time
import urllib3
import requests

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.environ.get("ARP_IDS_PROJECT_ROOT", os.path.dirname(SCRIPTS_DIR))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from wazuh_sync_lists import find_manager_container, sync_lists, wait_manager_ready

WAZUH_ENV = os.path.join(PROJECT_ROOT, "wazuh-docker", "single-node", ".env")
API_BASE = "https://127.0.0.1:55000"
EXPECTED_AGENTS = ("suricata-sensor", "victim-arp-monitor", "control-node")


def read_env_file(path):
    vals = {}
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if "=" in s and not s.startswith("#"):
                    k, v = s.split("=", 1)
                    vals[k.strip()] = v.strip()
    return vals


def get_jwt(api_password, timeout=90):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            r = requests.post(
                f"{API_BASE}/security/user/authenticate",
                auth=("wazuh-wui", api_password),
                verify=False,
                timeout=5,
            )
            if r.status_code == 200:
                token = (r.json().get("data") or {}).get("token")
                if token:
                    return token
        except Exception:
            pass
        time.sleep(2)
    raise RuntimeError("Wazuh API belum siap setelah batas waktu tunggu (E-WZ-01).")


def wait_for_agents(api_password, timeout=90):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            token = get_jwt(api_password, timeout=10)
            headers = {"Authorization": f"Bearer {token}"}
            r = requests.get(f"{API_BASE}/agents", headers=headers, verify=False, timeout=5)
            if r.status_code == 200:
                items = (r.json().get("data") or {}).get("affected_items", [])
                by_name = {a.get("name"): a for a in items}
                if all(name in by_name and by_name[name].get("status") == "active" for name in EXPECTED_AGENTS):
                    return by_name
        except Exception:
            pass
        time.sleep(2)
    raise RuntimeError("Tidak semua agent Wazuh (suricata-sensor, victim-arp-monitor, control-node) aktif (E-WZ-03).")


def ensure_ar_agent_id(manager, agent_id, ar_timeout=300):
    p = subprocess.run(
        ["docker", "exec", manager, "cat", "/var/ossec/etc/ossec.conf"],
        capture_output=True, text=True, check=True,
    )
    conf = p.stdout
    cmd_target = (
        "  <command>\n"
        "    <name>arp-isolate</name>\n"
        "    <executable>arp-isolate.py</executable>\n"
        "    <timeout_allowed>yes</timeout_allowed>\n"
        "  </command>"
    )
    cmd_pattern = re.compile(
        r"  <command>\s*<name>arp-isolate</name>.*?</command>",
        re.DOTALL,
    )
    if cmd_pattern.search(conf):
        conf_updated = cmd_pattern.sub(cmd_target, conf, count=1)
    else:
        conf_updated = conf

    target_block = (
        "  <active-response>\n"
        "    <disabled>no</disabled>\n"
        "    <command>arp-isolate</command>\n"
        "    <location>defined-agent</location>\n"
        f"    <agent_id>{agent_id}</agent_id>\n"
        "    <rules_id>100530</rules_id>\n"
        f"    <timeout>{int(ar_timeout)}</timeout>\n"
        "  </active-response>"
    )
    pattern = re.compile(
        r"  <active-response>\s*<disabled>(?:yes|no)</disabled>\s*<command>arp-isolate</command>.*?</active-response>",
        re.DOTALL,
    )
    if not pattern.search(conf_updated):
        raise RuntimeError("Blok <active-response> untuk arp-isolate tidak ditemukan di ossec.conf manager.")

    new_conf = pattern.sub(target_block, conf_updated, count=1)
    if new_conf == conf:
        return False

    subprocess.run(
        ["docker", "exec", "-i", manager, "sh", "-c",
         "cat > /var/ossec/etc/ossec.conf && chown root:wazuh /var/ossec/etc/ossec.conf && chmod 660 /var/ossec/etc/ossec.conf"],
        input=new_conf, text=True, check=True,
    )
    return True


def sync_indexer_passwords(env):
    idx_pw = env.get("WAZUH_INDEXER_PASSWORD", "")
    dash_pw = env.get("WAZUH_DASHBOARD_PASSWORD", "")
    if not idx_pw or not dash_pw:
        return
    # Cek apakah auth admin sudah cocok; bila sudah 200, lewati (idempotent)
    try:
        r = requests.get("https://localhost:5601/api/status", auth=("admin", idx_pw), verify=False, timeout=5)
        if r.status_code == 200:
            return
    except Exception:
        pass
    print("[*] Menyinkronkan kredensial Wazuh Indexer dengan .env...")
    def hash_pw(pw):
        p = subprocess.run(
            ["docker", "exec", "-i", "single-node-wazuh.indexer-1", "bash", "-c",
             "read -r PW && OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk "
             "/usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p \"$PW\" | tail -n 1"],
            input=pw + "\n", capture_output=True, text=True, check=True,
        )
        return p.stdout.strip()
    admin_hash = hash_pw(idx_pw)
    kib_hash = hash_pw(dash_pw)
    iu_path = os.path.join(PROJECT_ROOT, "wazuh-docker", "single-node", "config", "wazuh_indexer", "internal_users.yml")
    with open(iu_path, "r", encoding="utf-8") as f:
        text = f.read()
    text = re.sub(r'(admin:\s*\n\s*hash:\s*)"[^"]*"', r'\1"' + admin_hash + '"', text, count=1)
    text = re.sub(r'(kibanaserver:\s*\n\s*hash:\s*)"[^"]*"', r'\1"' + kib_hash + '"', text, count=1)
    with open(iu_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    subprocess.run(
        ["docker", "exec", "single-node-wazuh.indexer-1", "bash", "-c",
         "OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk "
         "/usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh "
         "-f /usr/share/wazuh-indexer/config/opensearch-security/internal_users.yml "
         "-t internalusers -icl -nhnv "
         "-cacert /usr/share/wazuh-indexer/config/certs/root-ca.pem "
         "-cert /usr/share/wazuh-indexer/config/certs/admin.pem "
         "-key /usr/share/wazuh-indexer/config/certs/admin-key.pem -h 127.0.0.1"],
        capture_output=True, text=True, check=False,
    )
    mgr = find_manager_container()
    if mgr:
        subprocess.run(["docker", "exec", mgr, "service", "filebeat", "restart"], capture_output=True, check=False)


def main():
    manager = find_manager_container()
    if not manager:
        print("[ERROR] Container Wazuh Manager belum berjalan.", file=sys.stderr)
        sys.exit(1)

    env = read_env_file(WAZUH_ENV)
    api_pw = env.get("WAZUH_API_PASSWORD", "")
    if not api_pw:
        print("[ERROR] WAZUH_API_PASSWORD tidak ditemukan di .env.", file=sys.stderr)
        sys.exit(1)

    sync_indexer_passwords(env)

    print("[*] Menunggu Wazuh Manager API siap...")
    get_jwt(api_pw, timeout=90)

    print("[*] Menyinkronkan CDB list authorized-mac...")
    sync_lists(reload_manager=False)

    print("[*] Menunggu ketiga agent terdaftar dan aktif...")
    agents = wait_for_agents(api_pw, timeout=90)
    ctrl_id = agents["control-node"]["id"]
    print(f"[OK] Agent aktif: suricata-sensor={agents['suricata-sensor']['id']}, "
          f"victim-arp-monitor={agents['victim-arp-monitor']['id']}, control-node={ctrl_id}")

    ar_timeout_raw = os.environ.get("ARP_IDS_AR_TIMEOUT", "300").strip()
    try:
        ar_timeout = max(5, int(ar_timeout_raw))
    except ValueError:
        ar_timeout = 300

    changed = ensure_ar_agent_id(manager, ctrl_id, ar_timeout=ar_timeout)
    if changed:
        print(f"[*] Mengaktifkan Active Response pada defined-agent control-node (ID {ctrl_id})...")
        subprocess.run(
            ["docker", "exec", manager, "/var/ossec/bin/wazuh-control", "restart"],
            capture_output=True, text=True, check=False,
        )
        if not wait_manager_ready(manager, timeout=60):
            print("[ERROR] Wazuh Manager gagal siap setelah restart.", file=sys.stderr)
            sys.exit(1)
        wait_for_agents(api_pw, timeout=60)
    else:
        # Pastikan analysisd memuat CDB list terbaru
        subprocess.run(
            ["docker", "exec", manager, "/var/ossec/bin/wazuh-control", "restart"],
            capture_output=True, text=True, check=False,
        )
        wait_manager_ready(manager, timeout=60)
        wait_for_agents(api_pw, timeout=60)

    print(f"[OK] Bootstrap Wazuh selesai (Active Response -> control-node ID {ctrl_id}).")


if __name__ == "__main__":
    main()
