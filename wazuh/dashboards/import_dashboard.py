#!/usr/bin/env python3
"""
Mengimpor wazuh/dashboards/arp-ids.ndjson ke Wazuh Dashboard (OpenSearch Dashboards)
secara idempotent dan mengatur defaultRoute ke dashboard ARP-IDS.
"""

import os
import sys
import time
import urllib3
import requests

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DASH_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(os.path.dirname(DASH_DIR))
if DASH_DIR not in sys.path:
    sys.path.insert(0, DASH_DIR)

from build_dashboard import build as build_ndjson

WAZUH_ENV = os.path.join(PROJECT_ROOT, "wazuh-docker", "single-node", ".env")
DASH_URL = "https://localhost:5601"


def read_env(path):
    vals = {}
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if "=" in s and not s.startswith("#"):
                    k, v = s.split("=", 1)
                    vals[k.strip()] = v.strip()
    return vals


def wait_dashboard(auth, timeout=90):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            r = requests.get(f"{DASH_URL}/api/status", auth=auth, verify=False, timeout=5)
            if r.status_code == 200:
                return True
        except Exception:
            pass
        time.sleep(2)
    return False


def main():
    ndjson_path = build_ndjson()
    env = read_env(WAZUH_ENV)
    pw = env.get("WAZUH_INDEXER_PASSWORD", "")
    if not pw:
        print("[ERROR] Kredensial Wazuh Indexer tidak ditemukan di .env.", file=sys.stderr)
        sys.exit(1)

    auth = ("admin", pw)
    if not wait_dashboard(auth, timeout=90):
        print("[ERROR] Wazuh Dashboard belum siap di https://localhost:5601 (E-WZ-04).", file=sys.stderr)
        sys.exit(1)

    with open(ndjson_path, "rb") as f:
        r = requests.post(
            f"{DASH_URL}/api/saved_objects/_import?overwrite=true",
            auth=auth,
            headers={"osd-xsrf": "true"},
            files={"file": ("arp-ids.ndjson", f, "application/ndjson")},
            verify=False,
            timeout=30,
        )
    if r.status_code != 200 or not r.json().get("success"):
        print(f"[ERROR] Gagal mengimpor dashboard (HTTP {r.status_code}): {r.text[:300]}", file=sys.stderr)
        sys.exit(1)

    count = r.json().get("successCount", 0)
    # Set defaultRoute ke dashboard ARP-IDS
    requests.post(
        f"{DASH_URL}/api/opensearch-dashboards/settings",
        auth=auth,
        headers={"osd-xsrf": "true", "Content-Type": "application/json"},
        json={"changes": {"defaultRoute": "/app/dashboards#/view/arp-ids-dashboard"}},
        verify=False,
        timeout=15,
    )
    print(f"[OK] Dashboard 'ARP-IDS: Deteksi dan Mitigasi' berhasil diimpor ({count} objek).")


if __name__ == "__main__":
    main()
