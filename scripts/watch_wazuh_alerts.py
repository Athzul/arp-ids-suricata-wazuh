#!/usr/bin/env python3
"""
CLI Viewer for Wazuh Manager alerts.json
Extracts and formats ARP-related SIEM alerts (Rule 100500-100503) directly from wazuh.manager.
Author: Kelompok 7 - Keamanan Jaringan
"""

import argparse
import json
import subprocess
import sys


def get_alerts(rule_id=None, limit=10):
    cmd = [
        "docker", "exec", "single-node-wazuh.manager-1",
        "tail", "-n", "300", "/var/ossec/logs/alerts/alerts.json"
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        print(f"[ERROR] Could not read alerts.json from wazuh.manager: {proc.stderr.strip()}", file=sys.stderr)
        return []

    alerts = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
            rid = str(item.get("rule", {}).get("id", ""))
            if rule_id and rid != str(rule_id):
                continue
            if not rule_id and not (rid.startswith("10050") or "arp" in json.dumps(item).lower()):
                continue
            alerts.append(item)
        except Exception:
            continue
    return alerts[-limit:]


def main():
    parser = argparse.ArgumentParser(description="View Wazuh alerts.json")
    parser.add_argument("--rule", default=None, help="Filter by specific rule ID (e.g. 100501)")
    parser.add_argument("-n", "--limit", type=int, default=5, help="Number of alerts to show")
    parser.add_argument("--raw", action="store_true", help="Print raw JSON")
    args = parser.parse_args()

    alerts = get_alerts(rule_id=args.rule, limit=args.limit)
    if not alerts:
        print("[INFO] No matching alerts found in /var/ossec/logs/alerts/alerts.json")
        return

    if args.raw:
        print(json.dumps(alerts, indent=2))
        return

    print(f"=== Displaying last {len(alerts)} alerts from Wazuh Manager ===")
    for a in alerts:
        ts = a.get("timestamp", "-")
        r = a.get("rule", {})
        rid = r.get("id", "-")
        lvl = r.get("level", "-")
        desc = r.get("description", "-")
        data = a.get("data", {})
        svc_ip = data.get("service_ip", "-")
        obs_mac = data.get("observed_mac", "-")
        print(f"[{ts}] [Rule {rid} | Level {lvl}] {desc}")
        print(f"         Service IP: {svc_ip} | Observed MAC: {obs_mac} | Location: {a.get('location', '-')}")


if __name__ == "__main__":
    main()
