#!/usr/bin/env python3
"""Helper pembacaan alert nyata Wazuh Manager, Suricata, Victim Monitor, dan log respons."""

import json
import os
import subprocess
import time
from datetime import datetime, timezone

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.environ.get("ARP_IDS_PROJECT_ROOT", os.path.dirname(SCRIPTS_DIR))
LOGS_DIR = os.path.join(PROJECT_ROOT, "logs")
SURICATA_EVE = os.path.join(LOGS_DIR, "suricata", "eve.json")
VICTIM_ARP_LOG = os.path.join(LOGS_DIR, "victim", "victim-arp.json")
RESPONSE_LOG = os.path.join(LOGS_DIR, "response", "arp-ids-response.json")
MANAGER_CANDIDATES = ("single-node-wazuh.manager-1", "wazuh.manager")


def find_manager():
    for cand in MANAGER_CANDIDATES:
        p = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", cand],
            capture_output=True, text=True, check=False,
        )
        if p.returncode == 0 and p.stdout.strip() == "true":
            return cand
    return None


def read_manager_alerts(tail_lines=300):
    mgr = find_manager()
    if not mgr:
        return []
    p = subprocess.run(
        ["docker", "exec", mgr, "tail", "-n", str(tail_lines), "/var/ossec/logs/alerts/alerts.json"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    )
    alerts = []
    for line in (p.stdout or "").splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            alerts.append(json.loads(s))
        except Exception:
            continue
    return alerts


def _parse_iso_ts(ts_str):
    if not ts_str:
        return None
    s = str(ts_str).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    elif len(s) >= 5 and (s[-5] in ("+", "-")) and s[-3] != ":":
        s = s[:-2] + ":" + s[-2:]
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def _alert_arp_mac(alert):
    data = alert.get("data") or {}
    arp = data.get("arp")
    if isinstance(arp, dict) and arp.get("src_mac"):
        return str(arp.get("src_mac")).lower()
    if data.get("arp.src_mac"):
        return str(data.get("arp.src_mac")).lower()
    if data.get("observed_mac"):
        return str(data.get("observed_mac")).lower()
    return ""


def wait_for_arp_alert(rule_ids, mac=None, since_iso=None, test_id=None, timeout=30, agent_name=None, skew_sec=5):
    if isinstance(rule_ids, (str, int)):
        wanted = {str(rule_ids)}
    else:
        wanted = {str(r) for r in rule_ids}
    mac_l = (mac or "").lower()
    since_dt = _parse_iso_ts(since_iso)
    deadline = time.time() + timeout
    while time.time() < deadline:
        for al in reversed(read_manager_alerts(tail_lines=400)):
            rid = str((al.get("rule") or {}).get("id", ""))
            if rid not in wanted:
                continue
            aname = (al.get("agent") or {}).get("name")
            if agent_name is not None and aname != agent_name:
                continue
            data = al.get("data") or {}
            tid = data.get("test_id")
            if test_id and tid == test_id:
                return al
            al_dt = _parse_iso_ts(al.get("timestamp"))
            if since_dt and al_dt and (al_dt.timestamp() < since_dt.timestamp() - skew_sec):
                continue
            if mac_l and _alert_arp_mac(al) == mac_l:
                return al
        time.sleep(1.5)
    return None


def find_suricata_alert_for_mac(mac, since_iso, timeout=15, skew_sec=5):
    mac_l = (mac or "").lower()
    since_dt = _parse_iso_ts(since_iso)
    deadline = time.time() + timeout
    while time.time() < deadline:
        for al in reversed(read_manager_alerts(tail_lines=400)):
            rid = str((al.get("rule") or {}).get("id", ""))
            aname = (al.get("agent") or {}).get("name", "")
            if rid not in ("100504", "100530"):
                continue
            if rid == "100530" and aname != "suricata-sensor":
                continue
            al_dt = _parse_iso_ts(al.get("timestamp"))
            if since_dt and al_dt and (al_dt.timestamp() < since_dt.timestamp() - skew_sec):
                continue
            if _alert_arp_mac(al) == mac_l:
                return al
        time.sleep(1.0)
    return None


def wait_for_alert(test_id, rule_id, timeout=30, agent_name=None):
    deadline = time.time() + timeout
    rule_id = str(rule_id)
    while time.time() < deadline:
        for al in reversed(read_manager_alerts(tail_lines=300)):
            rid = str((al.get("rule") or {}).get("id", ""))
            tid = (al.get("data") or {}).get("test_id")
            aname = (al.get("agent") or {}).get("name")
            if rid == rule_id and tid == test_id:
                if agent_name is None or aname == agent_name:
                    return al
        time.sleep(1.5)
    return None


def get_alerts_for_test_id(test_id, limit=10, since_iso=None):
    matched = []
    since_dt = _parse_iso_ts(since_iso) if since_iso else None
    for al in read_manager_alerts(tail_lines=400):
        rule = al.get("rule") or {}
        rid = str(rule.get("id", ""))
        data = al.get("data") or {}
        tid_match = data.get("test_id") == test_id
        corr_match = False
        if not tid_match and rid == "100530" and since_dt is not None:
            al_dt = _parse_iso_ts(al.get("timestamp"))
            if al_dt is not None and (since_dt.timestamp() - 2 <= al_dt.timestamp() <= since_dt.timestamp() + 60):
                corr_match = True
        if tid_match or corr_match:
            agent = al.get("agent") or {}
            matched.append({
                "timestamp": al.get("timestamp", ""),
                "rule_id": rid,
                "level": rule.get("level", 0),
                "description": rule.get("description", ""),
                "agent": agent.get("name", ""),
                "data": data,
            })
    return matched[-limit:]


def has_alert_for_test_id(test_id, rule_id):
    rule_id = str(rule_id)
    for al in read_manager_alerts(tail_lines=300):
        if str((al.get("rule") or {}).get("id", "")) == rule_id and (al.get("data") or {}).get("test_id") == test_id:
            return True
    return False


def count_file_lines(path):
    if not os.path.isfile(path):
        return 0
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return sum(1 for _ in f)


def read_jsonl_since(path, start_line=0):
    if not os.path.isfile(path):
        return []
    out = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f.readlines()[start_line:]:
            s = line.strip()
            if not s:
                continue
            try:
                out.append(json.loads(s))
            except Exception:
                continue
    return out


def wait_for_response_event(test_id, expected_action, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        for ev in reversed(read_jsonl_since(RESPONSE_LOG, 0)):
            if ev.get("test_id") == test_id and ev.get("action") == expected_action:
                return ev
        time.sleep(1.0)
    return None


def find_suricata_spoof_reply(start_line, attacker_mac="02:42:ac:1c:00:14"):
    for ev in reversed(read_jsonl_since(SURICATA_EVE, start_line)):
        arp = ev.get("arp") or {}
        if (ev.get("event_type") == "arp"
                and arp.get("opcode") == "reply"
                and (arp.get("src_mac") or "").lower() == attacker_mac.lower()):
            return ev
    return None


def find_victim_monitor_event(start_line, test_id, observed_mac):
    for ev in reversed(read_jsonl_since(VICTIM_ARP_LOG, start_line)):
        if ev.get("test_id") == test_id and (ev.get("observed_mac") or "").lower() == observed_mac.lower():
            return ev
    return None


def get_active_agents():
    mgr = find_manager()
    if not mgr:
        return []
    p = subprocess.run(
        ["docker", "exec", mgr, "/var/ossec/bin/agent_control", "-l"],
        capture_output=True, text=True, check=False,
    )
    agents = []
    for line in (p.stdout or "").splitlines():
        if "Name:" in line and "ID: 000" not in line:
            parts = [x.strip() for x in line.split(",")]
            if len(parts) >= 4:
                agents.append({
                    "id": parts[0].replace("ID:", "").strip(),
                    "name": parts[1].replace("Name:", "").strip(),
                    "status": parts[3].strip(),
                })
    return agents
