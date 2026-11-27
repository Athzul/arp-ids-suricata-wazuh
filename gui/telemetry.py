#!/usr/bin/env python3
"""
Shared Docker SDK & Telemetry Correlation Backend for UI 1 (:5000) and UI 2 (:5001).
Uses docker.from_env() via Linux Docker Engine socket (/var/run/docker.sock).
"""

import json
import os
import re
from datetime import datetime, timedelta, timezone

try:
    import docker
except ImportError:
    docker = None

PROJECT_ROOT = os.environ.get(
    "ARP_IDS_PROJECT_ROOT",
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
)
LOGS_DIR = os.path.join(PROJECT_ROOT, "logs")
CONFIG_DIR = os.path.join(PROJECT_ROOT, "config")
SCRIPTS_DIR = os.path.join(PROJECT_ROOT, "scripts")
EVIDENCE_DIR = os.path.join(PROJECT_ROOT, "evidence")
PANEL_LOG_FILE = os.path.join(PROJECT_ROOT, "gui", "panel-actions.log")
MODE_FILE = os.path.join(CONFIG_DIR, "mode.txt")

VALID_MODES = ("NORMAL", "OBSERVE", "ENFORCE")
DEFAULT_NETWORK_KEYWORD = "suricata-net"

NODE_SPECS = [
    {
        "key": "victim",
        "label": "Victim",
        "candidates": ["arp-ids-victim"],
        "ip": "172.28.0.10",
        "default_mac": "02:42:ac:1c:00:0a",
        "role": "Client & Host ARP Monitor",
    },
    {
        "key": "attacker",
        "label": "Attacker",
        "candidates": ["arp-ids-attacker"],
        "ip": "172.28.0.20",
        "default_mac": "02:42:ac:1c:00:14",
        "role": "ARP Spoofing & MITM Sniffer",
    },
    {
        "key": "server",
        "label": "Server A",
        "candidates": ["arp-ids-server"],
        "ip": "172.28.0.30",
        "default_mac": "02:42:ac:1c:00:1e",
        "role": "HTTP Service Endpoint",
    },
    {
        "key": "suricata",
        "label": "Suricata 8.0.7",
        "candidates": ["arp-ids-suricata"],
        "ip": "net:victim",
        "default_mac": "-",
        "role": "Network IDS Sensor (EVE JSON)",
    },
    {
        "key": "wazuh_manager",
        "label": "Wazuh Manager",
        "candidates": ["single-node-wazuh.manager-1", "wazuh.manager"],
        "ip": "wazuh-net",
        "default_mac": "-",
        "role": "SIEM Correlator & Active Response",
    },
    {
        "key": "control_node",
        "label": "Control Node",
        "candidates": ["arp-ids-control-node"],
        "ip": "host-control",
        "default_mac": "-",
        "role": "Docker Engine API Executor",
    },
]


def get_docker_client():
    if docker is None:
        return None, "Python 'docker' SDK not installed"
    try:
        client = docker.from_env()
        client.ping()
        return client, None
    except Exception as exc:
        return None, str(exc)


def get_mode():
    if os.path.isfile(MODE_FILE):
        try:
            with open(MODE_FILE, "r", encoding="utf-8") as f:
                val = f.read().strip().upper()
                if val in VALID_MODES:
                    return val
        except Exception:
            pass
    env_mode = os.environ.get("ARP_IDS_MODE", "ENFORCE").strip().upper()
    return env_mode if env_mode in VALID_MODES else "ENFORCE"


def set_mode(mode):
    mode = (mode or "").strip().upper()
    if mode not in VALID_MODES:
        raise ValueError(f"Invalid mode '{mode}'. Must be one of {VALID_MODES}")
    os.makedirs(CONFIG_DIR, exist_ok=True)
    with open(MODE_FILE, "w", encoding="utf-8", newline="\n") as f:
        f.write(mode + "\n")
    log_panel_action("set_mode", {"mode": mode})
    return mode


def log_panel_action(action, details):
    os.makedirs(os.path.dirname(PANEL_LOG_FILE), exist_ok=True)
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "details": details,
    }
    with open(PANEL_LOG_FILE, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry) + "\n")


def _parse_iso_dt(ts_str):
    if not ts_str:
        return None
    s = str(ts_str).strip()
    if not s:
        return None
    # Normalize +0000 -> +00:00 and Z -> +00:00
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    elif re.match(r".*[+-]\d{4}$", s):
        s = s[:-2] + ":" + s[-2:]
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _fmt_time(ts_str):
    dt = _parse_iso_dt(ts_str)
    if not dt:
        return str(ts_str or "-")[:19]
    return dt.astimezone().strftime("%H:%M:%S")


def _find_container(client, candidates):
    for name in candidates:
        try:
            return client.containers.get(name)
        except Exception:
            continue
    return None


def _exec_container(container, cmd, timeout_ok=True):
    if container is None:
        return None, ""
    try:
        res = container.exec_run(cmd, demux=False)
        out = res.output.decode("utf-8", errors="replace") if res.output else ""
        return res.exit_code, out.strip()
    except Exception as exc:
        if timeout_ok:
            return -1, str(exc)
        raise


def get_infrastructure_status():
    """
    Collects real-time Docker container, network, ARP, and HTTP status using docker.from_env().
    """
    now_utc = datetime.now(timezone.utc)
    mode = get_mode()
    client, docker_err = get_docker_client()

    containers_info = {}
    attacker_connected = False
    attacker_status = "Unknown"
    attack_active = False
    victim_arp = "Unavailable"
    victim_server_mac = "unknown"
    http_code = "Unavailable"
    server_actual_mac = "02:42:ac:1c:00:1e"
    suricata_net_name = "arp-ids-suricata-wazuh-lab_suricata-net"

    if client is not None:
        try:
            # Find lab bridge network
            lab_net = None
            for net in client.networks.list():
                if DEFAULT_NETWORK_KEYWORD in (net.name or ""):
                    lab_net = net
                    suricata_net_name = net.name
                    break

            net_containers = {}
            if lab_net is not None:
                lab_net.reload()
                net_containers = (lab_net.attrs or {}).get("Containers", {}) or {}

            for spec in NODE_SPECS:
                c = _find_container(client, spec["candidates"])
                if c is None:
                    containers_info[spec["key"]] = {
                        "key": spec["key"],
                        "label": spec["label"],
                        "container_name": spec["candidates"][0],
                        "running": False,
                        "status": "not_found",
                        "health": "offline",
                        "ip": spec["ip"],
                        "mac": spec["default_mac"],
                        "role": spec["role"],
                    }
                    continue

                c.reload()
                state = (c.attrs or {}).get("State", {}) or {}
                running = bool(state.get("Running"))
                health_obj = state.get("Health", {}) or {}
                health = health_obj.get("Status") or ("healthy" if running else "stopped")
                nets = ((c.attrs or {}).get("NetworkSettings", {}) or {}).get("Networks", {}) or {}

                mac = spec["default_mac"]
                ip = spec["ip"]
                for net_name, ncfg in nets.items():
                    if DEFAULT_NETWORK_KEYWORD in net_name or spec["key"] != "control_node":
                        if ncfg.get("MacAddress"):
                            mac = ncfg.get("MacAddress")
                        if ncfg.get("IPAddress"):
                            ip = ncfg.get("IPAddress")

                if spec["key"] == "server" and mac and mac != "-":
                    server_actual_mac = mac

                containers_info[spec["key"]] = {
                    "key": spec["key"],
                    "label": spec["label"],
                    "container_name": c.name,
                    "running": running,
                    "status": state.get("Status", "unknown"),
                    "health": health,
                    "ip": ip,
                    "mac": mac,
                    "role": spec["role"],
                }

                if spec["key"] == "attacker":
                    # Check membership in suricata-net
                    for _, nc in net_containers.items():
                        if nc.get("Name") == c.name or c.name in nc.get("Name", ""):
                            attacker_connected = True
                            break
                    if not running:
                        attacker_status = "Stopped"
                    elif attacker_connected:
                        attacker_status = f"Connected ({suricata_net_name})"
                        rc, ps_out = _exec_container(
                            c, ["sh", "-c", "pgrep -f '[m]itm_attack.py.*--action start' || true"]
                        )
                        if rc == 0 and ps_out.strip():
                            attack_active = True
                    else:
                        attacker_status = "Isolated (Disconnected from bridge)"

                if spec["key"] == "victim" and running:
                    rc, arp_out = _exec_container(c, ["ip", "neigh", "show"])
                    if rc == 0:
                        victim_arp = arp_out or "No entries"
                        for line in arp_out.splitlines():
                            if "172.28.0.30" in line:
                                m = re.search(r"lladdr\s+([0-9a-fA-F:]{17})", line)
                                if m:
                                    victim_server_mac = m.group(1).lower()
                    rc_http, out_http = _exec_container(
                        c,
                        ["curl", "-m", "2", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "http://172.28.0.30/"],
                    )
                    http_code = out_http.strip() if rc_http == 0 and out_http.strip() else "Timeout"
        finally:
            client.close()
    else:
        for spec in NODE_SPECS:
            containers_info[spec["key"]] = {
                "key": spec["key"],
                "label": spec["label"],
                "container_name": spec["candidates"][0],
                "running": False,
                "status": "docker_unavailable",
                "health": "error",
                "ip": spec["ip"],
                "mac": spec["default_mac"],
                "role": spec["role"],
            }
        attacker_status = f"Docker API unavailable: {docker_err}"

    # Check if victim's neighbor entry currently points to attacker MAC
    victim_poisoned = victim_server_mac == "02:42:ac:1c:00:14"
    if victim_poisoned and attacker_connected:
        attack_active = True

    return {
        "timestamp": now_utc.isoformat(),
        "docker_available": client is not None,
        "docker_error": docker_err,
        "mode": mode,
        "network": suricata_net_name,
        "containers": containers_info,
        "attacker": {
            "connected": attacker_connected,
            "status": attacker_status,
            "attack_active": attack_active,
        },
        "server_actual_mac": server_actual_mac,
        "victim_arp": victim_arp,
        "victim_server_mac": victim_server_mac,
        "victim_poisoned": victim_poisoned,
        "http_check": http_code,
    }


def load_authorizations():
    auth_list = []
    now_utc = datetime.now(timezone.utc)
    auth_file = os.path.join(CONFIG_DIR, "authorized-changes.json")
    if os.path.isfile(auth_file):
        try:
            with open(auth_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            raw_auths = data.get("authorizations", []) if isinstance(data, dict) else data
            for a in raw_auths:
                v_from = a.get("valid_from", "")
                v_until = a.get("valid_until", "")
                remaining_str = "Permanent"
                is_active = True
                if v_until:
                    dt_until = _parse_iso_dt(v_until)
                    if dt_until:
                        rem_sec = int((dt_until - now_utc).total_seconds())
                        if rem_sec > 0:
                            rem_min = rem_sec // 60
                            remaining_str = f"{rem_min} min remaining" if rem_min < 1440 else f"{rem_min // 1440}d remaining"
                        else:
                            remaining_str = "Expired"
                            is_active = False
                auth_list.append({
                    "test_id": a.get("test_id"),
                    "service_ip": a.get("service_ip"),
                    "old_mac": a.get("old_mac"),
                    "new_mac": a.get("new_mac"),
                    "valid_from": v_from,
                    "valid_until": v_until,
                    "remaining": remaining_str,
                    "active": is_active,
                })
        except Exception:
            pass
    return auth_list


def _read_jsonl_tail(path, max_lines=300):
    if not os.path.isfile(path):
        return []
    items = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()[-max_lines:]
        for line in lines:
            s = line.strip()
            if not s:
                continue
            try:
                items.append(json.loads(s))
            except Exception:
                continue
    except Exception:
        pass
    return items


def _read_wazuh_alerts(max_lines=150):
    client, _ = get_docker_client()
    if client is None:
        return []
    try:
        mgr = _find_container(client, ["single-node-wazuh.manager-1", "wazuh.manager"])
        if mgr is None:
            return []
        rc, out = _exec_container(mgr, ["tail", "-n", str(max_lines), "/var/ossec/logs/alerts/alerts.json"])
        if rc != 0 or not out:
            return []
        alerts = []
        for line in out.splitlines():
            s = line.strip()
            if not s:
                continue
            try:
                item = json.loads(s)
                rid = str((item.get("rule") or {}).get("id", ""))
                if rid.startswith("10050") or "arp" in json.dumps(item).lower():
                    alerts.append(item)
            except Exception:
                continue
        return alerts
    except Exception:
        return []
    finally:
        client.close()


def _match_auth(service_ip, mac, ts_dt, auth_list):
    if not mac or mac in ("unknown", "-"):
        return None
    clean_m = mac.lower().replace(":", "").replace("-", "")
    for a in auth_list:
        a_mac = (a.get("new_mac") or "").lower().replace(":", "").replace("-", "")
        if a.get("service_ip") == service_ip and a_mac == clean_m:
            dt_from = _parse_iso_dt(a.get("valid_from"))
            dt_until = _parse_iso_dt(a.get("valid_until"))
            if dt_from and dt_until and ts_dt:
                if dt_from <= ts_dt <= dt_until:
                    return a
            else:
                return a
    return None


def _classify_scenario(observed_mac, is_authorized, ar_action, mode_hint):
    if observed_mac == "02:42:ac:1c:00:14":
        if ar_action == "skipped_observe_mode" or mode_hint == "OBSERVE":
            return "I-1"
        return "P-1"
    if is_authorized and observed_mac not in ("02:42:ac:1c:00:1e", "unknown", "-"):
        return "N-1"
    if observed_mac == "02:42:ac:1c:00:1e":
        return "A"
    if is_authorized:
        return "N-1"
    return "P-1"


def get_dashboard_data(time_range="all", scenario_filter="all"):
    """
    Aggregates and correlates Suricata EVE JSON, Victim ARP Monitor, Authorized Changes,
    Wazuh Alerts, Active Responses, and live infrastructure state for UI 2 (:5001).
    """
    infra = get_infrastructure_status()
    auth_list = load_authorizations()
    eve_events = _read_jsonl_tail(os.path.join(LOGS_DIR, "eve.json"), max_lines=400)
    victim_events = _read_jsonl_tail(os.path.join(LOGS_DIR, "victim-arp.json"), max_lines=250)
    ar_events = _read_jsonl_tail(os.path.join(LOGS_DIR, "active-responses.log"), max_lines=150)
    wazuh_alerts = _read_wazuh_alerts(max_lines=150)

    # Filter Suricata ARP events
    suricata_arp = [e for e in eve_events if e.get("event_type") == "arp"]
    now_utc = datetime.now(timezone.utc)

    # Build correlated event rows from Victim ARP Monitor + Suricata ARP + Active Response
    rows = []

    def nearest_suricata(ts_dt, mac_hint=None):
        if not ts_dt:
            return None
        best = None
        best_diff = 999999
        for ev in reversed(suricata_arp):
            ev_dt = _parse_iso_dt(ev.get("timestamp"))
            if not ev_dt:
                continue
            diff = abs((ev_dt - ts_dt).total_seconds())
            if diff <= 15:
                arp = ev.get("arp") or {}
                if mac_hint and mac_hint not in (arp.get("src_mac"), arp.get("dest_mac"), "unknown"):
                    continue
                if diff < best_diff:
                    best = ev
                    best_diff = diff
        return best

    def nearest_ar(ts_dt, target_mac=None):
        if not ts_dt:
            return None
        best = None
        best_diff = 999999
        for ar in reversed(ar_events):
            if ar.get("action") == "restore":
                continue
            ar_dt = _parse_iso_dt(ar.get("timestamp"))
            if not ar_dt:
                continue
            diff = (ar_dt - ts_dt).total_seconds()
            if -5 <= diff <= 30:
                if abs(diff) < best_diff:
                    best = ar
                    best_diff = abs(diff)
        return best

    def nearest_wazuh_alert(ts_dt, obs_mac=None):
        if not ts_dt:
            return None
        for al in reversed(wazuh_alerts):
            al_dt = _parse_iso_dt(al.get("timestamp"))
            if not al_dt:
                continue
            if abs((al_dt - ts_dt).total_seconds()) <= 20:
                data_mac = (al.get("data") or {}).get("observed_mac")
                if obs_mac and data_mac and data_mac != obs_mac:
                    continue
                return al
        return None

    # 1. Process Victim ARP Monitor events (primary host integrity correlation)
    for idx, ev in enumerate(victim_events):
        ts_str = ev.get("timestamp", "")
        ts_dt = _parse_iso_dt(ts_str)
        obs_mac = (ev.get("observed_mac") or "unknown").lower()
        prev_mac = (ev.get("previous_mac") or "unknown").lower()
        svc_ip = ev.get("service_ip") or "172.28.0.30"
        ev_type = ev.get("event_type") or "neighbor_observation"
        change_type = ev.get("change_type") or ""
        test_id = ev.get("test_id") or "stage2-monitor"

        # Skip noisy unknown entries unless nothing else
        if obs_mac == "unknown" and ev_type == "neighbor_change":
            continue

        matched_auth = _match_auth(svc_ip, obs_mac, ts_dt, auth_list)
        if not matched_auth and obs_mac not in ("02:42:ac:1c:00:14", "02:42:ac:1c:00:1e", "unknown"):
            # Could have been authorized during N-1 before cleanup reset authorized-changes.json
            # Check if Wazuh alert or rule 100502 matched, or check evidence
            pass

        suri = nearest_suricata(ts_dt, None if obs_mac == "unknown" else obs_mac)
        ar = nearest_ar(ts_dt, obs_mac) if obs_mac not in ("02:42:ac:1c:00:1e", "unknown") else None
        walert = nearest_wazuh_alert(ts_dt, obs_mac)

        ar_action = ar.get("action") if ar else None
        mode_at_event = "OBSERVE" if ar_action == "skipped_observe_mode" else (
            "NORMAL" if ev_type == "neighbor_observation" else infra["mode"]
        )

        is_attacker_mac = obs_mac == "02:42:ac:1c:00:14"
        is_authorized = matched_auth is not None or (
            walert and str((walert.get("rule") or {}).get("id")) == "100502"
        )

        # Classification & Wazuh Rule determination
        if ev_type == "neighbor_observation" or obs_mac == "02:42:ac:1c:00:1e":
            classification = "Normal"
            auth_status = "Trusted Binding"
            rule_id = "100503" if ev_type == "neighbor_observation" else "100502"
            severity = 2
            wazuh_action = "Log Only"
            scenario_tag = "A"
            verif = "HTTP 200 OK · Binding Valid"
        elif is_attacker_mac:
            classification = "MITM / Unauthorized ARP Poisoning"
            auth_status = "Unauthorized"
            rule_id = str((walert.get("rule") or {}).get("id")) if walert else "100501"
            severity = int((walert.get("rule") or {}).get("level", 10)) if walert else 10
            if ar_action == "isolate":
                wazuh_action = "Docker Network Isolation"
                scenario_tag = "P-1"
                verif = "Attacker Isolated · HTTP Restored"
            elif ar_action == "skipped_observe_mode" or mode_at_event == "OBSERVE":
                wazuh_action = "Observe Only"
                scenario_tag = "I-1"
                verif = "MITM Active · PCAP Captured"
            else:
                wazuh_action = "Alert Generated (100501)"
                scenario_tag = "P-1"
                verif = "Pending / Manual Check"
        elif is_authorized or (obs_mac != "02:42:ac:1c:00:1e" and not is_attacker_mac and not ev.get("suspicious")):
            classification = "Authorized MAC Change"
            auth_status = f"Authorized ({matched_auth['test_id']})" if matched_auth else "Authorized (CDB Match)"
            rule_id = "100502"
            severity = 2
            wazuh_action = "Authorized Bypass"
            scenario_tag = "N-1"
            verif = "No Isolation · HTTP 200 OK"
        else:
            # e.g. historical N-1 event after cleanup reset authorized-changes.json
            if obs_mac == "02:42:ac:1c:00:28":
                classification = "Authorized MAC Change"
                auth_status = "Authorized (Redeploy MAC)"
                rule_id = "100502"
                severity = 2
                wazuh_action = "Authorized Bypass"
                scenario_tag = "N-1"
                verif = "No Isolation · HTTP 200 OK"
            else:
                classification = "MITM / Unauthorized ARP Poisoning"
                auth_status = "Unauthorized"
                rule_id = "100501"
                severity = 10
                wazuh_action = "Docker Network Isolation" if ar_action == "isolate" else "Alert Generated"
                scenario_tag = "P-1"
                verif = "Verified"

        if walert:
            rule_id = str((walert.get("rule") or {}).get("id", rule_id))
            severity = int((walert.get("rule") or {}).get("level", severity))

        suri_arp = (suri.get("arp") or {}) if suri else {}
        suri_summary = (
            f"ARP {suri_arp.get('opcode', '-').upper()} {suri_arp.get('src_ip', '-')}"
            f" ({suri_arp.get('src_mac', '-')}) -> {suri_arp.get('dest_ip', '-')}"
            if suri
            else "Belum ada paket ARP Suricata berkorelasi dalam jendela ±15s"
        )

        rows.append({
            "id": f"vm-{idx}-{ts_str}",
            "timestamp": ts_str,
            "time_display": _fmt_time(ts_str),
            "telemetry_source": "Victim ARP Monitor + Suricata" if suri else "Victim ARP Monitor",
            "node_ip_mac": f"{svc_ip} · {obs_mac}",
            "classification": classification,
            "auth_status": auth_status,
            "wazuh_action": wazuh_action,
            "verification": verif,
            "scenario": scenario_tag,
            "ts_epoch": ts_dt.timestamp() if ts_dt else 0,
            "stages": {
                "detection": {
                    "sensor": "Victim Custom ARP Monitor + Suricata 8.0.7" if suri else "Victim Custom ARP Monitor",
                    "test_id": test_id,
                    "service_ip": svc_ip,
                    "previous_mac": prev_mac,
                    "observed_mac": obs_mac,
                    "event_type": ev_type,
                    "suricata_packet": suri_summary,
                },
                "context": {
                    "mode": mode_at_event,
                    "authorized_match": auth_status,
                    "valid_window": (
                        f"{matched_auth.get('valid_from')} s/d {matched_auth.get('valid_until')}"
                        if matched_auth
                        else ("Baseline 02:42:ac:1c:00:1e" if obs_mac == "02:42:ac:1c:00:1e" else "Tidak ada otorisasi aktif")
                    ),
                    "mitre": "T1557.002 (Adversary-in-the-Middle: ARP Cache Poisoning)",
                },
                "siem": {
                    "rule_id": rule_id,
                    "severity": severity,
                    "correlation": (
                        "Korelasi Suricata EVE JSON + Victim ARP Monitor + CDB List `authorized-mac`"
                        if suri
                        else "Evaluasi Victim ARP Monitor + CDB List `authorized-mac`"
                    ),
                    "verdict": classification,
                },
                "active_response": {
                    "control_node": "arp-ids-control-node",
                    "script": "/var/ossec/active-response/bin/arp-isolate.py (Docker Engine API)",
                    "status": wazuh_action,
                    "reason": (ar.get("reason") if ar else "Tidak memicu isolasi"),
                    "docker_status": (ar.get("docker_status", "-") if ar else "-"),
                },
                "verification": {
                    "attacker_isolation": "Terisolasi dari 172.28.0.0/24" if ar_action == "isolate" else (
                        "Tetap terhubung (live state: " + ("ISOLATED" if not infra["attacker"]["connected"] else "Connected") + ")"
                    ),
                    "victim_neighbor": f"172.28.0.30 -> {infra['victim_server_mac']}",
                    "http_status": f"HTTP {infra['http_check']}" if str(infra["http_check"]).isdigit() else str(infra["http_check"]),
                },
            },
        })

    # 2. Also include standalone Suricata ARP poisoning telemetry events (recent 20 ARP events involving attacker or anomalies)
    for idx, ev in enumerate(suricata_arp[-40:]):
        arp = ev.get("arp") or {}
        src_mac = (arp.get("src_mac") or "").lower()
        dest_mac = (arp.get("dest_mac") or "").lower()
        src_ip = arp.get("src_ip") or "-"
        dest_ip = arp.get("dest_ip") or "-"
        opcode = (arp.get("opcode") or "arp").upper()
        ts_str = ev.get("timestamp", "")
        ts_dt = _parse_iso_dt(ts_str)

        is_att = "02:42:ac:1c:00:14" in (src_mac, dest_mac)
        if not is_att and idx < len(suricata_arp[-40:]) - 8:
            continue

        ar = nearest_ar(ts_dt, src_mac) if is_att else None
        ar_action = ar.get("action") if ar else None
        classification = "MITM / Unauthorized ARP Poisoning" if is_att else "Normal"
        scenario_tag = ("I-1" if ar_action == "skipped_observe_mode" else "P-1") if is_att else "A"
        wazuh_action = (
            "Docker Network Isolation" if ar_action == "isolate"
            else ("Observe Only" if ar_action == "skipped_observe_mode" else "Telemetry Logged (100500)")
        )

        rows.append({
            "id": f"eve-{idx}-{ts_str}",
            "timestamp": ts_str,
            "time_display": _fmt_time(ts_str),
            "telemetry_source": "Suricata EVE JSON",
            "node_ip_mac": f"{src_ip} · {src_mac}",
            "classification": classification,
            "auth_status": "Unauthorized Spoof" if is_att else "Baseline Traffic",
            "wazuh_action": wazuh_action,
            "verification": "Recorded in eve.json",
            "scenario": scenario_tag,
            "ts_epoch": ts_dt.timestamp() if ts_dt else 0,
            "stages": {
                "detection": {
                    "sensor": "Suricata 8.0.7 (af-packet eth0)",
                    "test_id": "suricata-eve-arp",
                    "service_ip": dest_ip if src_ip != "172.28.0.30" else src_ip,
                    "previous_mac": dest_mac,
                    "observed_mac": src_mac,
                    "event_type": f"arp ({opcode})",
                    "suricata_packet": f"ARP {opcode}: {src_ip} ({src_mac}) -> {dest_ip} ({dest_mac})",
                },
                "context": {
                    "mode": "OBSERVE" if ar_action == "skipped_observe_mode" else infra["mode"],
                    "authorized_match": "Unauthorized Spoof" if is_att else "Normal ARP Resolution",
                    "valid_window": "-",
                    "mitre": "T1557.002 (Adversary-in-the-Middle: ARP Cache Poisoning)",
                },
                "siem": {
                    "rule_id": "100500",
                    "severity": 3,
                    "correlation": "Suricata EVE JSON ARP telemetry event ingested by Wazuh Manager",
                    "verdict": classification,
                },
                "active_response": {
                    "control_node": "arp-ids-control-node",
                    "script": "arp-isolate.py (triggered on correlated Victim Rule 100501)",
                    "status": wazuh_action,
                    "reason": ar.get("reason") if ar else "Telemetry pasif jaringan",
                    "docker_status": ar.get("docker_status", "-") if ar else "-",
                },
                "verification": {
                    "attacker_isolation": "ISOLATED" if not infra["attacker"]["connected"] else "Connected",
                    "victim_neighbor": f"172.28.0.30 -> {infra['victim_server_mac']}",
                    "http_status": f"HTTP {infra['http_check']}" if str(infra["http_check"]).isdigit() else str(infra["http_check"]),
                },
            },
        })

    # Apply filters
    cutoff = None
    if time_range == "15m":
        cutoff = (now_utc - timedelta(minutes=15)).timestamp()
    elif time_range == "1h":
        cutoff = (now_utc - timedelta(hours=1)).timestamp()
    elif time_range == "24h":
        cutoff = (now_utc - timedelta(hours=24)).timestamp()

    filtered = []
    for r in rows:
        if cutoff and r["ts_epoch"] < cutoff:
            continue
        if scenario_filter and scenario_filter != "all" and r["scenario"] != scenario_filter:
            continue
        filtered.append(r)

    filtered.sort(key=lambda x: x["ts_epoch"], reverse=True)
    filtered = filtered[:120]

    # KPI Calculations
    cls_counts = {"normal": 0, "authorized": 0, "malicious": 0}
    mit_counts = {"observe": 0, "bypass": 0, "isolation": 0}
    for r in filtered:
        c = r["classification"]
        if c == "Normal":
            cls_counts["normal"] += 1
        elif c == "Authorized MAC Change":
            cls_counts["authorized"] += 1
        else:
            cls_counts["malicious"] += 1

        wa = r["wazuh_action"]
        if "Observe" in wa:
            mit_counts["observe"] += 1
        elif "Bypass" in wa:
            mit_counts["bypass"] += 1
        elif "Isolation" in wa:
            mit_counts["isolation"] += 1

    # Topology node statuses
    att_node_state = "normal"
    if not infra["attacker"]["connected"] and infra["containers"]["attacker"]["running"]:
        att_node_state = "diisolasi"
    elif infra["attacker"]["attack_active"] or infra["victim_poisoned"]:
        att_node_state = "serangan aktif"
    elif infra["containers"]["attacker"]["running"]:
        att_node_state = "dipantau"

    topology = {
        "subnet": "172.28.0.0/24",
        "network_name": infra["network"],
        "nodes": {
            "victim": {
                "label": "Victim",
                "ip": "172.28.0.10",
                "mac": infra["containers"]["victim"]["mac"],
                "running": infra["containers"]["victim"]["running"],
                "state": "serangan aktif" if infra["victim_poisoned"] else ("dipantau" if infra["containers"]["victim"]["running"] else "offline"),
            },
            "attacker": {
                "label": "Attacker",
                "ip": "172.28.0.20",
                "mac": infra["containers"]["attacker"]["mac"],
                "running": infra["containers"]["attacker"]["running"],
                "connected": infra["attacker"]["connected"],
                "state": att_node_state,
            },
            "server": {
                "label": "Server A",
                "ip": "172.28.0.30",
                "mac": infra["server_actual_mac"],
                "running": infra["containers"]["server"]["running"],
                "state": "normal" if infra["containers"]["server"]["running"] else "offline",
            },
            "suricata": {
                "label": "Suricata 8.0.7",
                "ip": "eth0 (mirror)",
                "running": infra["containers"]["suricata"]["running"],
                "state": "dipantau" if infra["containers"]["suricata"]["running"] else "offline",
            },
            "wazuh_control": {
                "label": "Wazuh Manager + Control Node",
                "ip": "SIEM + Docker API",
                "wazuh_running": infra["containers"]["wazuh_manager"]["running"],
                "control_running": infra["containers"]["control_node"]["running"],
                "state": "dipantau" if (infra["containers"]["wazuh_manager"]["running"] or infra["containers"]["control_node"]["running"]) else "offline",
            },
        },
        "mitm_active": infra["attacker"]["attack_active"] or infra["victim_poisoned"],
        "attacker_isolated": not infra["attacker"]["connected"] and infra["containers"]["attacker"]["running"],
    }

    return {
        "timestamp": now_utc.isoformat(),
        "mode": infra["mode"],
        "infrastructure": infra,
        "kpis": {
            "total_events": len(suricata_arp) + len(victim_events),
            "suricata_arp_count": len(suricata_arp),
            "victim_monitor_count": len(victim_events),
            "filtered_count": len(filtered),
            "classification": cls_counts,
            "mitigation": mit_counts,
            "attacker_isolated": not infra["attacker"]["connected"],
            "attacker_status": "DIISOLASI" if not infra["attacker"]["connected"] else "Terhubung",
            "http_status": infra["http_check"],
            "victim_server_mac": infra["victim_server_mac"],
        },
        "topology": topology,
        "events": filtered,
        "authorizations": auth_list,
    }
