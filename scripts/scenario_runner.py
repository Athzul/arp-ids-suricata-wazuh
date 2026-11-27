#!/usr/bin/env python3
"""
Linux Scenario Runner for ARP IDS Suricata & Wazuh Lab.
Implements Reset State, Scenario A, N-1, I-1, P-1, and Full Sequence in pure Python
for UI 1 (:5000) and CLI execution on Linux hosts.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.environ.get("ARP_IDS_PROJECT_ROOT", os.path.dirname(SCRIPTS_DIR))
LOGS_DIR = os.path.join(PROJECT_ROOT, "logs")
CONFIG_DIR = os.path.join(PROJECT_ROOT, "config")
EVIDENCE_DIR = os.path.join(PROJECT_ROOT, "evidence")

if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from check_pcap_credentials import extract_credentials_from_pcap
from register_authorization import register_authorization, reload_wazuh_manager_if_running
from cleanup_authorization import cleanup as cleanup_auth
from run_wazuh_logtest import test_log as wazuh_logtest


def run_cmd(cmd, stdin_text=None, check=False):
    proc = subprocess.run(
        cmd,
        cwd=PROJECT_ROOT,
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stderr}")
    return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()


def set_mode_file(mode):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    with open(os.path.join(CONFIG_DIR, "mode.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(mode.strip().upper() + "\n")


def record_check(results, name, passed, details):
    status = "PASS" if passed else "FAIL"
    results.append({"name": name, "status": status, "details": details})
    print(f"[{status}] {name} - {details}", flush=True)


def reset_state(quiet=False):
    if not quiet:
        print("=== RESETTING LAB STATE TO CLEAN BASELINE ===", flush=True)
        print("1. Stopping any attack processes on attacker...", flush=True)
    run_cmd(["docker", "exec", "arp-ids-attacker", "python3", "/app/mitm_attack.py", "--action", "stop"])
    run_cmd(["docker", "exec", "arp-ids-attacker", "pkill", "-f", "python3.*mitm"])
    run_cmd(["docker", "exec", "arp-ids-attacker", "pkill", "-f", "tcpdump"])

    if not quiet:
        print("2. Restoring attacker network connectivity...", flush=True)
    run_cmd(["docker", "exec", "arp-ids-control-node", "python3", "/usr/local/bin/arp-isolate.py", "--action", "restore"])

    if not quiet:
        print("3. Resetting authorizations to initial baseline...", flush=True)
    cleanup_auth(reset_all=True)

    if not quiet:
        print("4. Ensuring baseline Server A (172.28.0.30, 02:42:ac:1c:00:1e) is active...", flush=True)
    _, running, _ = run_cmd(["docker", "inspect", "-f", "{{.State.Running}}", "arp-ids-server"])
    _, cur_mac, _ = run_cmd(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.MacAddress}}{{end}}", "arp-ids-server"])
    if running != "true" or cur_mac != "02:42:ac:1c:00:1e":
        run_cmd(["docker", "rm", "-f", "arp-ids-server"])
        run_cmd(["docker", "compose", "up", "-d", "server-a"])
        time.sleep(2)

    run_cmd(["docker", "compose", "up", "-d", "victim", "attacker", "server-a", "victim-client", "suricata", "victim-monitor", "control-node", "evebox"])
    time.sleep(1)

    mode_file = os.path.join(CONFIG_DIR, "mode.txt")
    if not os.path.exists(mode_file):
        set_mode_file("ENFORCE")

    if not quiet:
        print("5. Flushing ARP caches across all lab containers...", flush=True)
    for c in ("arp-ids-victim", "arp-ids-attacker", "arp-ids-server"):
        run_cmd(["docker", "exec", c, "ip", "neigh", "flush", "all", "dev", "eth0"])

    if not quiet:
        print("6. Verifying baseline HTTP connectivity...", flush=True)
    _, http_code, _ = run_cmd(["docker", "exec", "arp-ids-victim", "curl", "-sS", "-m", "3", "-o", "/dev/null", "-w", "%{http_code}", "http://172.28.0.30/"])
    _, neigh, _ = run_cmd(["docker", "exec", "arp-ids-victim", "ip", "neigh", "show", "172.28.0.30"])
    if not quiet:
        print(f"HTTP Code: {http_code}", flush=True)
        print(f"Victim neighbor: {neigh}", flush=True)
        if http_code == "200":
            print("RESET COMPLETED SUCCESSFULLY: LAB IS IN PRISTINE BASELINE STATE", flush=True)
        else:
            print(f"WARNING: HTTP connectivity check returned {http_code}", flush=True)
    return 0


def run_scenario_a(skip_reset=False):
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    ev_dir = os.path.join(EVIDENCE_DIR, "A", ts)
    os.makedirs(ev_dir, exist_ok=True)
    results = []

    print("=== RUNNING SCENARIO A: BASELINE NORMAL ===", flush=True)
    set_mode_file("NORMAL")

    ar_log = os.path.join(LOGS_DIR, "active-responses.log")
    init_lines = sum(1 for _ in open(ar_log, "r", encoding="utf-8", errors="replace")) if os.path.exists(ar_log) else 0

    if not skip_reset:
        print("Step 1: Ensuring clean baseline state...", flush=True)
        reset_state(quiet=True)

    print("Step 2: Testing HTTP access from Victim to Server A (172.28.0.30)...", flush=True)
    _, http_code, _ = run_cmd(["docker", "exec", "arp-ids-victim", "curl", "-sS", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}", "http://172.28.0.30/"])
    with open(os.path.join(ev_dir, "http_result.txt"), "w", encoding="utf-8") as f:
        f.write(f"HTTP_STATUS={http_code}\n")
    record_check(results, "HTTP access to Server A", http_code == "200", f"HTTP code: {http_code}")

    print("Step 3: Checking Victim ARP cache against trusted binding...", flush=True)
    _, arp_out, _ = run_cmd(["docker", "exec", "arp-ids-victim", "ip", "neigh", "show", "172.28.0.30"])
    with open(os.path.join(ev_dir, "victim_arp.txt"), "w", encoding="utf-8") as f:
        f.write(arp_out + "\n")
    trusted_mac = "02:42:ac:1c:00:1e"
    record_check(results, "Victim ARP mapping matches trusted binding", trusted_mac in arp_out, f"Neighbor: {arp_out} (expected {trusted_mac})")

    _, att_out, att_err = run_cmd(["docker", "exec", "arp-ids-control-node", "python3", "/usr/local/bin/arp-isolate.py", "--action", "status"])
    att_status = att_out or att_err
    with open(os.path.join(ev_dir, "attacker_status.json"), "w", encoding="utf-8") as f:
        f.write(att_status + "\n")
    record_check(results, "Attacker connected (no unnecessary isolation)", '"connected": true' in att_status, att_status)

    new_iso = False
    if os.path.exists(ar_log):
        with open(ar_log, "r", encoding="utf-8", errors="replace") as f:
            added = f.readlines()[init_lines:]
            new_iso = any('"action":"isolate"' in line or '"action": "isolate"' in line for line in added)
    record_check(results, "No security isolation triggered during test", not new_iso, f"New isolation in log: {new_iso}")

    failed = [r for r in results if r["status"] == "FAIL"]
    print(f"\n=== SCENARIO A SUMMARY ===\nEvidence stored at: {ev_dir}", flush=True)
    print("RESULT: PASS" if not failed else f"RESULT: FAIL ({len(failed)} checks failed)", flush=True)
    return 0 if not failed else 1


def run_scenario_n1(test_id="", service_ip="172.28.0.30", old_mac="02:42:ac:1c:00:1e", new_mac="02:42:ac:1c:00:28", valid_minutes=30):
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    test_id = test_id or f"scenario-n1-{ts}"
    ev_dir = os.path.join(EVIDENCE_DIR, "N-1", ts)
    os.makedirs(ev_dir, exist_ok=True)
    results = []

    print("=== RUNNING SCENARIO N-1: AUTHORIZED SERVER REDEPLOYMENT ===", flush=True)
    set_mode_file("ENFORCE")

    print(f"Step 1: Registering authorization for {service_ip} ({old_mac} -> {new_mac}, duration={valid_minutes}m)...", flush=True)
    entry = register_authorization(test_id=test_id, service_ip=service_ip, old_mac=old_mac, new_mac=new_mac, duration_minutes=valid_minutes)
    reload_wazuh_manager_if_running()
    with open(os.path.join(ev_dir, "authorization-registration.json"), "w", encoding="utf-8") as f:
        json.dump(entry, f, indent=2)
    record_check(results, "Authorization pre-registration", True, f"Pre-registered test_id={test_id} with new_mac={new_mac}")

    print("Step 2: Checking baseline services...", flush=True)
    run_cmd(["docker", "rm", "-f", "arp-ids-server"])
    run_cmd(["docker", "compose", "up", "-d", "victim", "attacker", "server-a", "suricata", "victim-monitor", "control-node"])
    time.sleep(2)

    _, init_http, _ = run_cmd(["docker", "exec", "arp-ids-victim", "curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", f"http://{service_ip}/"])
    record_check(results, "Initial HTTP connectivity", init_http == "200", f"HTTP code: {init_http}")

    print(f"Step 3: Redeploying Server A with new MAC {new_mac}...", flush=True)
    run_cmd(["docker", "stop", "arp-ids-server"])
    run_cmd(["docker", "rm", "arp-ids-server"])
    run_cmd([
        "docker", "run", "-d",
        "--name", "arp-ids-server",
        "--network", "arp-ids-suricata-wazuh-lab_suricata-net",
        "--ip", service_ip,
        "--mac-address", new_mac,
        "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
        "-e", "HMAC_SECRET=demo-hmac-secret-local-only",
        "arp-ids-suricata-wazuh-lab-server:latest",
        "--server-id", "server-a", "--active"
    ])
    time.sleep(2)
    _, srv_run, _ = run_cmd(["docker", "inspect", "-f", "{{.State.Running}}", "arp-ids-server"])
    record_check(results, "Server A redeployment running", srv_run == "true", f"Container arp-ids-server running={srv_run}")

    print("Step 4: Triggering victim communication with redeployed Server A...", flush=True)
    run_cmd(["docker", "exec", "arp-ids-victim", "ip", "neigh", "del", service_ip, "dev", "eth0"])
    _, http_after, _ = run_cmd(["docker", "exec", "arp-ids-victim", "curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", f"http://{service_ip}/"])
    record_check(results, "HTTP access after redeployment", http_after == "200", f"HTTP code: {http_after}")

    _, neigh_after, _ = run_cmd(["docker", "exec", "arp-ids-victim", "ip", "neigh", "show", service_ip])
    record_check(results, "Victim ARP cache updated to new MAC", new_mac in neigh_after, f"Neighbor: {neigh_after}")

    time.sleep(2)
    clean_new = new_mac.lower().replace(":", "").replace("-", "")
    expected_auth_key = f"{service_ip}_{clean_new}"
    n1_event = None
    v_arp_log = os.path.join(LOGS_DIR, "victim-arp.json")
    if os.path.exists(v_arp_log):
        with open(v_arp_log, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    ev = json.loads(line.strip())
                    if ev.get("observed_mac") == new_mac:
                        n1_event = ev
                except Exception:
                    pass
    record_check(
        results,
        "Monitor logged new MAC change with auth_key",
        n1_event is not None and n1_event.get("auth_key") == expected_auth_key,
        f"Observed MAC: {n1_event.get('observed_mac') if n1_event else None}, auth_key: {n1_event.get('auth_key') if n1_event else None}",
    )

    print("Step 6: Verifying Wazuh CDB rule evaluation for authorized event...", flush=True)
    logtest_res = wazuh_logtest(json.dumps(n1_event))
    with open(os.path.join(ev_dir, "wazuh-logtest-authorized.txt"), "w", encoding="utf-8") as f:
        f.write(logtest_res.get("raw_output", ""))
    r100502 = logtest_res.get("rule_id") == "100502"
    no_100501 = "id: '100501'" not in logtest_res.get("raw_output", "")
    record_check(results, "Wazuh matches authorized Rule 100502", r100502, f"Rule 100502 triggered: {r100502}")
    record_check(results, "Wazuh does NOT trigger untrusted Rule 100501", no_100501, f"Rule 100501 absent: {no_100501}")

    _, att_out, _ = run_cmd(["docker", "exec", "arp-ids-control-node", "python3", "/usr/local/bin/arp-isolate.py", "--action", "status"])
    record_check(results, "Attacker not isolated (no false positive)", '"connected": true' in att_out, att_out)

    print("Step 8: Running negative control with unlisted MAC 02:42:ac:1c:00:99...", flush=True)
    fake_unauth = json.dumps({
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "event_type": "untrusted_arp_mapping",
        "interface": "eth0",
        "service_ip": service_ip,
        "observed_mac": "02:42:ac:1c:00:99",
        "auth_key": f"{service_ip}_0242ac1c0099",
    })
    neg_res = wazuh_logtest(fake_unauth)
    with open(os.path.join(ev_dir, "wazuh-logtest-unauthorized.txt"), "w", encoding="utf-8") as f:
        f.write(neg_res.get("raw_output", ""))
    neg_ok = neg_res.get("rule_id") == "100501"
    record_check(results, "Negative control: Unlisted MAC triggers Rule 100501", neg_ok, f"Rule 100501 triggered: {neg_ok}")

    failed = [r for r in results if r["status"] == "FAIL"]
    print(f"\n=== SCENARIO N-1 SUMMARY ===\nEvidence stored at: {ev_dir}", flush=True)
    print("RESULT: PASS" if not failed else f"RESULT: FAIL ({len(failed)} checks failed)", flush=True)
    return 0 if not failed else 1


def run_scenario_i1(skip_reset=False):
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    ev_dir = os.path.join(EVIDENCE_DIR, "I-1", ts)
    os.makedirs(ev_dir, exist_ok=True)
    pcap_container = f"/evidence/I-1/{ts}/mitm.pcap"
    pcap_host = os.path.join(ev_dir, "mitm.pcap")
    results = []

    print("=== RUNNING SCENARIO I-1: CREDENTIAL EXPOSURE (OBSERVE MODE) ===", flush=True)
    if not skip_reset:
        print("Step 1: Ensuring clean baseline state...", flush=True)
        reset_state(quiet=True)

    print("Step 2: Configuring Control Node & Wazuh Active Response to OBSERVE mode...", flush=True)
    set_mode_file("OBSERVE")
    run_cmd(["docker", "exec", "arp-ids-control-node", "python3", "/usr/local/bin/arp-isolate.py", "--action", "status", "--mode", "OBSERVE"])

    print("Step 3: Launching Attacker MITM ARP poisoning and packet capture...", flush=True)
    run_cmd(["docker", "exec", "-d", "arp-ids-attacker", "python3", "/app/mitm_attack.py", "--action", "start", "--pcap-file", pcap_container])
    time.sleep(2)

    _, v_neigh, _ = run_cmd(["docker", "exec", "arp-ids-victim", "ip", "neigh", "show", "172.28.0.30"])
    with open(os.path.join(ev_dir, "victim_arp_poisoned.txt"), "w", encoding="utf-8") as f:
        f.write(v_neigh + "\n")
    record_check(results, "Victim ARP cache poisoned to Attacker MAC", "02:42:ac:1c:00:14" in v_neigh, f"Neighbor: {v_neigh}")

    print("Step 4: Victim transmits dummy credentials via HTTP POST /login...", flush=True)
    _, login_out, login_err = run_cmd(["docker", "exec", "arp-ids-victim", "curl", "-sS", "-X", "POST", "-d", "username=demo_user&password=DummyPass123!", "http://172.28.0.30/login"])
    login_str = login_out or login_err
    with open(os.path.join(ev_dir, "login_response.json"), "w", encoding="utf-8") as f:
        f.write(login_str + "\n")
    record_check(results, "Victim login request successful via MITM path", '"accepted"' in login_str, f"Response: {login_str}")

    print("Step 5: Stopping MITM attack and stopping packet capture...", flush=True)
    time.sleep(1)
    _, stop_out, _ = run_cmd(["docker", "exec", "arp-ids-attacker", "python3", "/app/mitm_attack.py", "--action", "stop"])
    with open(os.path.join(ev_dir, "attack_stop.json"), "w", encoding="utf-8") as f:
        f.write(stop_out + "\n")
    time.sleep(1)

    print("Step 6: Inspecting PCAP file for exposed dummy credentials...", flush=True)
    cred_res = extract_credentials_from_pcap(pcap_host)
    with open(os.path.join(ev_dir, "pcap_inspection.json"), "w", encoding="utf-8") as f:
        json.dump(cred_res, f, indent=2)
    bm = cred_res.get("best_match", {}) if cred_res.get("found") else {}
    pcap_ok = bool(cred_res.get("found")) and bm.get("extracted_username") == "demo_user" and bm.get("extracted_password") == "DummyPass123!"
    record_check(results, "Plaintext dummy credentials captured in PCAP", pcap_ok, f"user={bm.get('extracted_username')}, pass={bm.get('extracted_password')}")

    print("Step 7: Verifying Attacker remains connected (OBSERVE mode)...", flush=True)
    _, att_out, _ = run_cmd(["docker", "exec", "arp-ids-control-node", "python3", "/usr/local/bin/arp-isolate.py", "--action", "status"])
    with open(os.path.join(ev_dir, "attacker_status.json"), "w", encoding="utf-8") as f:
        f.write(att_out + "\n")
    record_check(results, "Attacker not isolated during impact observation", '"connected": true' in att_out, att_out)

    failed = [r for r in results if r["status"] == "FAIL"]
    print(f"\n=== SCENARIO I-1 SUMMARY ===\nEvidence stored at: {ev_dir}", flush=True)
    print("RESULT: PASS" if not failed else f"RESULT: FAIL ({len(failed)} checks failed)", flush=True)
    return 0 if not failed else 1


def run_scenario_p1(skip_reset=False):
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    ev_dir = os.path.join(EVIDENCE_DIR, "P-1", ts)
    os.makedirs(ev_dir, exist_ok=True)
    results = []
    attacker_mac = "02:42:ac:1c:00:14"

    print("=== RUNNING SCENARIO P-1: UNAUTHORIZED ARP POISONING (ENFORCE MODE) ===", flush=True)
    if not skip_reset:
        print("Step 1: Ensuring clean baseline state...", flush=True)
        reset_state(quiet=True)

    print("Step 2: Configuring Control Node & Wazuh Active Response to ENFORCE mode...", flush=True)
    set_mode_file("ENFORCE")
    run_cmd(["docker", "exec", "arp-ids-control-node", "python3", "/usr/local/bin/arp-isolate.py", "--action", "status", "--mode", "ENFORCE"])

    eve_log = os.path.join(LOGS_DIR, "eve.json")
    v_arp_log = os.path.join(LOGS_DIR, "victim-arp.json")
    init_eve = sum(1 for _ in open(eve_log, "r", encoding="utf-8", errors="replace")) if os.path.exists(eve_log) else 0
    init_arp = sum(1 for _ in open(v_arp_log, "r", encoding="utf-8", errors="replace")) if os.path.exists(v_arp_log) else 0

    print("Step 4: Attacker sends unauthorized ARP poisoning against 172.28.0.30...", flush=True)
    run_cmd(["docker", "exec", "arp-ids-attacker", "python3", "/app/mitm_attack.py", "--action", "poison-once", "--victim-ip", "172.28.0.10", "--server-ip", "172.28.0.30"])
    time.sleep(2)

    _, v_neigh, _ = run_cmd(["docker", "exec", "arp-ids-victim", "ip", "neigh", "show", "172.28.0.30"])
    with open(os.path.join(ev_dir, "victim_arp_poisoned.txt"), "w", encoding="utf-8") as f:
        f.write(v_neigh + "\n")
    record_check(results, "Victim ARP cache poisoned with unauthorized MAC", attacker_mac in v_neigh, f"Neighbor: {v_neigh}")

    print("Step 5: Verifying Suricata telemetry...", flush=True)
    time.sleep(2)
    suri_arp = None
    if os.path.exists(eve_log):
        with open(eve_log, "r", encoding="utf-8", errors="replace") as f:
            for line in f.readlines()[init_eve:]:
                try:
                    ev = json.loads(line.strip())
                    arp = ev.get("arp") or {}
                    if ev.get("event_type") == "arp" and attacker_mac in (arp.get("src_mac"), arp.get("dest_mac")):
                        suri_arp = ev
                except Exception:
                    pass
    with open(os.path.join(ev_dir, "suricata_eve_alert.json"), "w", encoding="utf-8") as f:
        json.dump(suri_arp, f)
    record_check(results, "Suricata recorded ARP poisoning event in eve.json", suri_arp is not None, f"Suricata ARP: {suri_arp.get('arp') if suri_arp else None}")

    print("Step 6: Verifying Victim ARP Monitor detection...", flush=True)
    untrusted_ev = None
    if os.path.exists(v_arp_log):
        with open(v_arp_log, "r", encoding="utf-8", errors="replace") as f:
            for line in f.readlines()[init_arp:]:
                try:
                    ev = json.loads(line.strip())
                    if ev.get("observed_mac") == attacker_mac:
                        untrusted_ev = ev
                except Exception:
                    pass
    with open(os.path.join(ev_dir, "victim_arp_alert.json"), "w", encoding="utf-8") as f:
        json.dump(untrusted_ev, f)
    record_check(results, "Victim ARP Monitor logged untrusted mapping", untrusted_ev is not None, f"Observed: {untrusted_ev.get('observed_mac') if untrusted_ev else None}")

    print("Step 7: Verifying Wazuh SIEM evaluation (Rule 100501)...", flush=True)
    logtest_input = json.dumps(untrusted_ev or {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "event_type": "untrusted_arp_mapping",
        "interface": "eth0",
        "service_ip": "172.28.0.30",
        "observed_mac": attacker_mac,
        "auth_key": "172.28.0.30_0242ac1c0014",
    })
    lt_res = wazuh_logtest(logtest_input)
    with open(os.path.join(ev_dir, "wazuh_logtest.txt"), "w", encoding="utf-8") as f:
        f.write(lt_res.get("raw_output", ""))
    r100501 = lt_res.get("rule_id") == "100501"
    record_check(results, "Wazuh SIEM generated alert Rule 100501 (Level 10)", r100501, f"Rule 100501 matched: {r100501}")

    print("Step 8: Executing Active Response Isolation via Control Node...", flush=True)
    ar_payload = json.dumps({
        "command": "add",
        "parameters": {
            "alert": {
                "rule": {"id": 100501, "level": 10},
                "data": {"service_ip": "172.28.0.30", "observed_mac": attacker_mac, "event_type": "untrusted_arp_mapping"},
            }
        },
    })
    _, ar_out, ar_err = run_cmd(["docker", "exec", "-i", "arp-ids-control-node", "python3", "/usr/local/bin/arp-isolate.py"], stdin_text=ar_payload + "\n")
    ar_str = ar_out or ar_err
    with open(os.path.join(ev_dir, "active_response_output.json"), "w", encoding="utf-8") as f:
        f.write(ar_str + "\n")
    record_check(results, "Control Node processed Active Response isolation command", '"error": 0' in ar_str, ar_str)

    print("Step 9: Verifying Attacker container isolation...", flush=True)
    _, att_out, _ = run_cmd(["docker", "exec", "arp-ids-control-node", "python3", "/usr/local/bin/arp-isolate.py", "--action", "status"])
    with open(os.path.join(ev_dir, "attacker_status_isolated.json"), "w", encoding="utf-8") as f:
        f.write(att_out + "\n")
    record_check(results, "Attacker successfully isolated from lab network", '"connected": false' in att_out or '"isolated"' in att_out, att_out)

    print("Step 10: Testing Victim connectivity restoration to Server A...", flush=True)
    run_cmd(["docker", "exec", "arp-ids-victim", "ip", "neigh", "del", "172.28.0.30", "dev", "eth0"])
    _, rest_http, _ = run_cmd(["docker", "exec", "arp-ids-victim", "curl", "-sS", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}", "http://172.28.0.30/"])
    with open(os.path.join(ev_dir, "restored_http_result.txt"), "w", encoding="utf-8") as f:
        f.write(f"RESTORED_HTTP={rest_http}\n")
    record_check(results, "Victim connectivity to Server A restored (HTTP 200)", rest_http == "200", f"Restored HTTP code: {rest_http}")

    failed = [r for r in results if r["status"] == "FAIL"]
    print(f"\n=== SCENARIO P-1 SUMMARY ===\nEvidence stored at: {ev_dir}", flush=True)
    print("RESULT: PASS" if not failed else f"RESULT: FAIL ({len(failed)} checks failed)", flush=True)
    return 0 if not failed else 1


def main():
    parser = argparse.ArgumentParser(description="Cross-Platform Scenario Runner")
    parser.add_argument("scenario", choices=["reset", "a", "n1", "i1", "p1", "all"])
    parser.add_argument("--test-id", default="")
    parser.add_argument("--service-ip", default="172.28.0.30")
    parser.add_argument("--old-mac", default="02:42:ac:1c:00:1e")
    parser.add_argument("--new-mac", default="02:42:ac:1c:00:28")
    parser.add_argument("--duration", type=int, default=30)
    args = parser.parse_args()

    if args.scenario == "reset":
        sys.exit(reset_state())
    elif args.scenario == "a":
        sys.exit(run_scenario_a())
    elif args.scenario == "n1":
        sys.exit(run_scenario_n1(args.test_id, args.service_ip, args.old_mac, args.new_mac, args.duration))
    elif args.scenario == "i1":
        sys.exit(run_scenario_i1())
    elif args.scenario == "p1":
        sys.exit(run_scenario_p1())
    elif args.scenario == "all":
        rc = 0
        rc |= reset_state()
        rc |= run_scenario_a()
        rc |= run_scenario_n1()
        rc |= reset_state()
        rc |= run_scenario_i1()
        rc |= reset_state()
        rc |= run_scenario_p1()
        sys.exit(0 if rc == 0 else 1)


if __name__ == "__main__":
    main()
