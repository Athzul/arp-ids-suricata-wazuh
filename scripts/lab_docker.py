#!/usr/bin/env python3
"""Helper interaksi Docker Engine & container lab ARP-IDS."""

import json
import os
import re
import subprocess
import time

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.environ.get("ARP_IDS_PROJECT_ROOT", os.path.dirname(SCRIPTS_DIR))
LAB_NETWORK = "arp-ids-suricata-wazuh-lab_suricata-net"
BASELINE_SERVER_MAC = "02:42:ac:1c:00:1e"
ATTACKER_MAC = "02:42:ac:1c:00:14"
SERVICE_IP = "172.28.0.30"


def run_cmd(cmd, stdin_text=None):
    proc = subprocess.run(
        cmd,
        cwd=PROJECT_ROOT,
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()


def exec_container(container, args, detach=False):
    cmd = ["docker", "exec"] + (["-d"] if detach else []) + [container] + list(args)
    return run_cmd(cmd)


def is_attacker_connected():
    rc, out, _ = run_cmd([
        "docker", "network", "inspect", LAB_NETWORK,
        "--format", "{{range .Containers}}{{.Name}} {{end}}",
    ])
    return rc == 0 and "arp-ids-attacker" in out.split()


def wait_attacker_isolated(timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not is_attacker_connected():
            return True
        time.sleep(1.0)
    return False


def get_victim_neighbor(ip=SERVICE_IP):
    _, out, _ = exec_container("arp-ids-victim", ["ip", "neigh", "show", ip])
    m = re.search(r"lladdr\s+([0-9a-fA-F:]{17})", out)
    return (m.group(1).lower() if m else "unknown"), out


def victim_http_get(url=f"http://{SERVICE_IP}/"):
    _, code, _ = exec_container(
        "arp-ids-victim",
        ["curl", "-sS", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}", url],
    )
    return code or "000"


def victim_dummy_login(test_id):
    rc, out, err = exec_container(
        "arp-ids-victim-client",
        ["python3", "/app/client.py", "login", "--test-id", test_id],
    )
    return rc == 0, out or err


def flush_lab_arp_caches():
    for cname in ("arp-ids-victim", "arp-ids-attacker", "arp-ids-server"):
        exec_container(cname, ["ip", "neigh", "flush", "all", "dev", "eth0"])


def stop_attacker_processes():
    exec_container("arp-ids-attacker", ["python3", "/app/mitm_attack.py", "--action", "stop"])
    exec_container("arp-ids-attacker", ["pkill", "-f", "python3.*mitm"])
    exec_container("arp-ids-attacker", ["pkill", "-f", "tcpdump"])


def clear_control_node_ar_timers():
    exec_container(
        "arp-ids-control-node",
        ["/var/ossec/bin/wazuh-control", "restart"],
    )
    # Tunggu agent control-node kembali Active di manager agar AR langsung siap
    deadline = time.time() + 20
    while time.time() < deadline:
        rc, out, _ = run_cmd([
            "docker", "exec", "single-node-wazuh.manager-1",
            "/var/ossec/bin/agent_control", "-l",
        ])
        if rc == 0 and any("control-node" in line and "Active" in line for line in out.splitlines()):
            return
        time.sleep(1.5)


def restore_attacker_network(test_id="reset"):
    exec_container(
        "arp-ids-control-node",
        ["python3", "/usr/local/bin/arp-isolate.py", "--action", "restore", "--test-id", test_id],
    )
    clear_control_node_ar_timers()


def ensure_server_mac(target_mac=BASELINE_SERVER_MAC, service_ip=SERVICE_IP):
    _, running, _ = run_cmd(["docker", "inspect", "-f", "{{.State.Running}}", "arp-ids-server"])
    _, cur_mac, _ = run_cmd([
        "docker", "inspect", "-f",
        "{{range .NetworkSettings.Networks}}{{.MacAddress}}{{end}}",
        "arp-ids-server",
    ])
    if running == "true" and cur_mac.lower() == target_mac.lower():
        return True
    run_cmd(["docker", "rm", "-f", "arp-ids-server"])
    if target_mac.lower() == BASELINE_SERVER_MAC:
        run_cmd(["docker", "compose", "up", "-d", "server-a"])
    else:
        run_cmd([
            "docker", "run", "-d",
            "--name", "arp-ids-server",
            "--network", LAB_NETWORK,
            "--ip", service_ip,
            "--mac-address", target_mac,
            "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
            "-e", "HMAC_SECRET=demo-hmac-secret-local-only",
            "arp-ids-suricata-wazuh-lab-server:latest",
            "--server-id", "server-a", "--active",
        ])
    time.sleep(2)
    _, ok, _ = run_cmd(["docker", "inspect", "-f", "{{.State.Running}}", "arp-ids-server"])
    return ok == "true"


def ensure_lab_services_up():
    run_cmd([
        "docker", "compose", "up", "-d",
        "victim", "attacker", "server-a", "victim-client",
        "suricata", "victim-monitor", "suricata-sensor",
        "victim-arp-monitor", "control-node",
    ])
    time.sleep(1.5)


def write_scenario_state(test_id, scenario, mode):
    cfg_dir = os.path.join(PROJECT_ROOT, "config")
    os.makedirs(cfg_dir, exist_ok=True)
    with open(os.path.join(cfg_dir, "mode.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(mode.strip().upper() + "\n")
    with open(os.path.join(cfg_dir, "scenario.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump({"test_id": test_id, "scenario": scenario, "mode": mode.strip().upper()}, f, indent=2)
