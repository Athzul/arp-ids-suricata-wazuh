#!/usr/bin/env python3
"""
ARP Active Response & Isolation Handler
Integrates with Wazuh Active Response protocol (stdin JSON) and provides CLI control.
Interacts with the Docker Engine API via Python SDK (docker.from_env()) over Linux
/var/run/docker.sock, with a stdlib Unix-socket fallback when running inside minimal
stock containers that lack the docker Python package.
"""

import argparse
import http.client
import json
import os
import socket
import sys
from datetime import datetime, timezone

try:
    import docker
    from docker.errors import APIError as DockerAPIError
    from docker.errors import NotFound as DockerNotFound
except ImportError:
    docker = None
    DockerAPIError = Exception
    DockerNotFound = Exception

DOCKER_SOCKET = os.environ.get("DOCKER_SOCKET", "/var/run/docker.sock")
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_LOG_FILE = (
    "/var/log/active-responses.log"
    if os.path.isdir("/var/log") and os.name != "nt"
    else os.path.join(PROJECT_ROOT, "logs", "active-responses.log")
)
LOG_FILE = os.environ.get("AR_LOG_FILE", DEFAULT_LOG_FILE)
CONFIG_DIRS = [
    os.environ.get("CONFIG_DIR", ""),
    "/var/lib/arp-ids",
    "/config",
    os.path.join(PROJECT_ROOT, "config"),
    "./config",
]

# Strict allowlist of targets that may be isolated
ALLOWED_TARGET_CONTAINERS = {"arp-ids-attacker", "attacker"}
ALLOWED_TARGET_IPS = {"172.28.0.20"}
ALLOWED_TARGET_MACS = {"02:42:ac:1c:00:14"}

# Forbidden / Protected entities - MUST NEVER BE TOUCHED
PROTECTED_CONTAINERS = {
    "arp-ids-victim", "victim",
    "arp-ids-server", "server-a", "server",
    "arp-ids-control-node", "control-node",
    "arp-ids-suricata", "suricata",
    "arp-ids-victim-monitor", "victim-monitor",
    "arp-ids-victim-client", "victim-client",
    "wazuh.manager", "wazuh.indexer", "wazuh.dashboard", "wazuh.agent"
}
PROTECTED_IPS = {"172.28.0.10", "172.28.0.30"}
PROTECTED_MACS = {"02:42:ac:1c:00:0a", "02:42:ac:1c:00:1e"}

DEFAULT_NETWORK_KEYWORD = "suricata-net"
ATTACKER_IP = "172.28.0.20"
ATTACKER_MAC = "02:42:ac:1c:00:14"
ATTACKER_CONTAINER = "arp-ids-attacker"
VALID_MODES = ("NORMAL", "OBSERVE", "ENFORCE")


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path, timeout=10):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.socket_path)


def utc_now_str():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def log_event(entry):
    os.makedirs(os.path.dirname(os.path.abspath(LOG_FILE)), exist_ok=True)
    with open(LOG_FILE, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, separators=(",", ":")) + "\n")


def _get_docker_client():
    if docker is None:
        return None
    return docker.from_env()


def docker_request(method, path, body=None):
    if not os.path.exists(DOCKER_SOCKET):
        raise FileNotFoundError(f"Docker socket not found at {DOCKER_SOCKET}")
    conn = UnixHTTPConnection(DOCKER_SOCKET)
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data else {}
    conn.request(method, path, body=data, headers=headers)
    resp = conn.getresponse()
    raw = resp.read()
    status = resp.status
    conn.close()
    try:
        content = json.loads(raw.decode()) if raw else {}
    except Exception:
        content = {"raw": raw.decode(errors="replace")}
    return status, content


def find_lab_network():
    client = _get_docker_client()
    if client is not None:
        try:
            for net in client.networks.list():
                if DEFAULT_NETWORK_KEYWORD in (net.name or ""):
                    return net.id, net.name
        finally:
            client.close()
        raise RuntimeError(f"No network matching keyword '{DEFAULT_NETWORK_KEYWORD}' found")

    status, networks = docker_request("GET", "/networks")
    if status != 200 or not isinstance(networks, list):
        raise RuntimeError(f"Failed to query networks from Docker API: status={status}")
    for net in networks:
        name = net.get("Name", "")
        if DEFAULT_NETWORK_KEYWORD in name:
            return net.get("Id"), name
    raise RuntimeError(f"No network matching keyword '{DEFAULT_NETWORK_KEYWORD}' found")


def is_container_connected(container_name, network_id=None):
    client = _get_docker_client()
    if client is not None:
        try:
            if not network_id:
                network_id, _ = find_lab_network()
            net = client.networks.get(network_id)
            net.reload()
            containers = (net.attrs or {}).get("Containers", {}) or {}
            for _, cinfo in containers.items():
                cname = cinfo.get("Name", "")
                if cname == container_name or container_name in cname:
                    return True
            return False
        finally:
            client.close()

    if not network_id:
        network_id, _ = find_lab_network()
    status, net_info = docker_request("GET", f"/networks/{network_id}")
    if status != 200:
        return False
    containers = net_info.get("Containers", {})
    for _, cinfo in containers.items():
        if cinfo.get("Name") == container_name or container_name in cinfo.get("Name", ""):
            return True
    return False


def get_current_mode():
    # 1. Explicit CLI override takes highest precedence
    override = os.environ.get("ARP_IDS_MODE_OVERRIDE", "").strip().upper()
    if override in VALID_MODES:
        return override

    # 2. Persistent mode file (shared between UI, host scripts, control-node, and wazuh.manager)
    for base in CONFIG_DIRS:
        if not base:
            continue
        mode_file = os.path.join(base, "mode.txt")
        if os.path.isfile(mode_file):
            try:
                with open(mode_file, "r", encoding="utf-8") as f:
                    content = f.read().strip().upper()
                    if content in VALID_MODES:
                        return content
            except Exception:
                pass

    # 3. Environment variable fallback
    mode = os.environ.get("ARP_IDS_MODE", "").strip().upper()
    if mode in VALID_MODES:
        return mode
    return "ENFORCE"


def check_authorized_mac(service_ip, observed_mac):
    """
    Second-layer defense check against authorized-changes.json.
    Returns (is_authorized, reason).
    """
    cleaned_observed = observed_mac.lower().replace(":", "").replace("-", "")
    for base in CONFIG_DIRS:
        if not base:
            continue
        auth_file = os.path.join(base, "authorized-changes.json")
        if os.path.isfile(auth_file):
            try:
                with open(auth_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    entries = data.get("authorizations", []) if isinstance(data, dict) else data
                    now_utc = datetime.now(timezone.utc)
                    for entry in entries:
                        entry_ip = entry.get("service_ip", "")
                        entry_mac = entry.get("new_mac", "").lower().replace(":", "").replace("-", "")
                        valid_from = entry.get("valid_from")
                        valid_until = entry.get("valid_until")
                        if entry_ip == service_ip and entry_mac == cleaned_observed:
                            if valid_from and valid_until:
                                try:
                                    dt_from = datetime.fromisoformat(valid_from.replace("Z", "+00:00"))
                                    dt_until = datetime.fromisoformat(valid_until.replace("Z", "+00:00"))
                                    if dt_from <= now_utc <= dt_until:
                                        return True, f"Matched authorization test_id={entry.get('test_id')} (active time window)"
                                    return False, f"Matched authorization test_id={entry.get('test_id')} but outside valid window ({valid_from} - {valid_until})"
                                except Exception as te:
                                    return True, f"Matched authorization test_id={entry.get('test_id')} (date parse error: {te})"
                            return True, f"Matched authorization test_id={entry.get('test_id')}"
            except Exception as e:
                return False, f"Error reading authorized-changes.json: {e}"
    return False, "No matching authorization entry found"


def isolate_attacker(reason="Active Response isolation"):
    network_id, network_name = find_lab_network()
    client = _get_docker_client()
    if client is not None:
        status = 200
        success = False
        try:
            net = client.networks.get(network_id)
            net.disconnect(ATTACKER_CONTAINER, force=True)
            success = True
        except DockerAPIError as e:
            msg = str(e).lower()
            status = getattr(e, "status_code", 500) or 500
            if "not connected" in msg or status == 404:
                success = True
        finally:
            client.close()
        log_entry = {
            "timestamp": utc_now_str(),
            "action": "isolate",
            "target": ATTACKER_CONTAINER,
            "network": network_name,
            "docker_status": status,
            "api_backend": "docker-sdk",
            "success": success,
            "reason": reason,
        }
        log_event(log_entry)
        return success, log_entry

    status, resp = docker_request(
        "POST",
        f"/networks/{network_id}/disconnect",
        {"Container": ATTACKER_CONTAINER, "Force": True}
    )
    success = status in (200, 204) or (status == 404 and "not connected" in str(resp).lower())
    log_entry = {
        "timestamp": utc_now_str(),
        "action": "isolate",
        "target": ATTACKER_CONTAINER,
        "network": network_name,
        "docker_status": status,
        "api_backend": "unix-socket",
        "success": success,
        "reason": reason,
    }
    log_event(log_entry)
    return success, log_entry


def restore_attacker(reason="Active Response restore"):
    network_id, network_name = find_lab_network()
    if is_container_connected(ATTACKER_CONTAINER, network_id):
        log_entry = {
            "timestamp": utc_now_str(),
            "action": "restore",
            "target": ATTACKER_CONTAINER,
            "network": network_name,
            "success": True,
            "reason": "Container already connected",
        }
        log_event(log_entry)
        return True, log_entry

    client = _get_docker_client()
    if client is not None:
        status = 200
        success = False
        try:
            net = client.networks.get(network_id)
            net.connect(ATTACKER_CONTAINER, ipv4_address=ATTACKER_IP, mac_address=ATTACKER_MAC)
            success = True
        except DockerAPIError as e:
            status = getattr(e, "status_code", 500) or 500
            if "already exists" in str(e).lower():
                success = True
        finally:
            client.close()
        log_entry = {
            "timestamp": utc_now_str(),
            "action": "restore",
            "target": ATTACKER_CONTAINER,
            "network": network_name,
            "docker_status": status,
            "api_backend": "docker-sdk",
            "success": success,
            "reason": reason,
        }
        log_event(log_entry)
        return success, log_entry

    body = {
        "Container": ATTACKER_CONTAINER,
        "EndpointConfig": {
            "IPAMConfig": {
                "IPv4Address": ATTACKER_IP
            },
            "MacAddress": ATTACKER_MAC
        }
    }
    status, resp = docker_request("POST", f"/networks/{network_id}/connect", body)
    success = status in (200, 204)
    log_entry = {
        "timestamp": utc_now_str(),
        "action": "restore",
        "target": ATTACKER_CONTAINER,
        "network": network_name,
        "docker_status": status,
        "api_backend": "unix-socket",
        "success": success,
        "reason": reason,
    }
    log_event(log_entry)
    return success, log_entry


def process_wazuh_input(raw_input):
    """
    Parses JSON passed by Wazuh via stdin.
    """
    try:
        data = json.loads(raw_input)
    except Exception as e:
        return {"error": 1, "message": f"Invalid JSON on stdin: {e}"}

    command = data.get("command", "add")
    parameters = data.get("parameters", {}) if isinstance(data.get("parameters"), dict) else {}
    alert = parameters.get("alert", {}) if isinstance(parameters.get("alert"), dict) else {}

    alert_rule = alert.get("rule", {})
    if isinstance(alert_rule, dict):
        alert_id = str(alert_rule.get("id", ""))
    elif isinstance(alert_rule, (str, int)):
        alert_id = str(alert_rule)
    else:
        alert_id = ""

    alert_data = alert.get("data", {}) if isinstance(alert.get("data"), dict) else {}

    service_ip = alert_data.get("service_ip", "")
    observed_mac = alert_data.get("observed_mac", "")
    event_type = alert_data.get("event_type", "")

    # Check rule eligibility: only rule 100501 or untrusted_arp_mapping triggers isolation
    if alert_id != "100501" and event_type != "untrusted_arp_mapping":
        return {"error": 0, "message": f"Ignored rule {alert_id} / event_type {event_type} - only 100501 triggers isolation"}

    # Ignore transient 'unknown' neighbor states (e.g. immediately after ip neigh flush)
    if not observed_mac or observed_mac.lower() == "unknown":
        return {"error": 0, "message": "Ignored transient unknown MAC state (neighbor flush/expiry)"}

    # Mode check (ENFORCE required for automatic isolation)
    current_mode = get_current_mode()
    if current_mode in ("OBSERVE", "NORMAL"):
        log_entry = {
            "timestamp": utc_now_str(),
            "action": f"skipped_{current_mode.lower()}_mode",
            "target": ATTACKER_CONTAINER,
            "rule_id": alert_id,
            "service_ip": service_ip,
            "observed_mac": observed_mac,
            "reason": f"{current_mode} mode active - no automatic isolation enforced",
        }
        log_event(log_entry)
        return {"error": 0, "message": f"{current_mode} mode - isolation skipped"}

    # Second safety layer: authorized-changes.json check
    is_auth, auth_reason = check_authorized_mac(service_ip, observed_mac)
    if is_auth:
        log_entry = {
            "timestamp": utc_now_str(),
            "action": "cancelled_authorized_change",
            "target": ATTACKER_CONTAINER,
            "rule_id": alert_id,
            "service_ip": service_ip,
            "observed_mac": observed_mac,
            "reason": auth_reason,
        }
        log_event(log_entry)
        return {"error": 0, "message": f"Isolation aborted: {auth_reason}"}

    # Safety check on target: verify that observed MAC is NOT a protected asset
    if observed_mac.lower() in PROTECTED_MACS:
        return {"error": 1, "message": f"Refusing to isolate: observed MAC {observed_mac} belongs to protected assets"}

    # Execute isolation
    if command in ("add", "isolate"):
        success, details = isolate_attacker(reason=f"Wazuh Rule {alert_id} triggered (untrusted mapping {observed_mac} for {service_ip})")
        if success:
            return {"error": 0, "message": f"Successfully isolated {ATTACKER_CONTAINER} from lab network"}
        return {"error": 1, "message": f"Failed to isolate {ATTACKER_CONTAINER}: {details}"}
    elif command in ("delete", "restore"):
        success, details = restore_attacker(reason=f"Wazuh command={command}")
        return {"error": 0 if success else 1, "message": f"Restore attacker: {details}"}

    return {"error": 0, "message": f"No action taken for command {command}"}


def main():
    parser = argparse.ArgumentParser(description="ARP IDS Active Response & Isolation Controller")
    parser.add_argument("--action", choices=["isolate", "restore", "status"], default=None,
                        help="Perform explicit isolate, restore, or status query")
    parser.add_argument("--mode", choices=list(VALID_MODES), default=None,
                        help="Override operating mode")
    parser.add_argument("--target", default=ATTACKER_CONTAINER,
                        help="Target container name (enforces allowlist)")
    parser.add_argument("--reason", default="Manual CLI invocation",
                        help="Reason for audit log")
    args = parser.parse_args()

    if args.mode:
        os.environ["ARP_IDS_MODE_OVERRIDE"] = args.mode

    if args.action:
        if args.target not in ALLOWED_TARGET_CONTAINERS:
            sys.stderr.write(f"ERROR: Target '{args.target}' is not in allowed target allowlist {ALLOWED_TARGET_CONTAINERS}!\n")
            sys.exit(1)

        current_mode = get_current_mode()

        if args.action == "isolate":
            if current_mode in ("OBSERVE", "NORMAL"):
                print(json.dumps({"error": 0, "message": f"{current_mode} mode active - isolation skipped"}))
                sys.exit(0)
            success, log_entry = isolate_attacker(reason=args.reason)
            print(json.dumps({"error": 0 if success else 1, "result": log_entry}))
            sys.exit(0 if success else 1)

        elif args.action == "restore":
            success, log_entry = restore_attacker(reason=args.reason)
            print(json.dumps({"error": 0 if success else 1, "result": log_entry}))
            sys.exit(0 if success else 1)

        elif args.action == "status":
            connected = is_container_connected(args.target)
            result = {
                "container": args.target,
                "connected": connected,
                "status": "connected" if connected else "isolated",
                "mode": current_mode,
                "api_backend": "docker-sdk" if docker is not None else "unix-socket",
            }
            print(json.dumps(result))
            sys.exit(0)

    if not sys.stdin.isatty():
        raw = sys.stdin.read().strip()
        if raw:
            result = process_wazuh_input(raw)
            print(json.dumps(result))
            sys.exit(0 if result.get("error", 0) == 0 else 1)

    parser.print_help()


if __name__ == "__main__":
    main()
