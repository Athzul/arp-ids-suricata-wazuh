#!/usr/bin/env python3
"""
ARP Active Response & Isolation Handler (Wazuh Agent pada Control Node).
Menerima JSON Active Response Wazuh via stdin atau argumen CLI, memvalidasi
allowlist/protected asset, dan mengisolasi/memulihkan container attacker via Docker Engine API.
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
except ImportError:
    docker = None
    DockerAPIError = Exception

DOCKER_SOCKET = os.environ.get("DOCKER_SOCKET", "/var/run/docker.sock")
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_LOG_FILE = (
    "/var/log/arp-ids-response/arp-ids-response.json"
    if os.path.isdir("/var/log/arp-ids-response")
    else os.path.join(PROJECT_ROOT, "logs", "response", "arp-ids-response.json")
)
LOG_FILE = os.environ.get("AR_LOG_FILE", DEFAULT_LOG_FILE)
CONFIG_DIRS = [
    os.environ.get("CONFIG_DIR", ""),
    "/var/lib/arp-ids",
    os.path.join(PROJECT_ROOT, "config"),
    "./config",
]

# Allowlist ketat: hanya container attacker yang boleh diisolasi
ALLOWED_TARGET_CONTAINERS = {"arp-ids-attacker", "attacker"}
ALLOWED_TARGET_IPS = {"172.28.0.20"}
ALLOWED_TARGET_MACS = {"02:42:ac:1c:00:14"}

# Aset terlindungi: dilarang disentuh oleh Active Response
PROTECTED_CONTAINERS = {
    "arp-ids-victim", "victim",
    "arp-ids-server", "server-a", "server",
    "arp-ids-control-node", "control-node",
    "arp-ids-suricata", "suricata",
    "arp-ids-victim-monitor", "victim-monitor",
    "arp-ids-victim-client", "victim-client",
    "arp-ids-agent-suricata", "arp-ids-agent-victim",
    "wazuh.manager", "wazuh.indexer", "wazuh.dashboard",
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


def read_scenario_test_id():
    for base in CONFIG_DIRS:
        if not base:
            continue
        p = os.path.join(base, "scenario.json")
        if os.path.isfile(p):
            try:
                with open(p, "r", encoding="utf-8") as f:
                    tid = (json.load(f) or {}).get("test_id")
                    if tid:
                        return str(tid)
            except Exception:
                pass
    return "baseline"


def log_decision(action, target, rule_id, observed_mac, service_ip, success, test_id=None, backend=None):
    os.umask(0o022)
    os.makedirs(os.path.dirname(os.path.abspath(LOG_FILE)), exist_ok=True)
    entry = {
        "timestamp": utc_now_str(),
        "source": "arp-isolate",
        "test_id": test_id or read_scenario_test_id(),
        "action": action,
        "target": target,
        "rule_id": str(rule_id or ""),
        "observed_mac": observed_mac or "",
        "service_ip": service_ip or "172.28.0.30",
        "success": bool(success),
        "backend": backend or ("docker-sdk" if docker is not None else "unix-socket"),
    }
    with open(LOG_FILE, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, separators=(",", ":")) + "\n")
    try:
        os.chmod(LOG_FILE, 0o644)
    except OSError:
        pass
    return entry


def _get_docker_client():
    if docker is None:
        return None
    return docker.from_env()


def docker_request(method, path, body=None):
    if not os.path.exists(DOCKER_SOCKET):
        raise FileNotFoundError(f"Docker socket tidak ditemukan: {DOCKER_SOCKET}")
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
        raise RuntimeError(f"Jaringan '{DEFAULT_NETWORK_KEYWORD}' tidak ditemukan")

    status, networks = docker_request("GET", "/networks")
    if status != 200 or not isinstance(networks, list):
        raise RuntimeError(f"Gagal membaca jaringan Docker: status={status}")
    for net in networks:
        name = net.get("Name", "")
        if DEFAULT_NETWORK_KEYWORD in name:
            return net.get("Id"), name
    raise RuntimeError(f"Jaringan '{DEFAULT_NETWORK_KEYWORD}' tidak ditemukan")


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
    for _, cinfo in (net_info.get("Containers") or {}).items():
        if cinfo.get("Name") == container_name or container_name in cinfo.get("Name", ""):
            return True
    return False


def get_current_mode():
    override = os.environ.get("ARP_IDS_MODE_OVERRIDE", "").strip().upper()
    if override in VALID_MODES:
        return override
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
    mode = os.environ.get("ARP_IDS_MODE", "").strip().upper()
    return mode if mode in VALID_MODES else "ENFORCE"


def check_authorized_mac(service_ip, observed_mac):
    cleaned_observed = (observed_mac or "").lower().replace(":", "").replace("-", "")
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
                    if entry_ip == service_ip and entry_mac == cleaned_observed:
                        v_from = entry.get("valid_from")
                        v_until = entry.get("valid_until")
                        if v_until == "permanent" or not v_until:
                            return True, f"Otorisasi permanen ({entry.get('test_id')})"
                        if v_from and v_until:
                            try:
                                dt_from = datetime.fromisoformat(v_from.replace("Z", "+00:00"))
                                dt_until = datetime.fromisoformat(v_until.replace("Z", "+00:00"))
                                if dt_from <= now_utc <= dt_until:
                                    return True, f"Otorisasi aktif ({entry.get('test_id')})"
                                return False, f"Otorisasi kedaluwarsa ({entry.get('test_id')})"
                            except Exception:
                                return True, f"Otorisasi cocok ({entry.get('test_id')})"
                        return True, f"Otorisasi cocok ({entry.get('test_id')})"
            except Exception as exc:
                return False, f"Gagal membaca authorized-changes.json: {exc}"
    return False, "Tidak ada otorisasi cocok"


def isolate_attacker(rule_id="100501", observed_mac=ATTACKER_MAC, service_ip="172.28.0.30", test_id=None):
    network_id, _ = find_lab_network()
    client = _get_docker_client()
    success = False
    backend = "docker-sdk" if client is not None else "unix-socket"
    if client is not None:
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
    else:
        status, resp = docker_request(
            "POST",
            f"/networks/{network_id}/disconnect",
            {"Container": ATTACKER_CONTAINER, "Force": True},
        )
        success = status in (200, 204) or (status == 404 and "not connected" in str(resp).lower())

    entry = log_decision(
        action="isolate",
        target=ATTACKER_CONTAINER,
        rule_id=rule_id,
        observed_mac=observed_mac,
        service_ip=service_ip,
        success=success,
        test_id=test_id,
        backend=backend,
    )
    return success, entry


def restore_attacker(test_id=None):
    network_id, _ = find_lab_network()
    # Jangan menulis noise bila container sudah terhubung
    if is_container_connected(ATTACKER_CONTAINER, network_id):
        return True, {"action": "restore", "target": ATTACKER_CONTAINER, "success": True, "skipped": True}

    client = _get_docker_client()
    success = False
    backend = "docker-sdk" if client is not None else "unix-socket"
    if client is not None:
        try:
            net = client.networks.get(network_id)
            net.connect(ATTACKER_CONTAINER, ipv4_address=ATTACKER_IP, mac_address=ATTACKER_MAC)
            success = True
        except DockerAPIError as e:
            if "already exists" in str(e).lower():
                success = True
        finally:
            client.close()
    else:
        body = {
            "Container": ATTACKER_CONTAINER,
            "EndpointConfig": {
                "IPAMConfig": {"IPv4Address": ATTACKER_IP},
                "MacAddress": ATTACKER_MAC,
            },
        }
        status, _ = docker_request("POST", f"/networks/{network_id}/connect", body)
        success = status in (200, 204)

    entry = log_decision(
        action="restore",
        target=ATTACKER_CONTAINER,
        rule_id="manual",
        observed_mac=ATTACKER_MAC,
        service_ip="172.28.0.30",
        success=success,
        test_id=test_id,
        backend=backend,
    )
    return success, entry


def process_wazuh_input(raw_input):
    try:
        data = json.loads(raw_input)
    except Exception as exc:
        return {"error": 1, "message": f"JSON stdin tidak valid: {exc}"}

    command = data.get("command", "add")
    parameters = data.get("parameters", {}) if isinstance(data.get("parameters"), dict) else {}
    alert = parameters.get("alert", {}) if isinstance(parameters.get("alert"), dict) else {}

    alert_rule = alert.get("rule", {})
    alert_id = str(alert_rule.get("id", "")) if isinstance(alert_rule, dict) else str(alert_rule or "")
    alert_data = alert.get("data", {}) if isinstance(alert.get("data"), dict) else {}

    arp_obj = alert_data.get("arp") if isinstance(alert_data.get("arp"), dict) else {}
    service_ip = arp_obj.get("src_ip") or alert_data.get("service_ip", "172.28.0.30")
    observed_mac = arp_obj.get("src_mac") or alert_data.get("observed_mac", "")
    event_type = alert_data.get("event_type", "")
    test_id = alert_data.get("test_id") or read_scenario_test_id()

    if alert_id not in ("100530", "100501") and event_type != "untrusted_arp_mapping":
        return {"error": 0, "message": f"Diabaikan (rule {alert_id})"}

    if not observed_mac or observed_mac.lower() == "unknown":
        return {"error": 0, "message": "Diabaikan (MAC transient unknown)"}

    current_mode = get_current_mode()
    if current_mode in ("OBSERVE", "NORMAL"):
        action = "skipped_observe" if current_mode == "OBSERVE" else "skipped_normal"
        log_decision(
            action=action,
            target=ATTACKER_CONTAINER,
            rule_id=alert_id,
            observed_mac=observed_mac,
            service_ip=service_ip,
            success=True,
            test_id=test_id,
        )
        return {"error": 0, "message": f"Mode {current_mode}: isolasi dilewati"}

    is_auth, auth_reason = check_authorized_mac(service_ip, observed_mac)
    if is_auth:
        log_decision(
            action="cancelled_authorized",
            target=ATTACKER_CONTAINER,
            rule_id=alert_id,
            observed_mac=observed_mac,
            service_ip=service_ip,
            success=True,
            test_id=test_id,
        )
        return {"error": 0, "message": f"Isolasi dibatalkan: {auth_reason}"}

    if observed_mac.lower() in PROTECTED_MACS:
        return {"error": 1, "message": f"Ditolak: MAC {observed_mac} milik aset terlindungi"}

    if command in ("add", "isolate"):
        success, _ = isolate_attacker(
            rule_id=alert_id,
            observed_mac=observed_mac,
            service_ip=service_ip,
            test_id=test_id,
        )
        return {"error": 0 if success else 1, "message": "Isolasi selesai" if success else "Isolasi gagal"}

    if command in ("delete", "restore"):
        success, _ = restore_attacker(test_id=test_id)
        return {"error": 0 if success else 1, "message": "Restore selesai"}

    return {"error": 0, "message": f"Tidak ada aksi untuk command={command}"}


def main():
    parser = argparse.ArgumentParser(description="ARP IDS Active Response Controller")
    parser.add_argument("--action", choices=["isolate", "restore", "status"], default=None)
    parser.add_argument("--mode", choices=list(VALID_MODES), default=None)
    parser.add_argument("--target", default=ATTACKER_CONTAINER)
    parser.add_argument("--test-id", default=None)
    args = parser.parse_args()

    if args.mode:
        os.environ["ARP_IDS_MODE_OVERRIDE"] = args.mode

    if args.action:
        if args.target not in ALLOWED_TARGET_CONTAINERS:
            sys.stderr.write(f"ERROR: Target '{args.target}' tidak ada di allowlist.\n")
            sys.exit(1)

        current_mode = get_current_mode()
        if args.action == "isolate":
            if current_mode in ("OBSERVE", "NORMAL"):
                action = "skipped_observe" if current_mode == "OBSERVE" else "skipped_normal"
                entry = log_decision(action, args.target, "manual", ATTACKER_MAC, "172.28.0.30", True, args.test_id)
                print(json.dumps({"error": 0, "result": entry}))
                sys.exit(0)
            success, entry = isolate_attacker(rule_id="manual", test_id=args.test_id)
            print(json.dumps({"error": 0 if success else 1, "result": entry}))
            sys.exit(0 if success else 1)

        if args.action == "restore":
            success, entry = restore_attacker(test_id=args.test_id)
            print(json.dumps({"error": 0 if success else 1, "result": entry}))
            sys.exit(0 if success else 1)

        if args.action == "status":
            connected = is_container_connected(args.target)
            print(json.dumps({
                "container": args.target,
                "connected": connected,
                "status": "connected" if connected else "isolated",
                "mode": current_mode,
                "backend": "docker-sdk" if docker is not None else "unix-socket",
            }))
            sys.exit(0)

    if not sys.stdin.isatty():
        raw = sys.stdin.readline().strip()
        if raw:
            result = process_wazuh_input(raw)
            print(json.dumps(result), flush=True)
            sys.exit(0 if result.get("error", 0) == 0 else 1)

    parser.print_help()


if __name__ == "__main__":
    main()
