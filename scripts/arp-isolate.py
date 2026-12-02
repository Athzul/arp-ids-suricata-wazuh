#!/usr/bin/env python3
"""
ARP Active Response & Isolation Handler (Wazuh Agent pada Control Node).
Stateful & dinamis:
- Mengambil MAC dari alert.data.arp.src_mac (fallback observed_mac).
- Mencari container bermac tersebut lewat inspeksi jaringan suricata-net (Docker SDK).
- Menolak aset terlindungi dan container tanpa label arp-ids.isolatable=true.
- Mendukung protokol stateful Wazuh 4.x: handshake check_keys (continue/abort),
  command add (disconnect + simpan state) dan delete (connect kembali dengan IP/MAC asli).
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone

try:
    import docker
    from docker.errors import APIError as DockerAPIError
except ImportError:
    docker = None
    DockerAPIError = Exception

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_LOG_FILE = (
    "/var/log/arp-ids-response/arp-ids-response.json"
    if os.path.isdir("/var/log/arp-ids-response")
    else os.path.join(PROJECT_ROOT, "logs", "response", "arp-ids-response.json")
)
LOG_FILE = os.environ.get("AR_LOG_FILE", DEFAULT_LOG_FILE)
STATE_FILE = os.environ.get(
    "AR_STATE_FILE",
    os.path.join(os.path.dirname(os.path.abspath(LOG_FILE)), "arp-isolate-state.json"),
)
CONFIG_DIRS = [
    os.environ.get("CONFIG_DIR", ""),
    "/var/lib/arp-ids",
    os.path.join(PROJECT_ROOT, "config"),
    "./config",
]

# Label allowlist dinamis pada container yang diizinkan diisolasi
ISOLATABLE_LABEL_KEY = "arp-ids.isolatable"
ISOLATABLE_LABEL_VALUE = "true"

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
    "single-node-wazuh.manager-1", "single-node-wazuh.indexer-1", "single-node-wazuh.dashboard-1",
}
PROTECTED_IPS = {"172.28.0.10", "172.28.0.30"}
PROTECTED_MACS = {"02:42:ac:1c:00:0a", "02:42:ac:1c:00:1e"}

DEFAULT_NETWORK_KEYWORD = "suricata-net"
VALID_MODES = ("NORMAL", "OBSERVE", "ENFORCE")
ALLOWED_RULE_IDS = {"100530", "100501"}


def utc_now_str():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def normalize_mac(mac):
    return str(mac or "").strip().lower()


def strip_cidr(ip_str):
    s = str(ip_str or "").strip()
    return s.split("/", 1)[0] if "/" in s else s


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


def log_decision(action, target, rule_id, observed_mac, service_ip, success, test_id=None, reason=None):
    os.umask(0o022)
    os.makedirs(os.path.dirname(os.path.abspath(LOG_FILE)), exist_ok=True)
    entry = {
        "timestamp": utc_now_str(),
        "source": "arp-isolate",
        "test_id": test_id or read_scenario_test_id(),
        "action": action,
        "target": target or "unknown",
        "rule_id": str(rule_id or ""),
        "observed_mac": normalize_mac(observed_mac),
        "service_ip": service_ip or "172.28.0.30",
        "success": bool(success),
        "backend": "docker-sdk",
    }
    if reason:
        entry["reason"] = str(reason)
    with open(LOG_FILE, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, separators=(",", ":")) + "\n")
    try:
        os.chmod(LOG_FILE, 0o644)
    except OSError:
        pass
    return entry


def load_state():
    if not os.path.isfile(STATE_FILE):
        return {}
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_state(state):
    os.umask(0o022)
    os.makedirs(os.path.dirname(os.path.abspath(STATE_FILE)), exist_ok=True)
    tmp_path = STATE_FILE + ".tmp"
    with open(tmp_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(state, f, indent=2)
    os.replace(tmp_path, STATE_FILE)
    try:
        os.chmod(STATE_FILE, 0o644)
    except OSError:
        pass


def get_docker_client(client=None):
    if client is not None:
        return client, False
    if docker is None:
        raise RuntimeError("Docker SDK (modul 'docker') tidak terpasang.")
    return docker.from_env(), True


def find_lab_network(client):
    for net in client.networks.list():
        name = getattr(net, "name", "") or ""
        if DEFAULT_NETWORK_KEYWORD in name:
            return net
    raise RuntimeError(f"Jaringan '{DEFAULT_NETWORK_KEYWORD}' tidak ditemukan")


def find_container_by_mac(client, target_mac):
    wanted = normalize_mac(target_mac)
    net = find_lab_network(client)
    net.reload()
    containers = (net.attrs or {}).get("Containers", {}) or {}
    for cid, cinfo in containers.items():
        cmac = normalize_mac(cinfo.get("MacAddress", ""))
        if cmac != wanted:
            continue
        cname = str(cinfo.get("Name", "")).lstrip("/")
        cip = strip_cidr(cinfo.get("IPv4Address", ""))
        labels = {}
        try:
            cobj = client.containers.get(cid)
            labels = ((cobj.attrs or {}).get("Config") or {}).get("Labels") or {}
            if not cname:
                cname = str(getattr(cobj, "name", "")).lstrip("/")
        except Exception:
            labels = {}
        return {
            "container_id": cid,
            "container_name": cname,
            "ipv4_address": cip,
            "mac_address": cmac,
            "labels": labels,
            "network_id": net.id,
            "network_name": net.name,
        }
    return None


def is_protected_or_unallowed(target_info):
    cname = target_info.get("container_name", "")
    cip = target_info.get("ipv4_address", "")
    cmac = normalize_mac(target_info.get("mac_address", ""))
    labels = target_info.get("labels") or {}

    if cname in PROTECTED_CONTAINERS:
        return True, f"Container terlindungi: {cname}"
    if cip in PROTECTED_IPS:
        return True, f"IP terlindungi: {cip}"
    if cmac in PROTECTED_MACS:
        return True, f"MAC terlindungi: {cmac}"
    if str(labels.get(ISOLATABLE_LABEL_KEY, "")).lower() != ISOLATABLE_LABEL_VALUE:
        return True, f"Container {cname} tidak memiliki label {ISOLATABLE_LABEL_KEY}={ISOLATABLE_LABEL_VALUE}"
    return False, ""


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
    cleaned_observed = normalize_mac(observed_mac).replace(":", "").replace("-", "")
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
                    entry_mac = normalize_mac(entry.get("new_mac", "")).replace(":", "").replace("-", "")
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


def extract_alert_fields(alert):
    alert_rule = alert.get("rule", {}) if isinstance(alert, dict) else {}
    rule_id = str(alert_rule.get("id", "")) if isinstance(alert_rule, dict) else str(alert_rule or "")
    alert_data = alert.get("data", {}) if isinstance(alert, dict) and isinstance(alert.get("data"), dict) else {}
    arp_obj = alert_data.get("arp") if isinstance(alert_data.get("arp"), dict) else {}

    target_mac = normalize_mac(arp_obj.get("src_mac") or alert_data.get("observed_mac") or "")
    service_ip = str(arp_obj.get("src_ip") or alert_data.get("service_ip") or "172.28.0.30")
    event_type = str(alert_data.get("event_type") or "")
    test_id = str(alert_data.get("test_id") or "") or read_scenario_test_id()
    return rule_id, target_mac, service_ip, event_type, test_id


def perform_check_keys(keys, stdin_stream, stdout_stream):
    req = {
        "version": 1,
        "origin": {"name": "arp-isolate", "module": "active-response"},
        "command": "check_keys",
        "parameters": {"keys": list(keys)},
    }
    stdout_stream.write(json.dumps(req, separators=(",", ":")) + "\n")
    stdout_stream.flush()
    reply_line = stdin_stream.readline()
    if not reply_line:
        return "abort"
    try:
        reply = json.loads(reply_line)
        return str(reply.get("command", "abort")).strip().lower()
    except Exception:
        return "abort"


def isolate_by_mac(target_mac, rule_id="100530", service_ip="172.28.0.30", test_id=None, docker_client=None):
    mac_norm = normalize_mac(target_mac)
    if not mac_norm or mac_norm == "unknown":
        entry = log_decision(
            action="aborted_no_target",
            target="unknown",
            rule_id=rule_id,
            observed_mac=mac_norm,
            service_ip=service_ip,
            success=False,
            test_id=test_id,
            reason="MAC target kosong atau unknown",
        )
        return False, entry

    if mac_norm in PROTECTED_MACS:
        entry = log_decision(
            action="rejected_protected",
            target="protected-mac",
            rule_id=rule_id,
            observed_mac=mac_norm,
            service_ip=service_ip,
            success=False,
            test_id=test_id,
            reason=f"MAC {mac_norm} termasuk aset terlindungi",
        )
        return False, entry

    client, should_close = get_docker_client(docker_client)
    try:
        target_info = find_container_by_mac(client, mac_norm)
        if not target_info:
            entry = log_decision(
                action="aborted_no_target",
                target="not_found",
                rule_id=rule_id,
                observed_mac=mac_norm,
                service_ip=service_ip,
                success=False,
                test_id=test_id,
                reason=f"Tidak ada container dengan MAC {mac_norm} pada jaringan {DEFAULT_NETWORK_KEYWORD}",
            )
            return False, entry

        blocked, reason = is_protected_or_unallowed(target_info)
        if blocked:
            entry = log_decision(
                action="rejected_protected",
                target=target_info["container_name"],
                rule_id=rule_id,
                observed_mac=mac_norm,
                service_ip=service_ip,
                success=False,
                test_id=test_id,
                reason=reason,
            )
            return False, entry

        net = client.networks.get(target_info["network_id"])
        success = False
        try:
            net.disconnect(target_info["container_name"], force=True)
            success = True
        except DockerAPIError as e:
            msg = str(e).lower()
            status = getattr(e, "status_code", 500) or 500
            if "not connected" in msg or status == 404:
                success = True

        if success:
            state = load_state()
            state[mac_norm] = {
                "container_id": target_info["container_id"],
                "container_name": target_info["container_name"],
                "network_id": target_info["network_id"],
                "network_name": target_info["network_name"],
                "ipv4_address": target_info["ipv4_address"],
                "mac_address": target_info["mac_address"],
                "service_ip": service_ip,
                "rule_id": str(rule_id),
                "test_id": test_id or read_scenario_test_id(),
                "isolated_at": utc_now_str(),
            }
            save_state(state)

        entry = log_decision(
            action="isolate",
            target=target_info["container_name"],
            rule_id=rule_id,
            observed_mac=mac_norm,
            service_ip=service_ip,
            success=success,
            test_id=test_id,
        )
        return success, entry
    finally:
        if should_close:
            client.close()


def restore_by_mac(target_mac=None, rule_id="timeout", test_id=None, docker_client=None):
    state = load_state()
    if target_mac:
        macs_to_restore = [normalize_mac(target_mac)]
    else:
        macs_to_restore = list(state.keys())

    if not macs_to_restore:
        return True, {"action": "restore", "success": True, "skipped": True, "reason": "Tidak ada state isolasi aktif"}

    client, should_close = get_docker_client(docker_client)
    last_entry = None
    all_ok = True
    try:
        for mac_norm in macs_to_restore:
            rec = state.get(mac_norm)
            if not rec:
                continue
            cname = rec["container_name"]
            ip_addr = rec.get("ipv4_address")
            mac_addr = rec.get("mac_address") or mac_norm
            service_ip = rec.get("service_ip", "172.28.0.30")
            try:
                net = client.networks.get(rec["network_id"])
            except Exception:
                net = find_lab_network(client)

            success = False
            try:
                kwargs = {}
                if ip_addr:
                    kwargs["ipv4_address"] = ip_addr
                if mac_addr:
                    kwargs["mac_address"] = mac_addr
                net.connect(cname, **kwargs)
                success = True
            except DockerAPIError as e:
                if "already exists" in str(e).lower():
                    success = True

            if success:
                state.pop(mac_norm, None)
                save_state(state)
            else:
                all_ok = False

            last_entry = log_decision(
                action="restore",
                target=cname,
                rule_id=rule_id,
                observed_mac=mac_addr,
                service_ip=service_ip,
                success=success,
                test_id=test_id or rec.get("test_id"),
            )
    finally:
        if should_close:
            client.close()

    return all_ok, (last_entry or {"action": "restore", "success": True, "skipped": True})


def handle_wazuh_protocol(raw_line, stdin_stream=None, stdout_stream=None, docker_client=None, use_handshake=True):
    try:
        data = json.loads(raw_line)
    except Exception as exc:
        return {"error": 1, "message": f"JSON stdin tidak valid: {exc}"}

    command = str(data.get("command", "")).strip().lower()
    parameters = data.get("parameters", {}) if isinstance(data.get("parameters"), dict) else {}
    alert = parameters.get("alert", {}) if isinstance(parameters.get("alert"), dict) else {}

    rule_id, target_mac, service_ip, event_type, test_id = extract_alert_fields(alert)

    if command == "add":
        if rule_id not in ALLOWED_RULE_IDS and event_type != "untrusted_arp_mapping":
            return {"error": 0, "message": f"Diabaikan (rule {rule_id})"}

        if not target_mac or target_mac == "unknown":
            log_decision("aborted_no_target", "unknown", rule_id, target_mac, service_ip, False, test_id,
                         reason="MAC target kosong atau unknown")
            return {"error": 0, "message": "Dibatalkan (MAC tidak valid)"}

        if use_handshake and stdin_stream is not None and stdout_stream is not None:
            decision = perform_check_keys([target_mac], stdin_stream, stdout_stream)
            if decision != "continue":
                return {"error": 0, "message": f"Dibatalkan oleh handshake check_keys ({decision})"}

        current_mode = get_current_mode()
        if current_mode in ("OBSERVE", "NORMAL"):
            action = "skipped_observe" if current_mode == "OBSERVE" else "skipped_normal"
            log_decision(action, target_mac, rule_id, target_mac, service_ip, True, test_id,
                         reason=f"Mode {current_mode}")
            return {"error": 0, "message": f"Mode {current_mode}: isolasi dilewati"}

        is_auth, auth_reason = check_authorized_mac(service_ip, target_mac)
        if is_auth:
            log_decision("cancelled_authorized", target_mac, rule_id, target_mac, service_ip, True, test_id,
                         reason=auth_reason)
            return {"error": 0, "message": f"Isolasi dibatalkan: {auth_reason}"}

        success, entry = isolate_by_mac(
            target_mac=target_mac,
            rule_id=rule_id,
            service_ip=service_ip,
            test_id=test_id,
            docker_client=docker_client,
        )
        return {"error": 0 if success else 1, "action": entry.get("action"), "target": entry.get("target")}

    if command == "delete":
        success, entry = restore_by_mac(
            target_mac=target_mac or None,
            rule_id=rule_id or "timeout",
            test_id=test_id,
            docker_client=docker_client,
        )
        return {"error": 0 if success else 1, "action": entry.get("action"), "target": entry.get("target")}

    return {"error": 0, "message": f"Tidak ada aksi untuk command={command}"}


def main():
    parser = argparse.ArgumentParser(description="ARP IDS Active Response Controller (Stateful & Dinamis)")
    parser.add_argument("--action", choices=["isolate", "restore", "status"], default=None)
    parser.add_argument("--mode", choices=list(VALID_MODES), default=None)
    parser.add_argument("--mac", default=None, help="MAC target untuk aksi CLI")
    parser.add_argument("--test-id", default=None)
    args = parser.parse_args()

    if args.mode:
        os.environ["ARP_IDS_MODE_OVERRIDE"] = args.mode

    if args.action:
        current_mode = get_current_mode()
        if args.action == "isolate":
            if not args.mac:
                sys.stderr.write("ERROR: --mac wajib diisi untuk --action isolate.\n")
                sys.exit(1)
            if current_mode in ("OBSERVE", "NORMAL"):
                action = "skipped_observe" if current_mode == "OBSERVE" else "skipped_normal"
                entry = log_decision(action, args.mac, "manual", args.mac, "172.28.0.30", True, args.test_id)
                print(json.dumps({"error": 0, "result": entry}))
                sys.exit(0)
            success, entry = isolate_by_mac(args.mac, rule_id="manual", test_id=args.test_id)
            print(json.dumps({"error": 0 if success else 1, "result": entry}))
            sys.exit(0 if success else 1)

        if args.action == "restore":
            success, entry = restore_by_mac(target_mac=args.mac, rule_id="manual", test_id=args.test_id)
            print(json.dumps({"error": 0 if success else 1, "result": entry}))
            sys.exit(0 if success else 1)

        if args.action == "status":
            state = load_state()
            print(json.dumps({
                "mode": current_mode,
                "active_isolations": state,
                "backend": "docker-sdk",
            }))
            sys.exit(0)

    if not sys.stdin.isatty():
        raw = sys.stdin.readline().strip()
        if raw:
            result = handle_wazuh_protocol(
                raw,
                stdin_stream=sys.stdin,
                stdout_stream=sys.stdout,
                use_handshake=True,
            )
            sys.exit(0 if result.get("error", 0) == 0 else 1)

    parser.print_help()


if __name__ == "__main__":
    main()
