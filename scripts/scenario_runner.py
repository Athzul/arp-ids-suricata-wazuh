#!/usr/bin/env python3
"""
Orkestrator Skenario Pengujian ARP-IDS (Pipeline Nyata Suricata + Victim Monitor + Wazuh).
Dipakai bersama oleh CLI (./lab.sh), Panel Kontrol (gui/app.py), dan harness capture_evidence.py.
Mendukung parameter opsional hooks: dict[str, callable] tanpa memengaruhi CLI/Panel.
"""

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from check_pcap_credentials import extract_credentials_from_pcap
from cleanup_authorization import cleanup as cleanup_auth
from lab_docker import (
    ATTACKER_MAC,
    BASELINE_SERVER_MAC,
    SERVICE_IP,
    ensure_lab_services_up,
    ensure_server_mac,
    exec_container,
    flush_lab_arp_caches,
    get_victim_neighbor,
    is_attacker_connected,
    restore_attacker_network,
    stop_attacker_processes,
    victim_dummy_login,
    victim_http_get,
    wait_attacker_isolated,
    write_scenario_state,
)
from lab_report import build_result, format_cli_table, make_evidence_dir
from lab_wazuh import (
    RESPONSE_LOG,
    SURICATA_EVE,
    VICTIM_ARP_LOG,
    count_file_lines,
    find_suricata_alert_for_mac,
    find_victim_monitor_event,
    get_alerts_for_test_id,
    has_alert_for_test_id,
    wait_for_alert,
    wait_for_arp_alert,
    wait_for_response_event,
)
from register_authorization import register_authorization, reload_wazuh_manager_if_running


def _fire(hooks, stage, ctx):
    if hooks and stage in hooks and callable(hooks[stage]):
        hooks[stage](ctx)


def _utc_iso():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def reset_state(hooks=None):
    ts, rel_dir, _ = make_evidence_dir("RESET")
    test_id = f"reset-{ts}"
    started = _utc_iso()
    details = [f"test_id={test_id} action=reset"]
    write_scenario_state(test_id, "RESET", "ENFORCE")
    stop_attacker_processes()
    restore_attacker_network(test_id=test_id)
    auth_res = cleanup_auth(reset_all=True, reload_manager=True)
    details.append(f"wazuh_sync={auth_res.get('wazuh_sync')}")
    srv_ok = ensure_server_mac(BASELINE_SERVER_MAC, SERVICE_IP)
    ensure_lab_services_up()
    flush_lab_arp_caches()
    http_code = victim_http_get()
    mac, raw_neigh = get_victim_neighbor()
    att_conn = is_attacker_connected()
    details += [f"server_ok={srv_ok}", f"http={http_code}", f"neighbor={raw_neigh}", f"attacker_connected={att_conn}"]
    passed = srv_ok and http_code == "200" and mac == BASELINE_SERVER_MAC and att_conn
    err = None if passed else "Pemulihan baseline belum lengkap (E-LAB-01). Lihat detail teknis."
    rows = [
        {"label": "Server A Baseline", "value": f"{BASELINE_SERVER_MAC} (aktif)" if srv_ok else "tidak aktif"},
        {"label": "HTTP Victim → Server A", "value": f"{http_code} OK" if http_code == "200" else f"gagal ({http_code})"},
        {"label": "ARP Victim 172.28.0.30", "value": f"{mac} (sesuai trusted binding)" if mac == BASELINE_SERVER_MAC else mac},
        {"label": "Koneksi Attacker", "value": "terhubung" if att_conn else "masih terisolasi"},
    ]
    res = build_result("RESET", "Reset State", "ENFORCE", test_id, rows, passed, err, rel_dir, details,
                       extra={"started_at": started})
    _fire(hooks, "done", {"test_id": test_id, "started_at": started, "result": res})
    return res


def run_scenario_a(hooks=None):
    ts, rel_dir, _ = make_evidence_dir("A")
    test_id = f"sc-a-{ts}"
    started = _utc_iso()
    ctx = {"test_id": test_id, "started_at": started, "scenario": "A"}
    details = [f"test_id={test_id} scenario=A mode=NORMAL"]
    write_scenario_state(test_id, "A", "NORMAL")
    _fire(hooks, "before_start", ctx)
    init_resp = count_file_lines(RESPONSE_LOG)
    http_code = victim_http_get()
    mac, raw_neigh = get_victim_neighbor()
    ctx.update({"http_code": http_code, "mac": mac})
    _fire(hooks, "baseline_ready", ctx)
    time.sleep(3)
    att_conn = is_attacker_connected()
    alert_501 = has_alert_for_test_id(test_id, "100501")
    new_iso = any(
        ev.get("action") == "isolate"
        for ev in (json.loads(l) for l in open(RESPONSE_LOG, encoding="utf-8").readlines()[init_resp:] if l.strip())
    ) if os.path.isfile(RESPONSE_LOG) else False
    details += [f"http={http_code}", f"neighbor={raw_neigh}", f"alert_100501={alert_501}", f"isolated={not att_conn}"]
    passed = http_code == "200" and mac == BASELINE_SERVER_MAC and not alert_501 and not new_iso and att_conn
    err = None if passed else "Kondisi baseline tidak sesuai ekspektasi (E-SC-A). Lihat detail teknis."
    rows = [
        {"label": "HTTP Victim → Server A", "value": f"{http_code} OK" if http_code == "200" else f"gagal ({http_code})"},
        {"label": "ARP Victim 172.28.0.30", "value": f"{mac} (sesuai trusted binding)" if mac == BASELINE_SERVER_MAC else mac},
        {"label": "Alert Wazuh (100501)", "value": "tidak ada" if not alert_501 else "terpicu (tidak diharapkan)"},
        {"label": "Isolasi Attacker", "value": "tidak ada" if (att_conn and not new_iso) else "terjadi isolasi"},
    ]
    res = build_result("A", "Baseline", "NORMAL", test_id, rows, passed, err, rel_dir, details,
                       extra={"started_at": started, "wazuh_alerts": get_alerts_for_test_id(test_id)})
    ctx["result"] = res
    _fire(hooks, "done", ctx)
    return res


def run_scenario_n1(test_id="", service_ip=SERVICE_IP, old_mac=BASELINE_SERVER_MAC, new_mac="02:42:ac:1c:00:28", duration=30, hooks=None):
    ts, rel_dir, _ = make_evidence_dir("N-1")
    test_id = test_id or f"sc-n1-{ts}"
    started = _utc_iso()
    ctx = {"test_id": test_id, "started_at": started, "scenario": "N-1", "old_mac": old_mac, "new_mac": new_mac}
    details = [f"test_id={test_id} scenario=N-1 mode=ENFORCE new_mac={new_mac}"]
    write_scenario_state(test_id, "N-1", "ENFORCE")
    _fire(hooks, "before_start", ctx)
    register_authorization(test_id=test_id, service_ip=service_ip, old_mac=old_mac, new_mac=new_mac, duration_minutes=duration)
    sync_res = reload_wazuh_manager_if_running()
    details.append(f"wazuh_sync={sync_res}")
    if not sync_res.get("synced"):
        rows = [{"label": "Sinkronisasi Wazuh", "value": "gagal"}]
        return build_result("N-1", "Authorized MAC Change", "ENFORCE", test_id, rows, False,
                            "Daftar otorisasi belum diterima Wazuh (E-WZ-02). Lihat detail teknis.", rel_dir, details,
                            extra={"started_at": started})
    _fire(hooks, "authorization_registered", ctx)
    time.sleep(2)
    srv_ok = ensure_server_mac(new_mac, service_ip)
    exec_container("arp-ids-victim", ["ip", "neigh", "del", service_ip, "dev", "eth0"])
    http_code = victim_http_get(f"http://{service_ip}/")
    mac, raw_neigh = get_victim_neighbor(service_ip)
    ctx.update({"http_code": http_code, "mac": mac})
    _fire(hooks, "server_redeployed", ctx)
    al_502 = wait_for_alert(test_id, "100502", timeout=30)
    ctx["alert_100502"] = al_502
    _fire(hooks, "alert_seen", ctx)
    time.sleep(3)
    al_501 = has_alert_for_test_id(test_id, "100501")
    al_530 = has_alert_for_test_id(test_id, "100530")
    att_conn = is_attacker_connected()
    details += [f"srv_ok={srv_ok}", f"http={http_code}", f"neighbor={raw_neigh}",
                f"alert_100502={bool(al_502)}", f"alert_100501={al_501}", f"alert_100530={al_530}",
                f"attacker_connected={att_conn}"]
    passed = srv_ok and http_code == "200" and mac == new_mac.lower() and bool(al_502) and not al_501 and not al_530 and att_conn
    err = None if passed else "Validasi perubahan MAC sah di Wazuh gagal (E-SC-N1). Lihat detail teknis."
    rows = [
        {"label": "Redeploy Server A", "value": f"{new_mac} (IP {service_ip})" if srv_ok else "gagal"},
        {"label": "HTTP Victim → Server A", "value": f"{http_code} OK" if http_code == "200" else f"gagal ({http_code})"},
        {"label": "ARP Victim 172.28.0.30", "value": mac},
        {"label": "Alert Wazuh (100502)", "value": "tercatat (perubahan sah)" if al_502 else "tidak ditemukan"},
        {"label": "Alert Tidak Sah (100501)", "value": "tidak ada" if not al_501 else "terpicu (false positive)"},
        {"label": "Isolasi Attacker", "value": "tidak ada" if att_conn else "terjadi isolasi"},
    ]
    res = build_result("N-1", "Authorized MAC Change", "ENFORCE", test_id, rows, passed, err, rel_dir, details,
                       extra={"started_at": started, "wazuh_alerts": get_alerts_for_test_id(test_id)})
    ctx["result"] = res
    _fire(hooks, "done", ctx)
    return res


def run_scenario_i1(hooks=None):
    ts, rel_dir, abs_dir = make_evidence_dir("I-1")
    test_id = f"sc-i1-{ts}"
    started = _utc_iso()
    pcap_container = f"/evidence/I-1/{ts}/mitm.pcap"
    pcap_host = os.path.join(abs_dir, "mitm.pcap")
    pcap_rel = f"evidence/I-1/{ts}/mitm.pcap"
    ctx = {"test_id": test_id, "started_at": started, "scenario": "I-1", "pcap_rel": pcap_rel, "pcap_host": pcap_host}
    details = [f"test_id={test_id} scenario=I-1 mode=OBSERVE"]
    write_scenario_state(test_id, "I-1", "OBSERVE")
    _fire(hooks, "before_start", ctx)
    exec_container("arp-ids-attacker", ["python3", "/app/mitm_attack.py", "--action", "start", "--pcap-file", pcap_container], detach=True)
    time.sleep(3)
    mac_poison, raw_neigh = get_victim_neighbor()
    ctx["poisoned_mac"] = mac_poison
    _fire(hooks, "attack_active", ctx)
    login_ok, _ = victim_dummy_login(test_id)
    time.sleep(2)
    exec_container("arp-ids-attacker", ["python3", "/app/mitm_attack.py", "--action", "stop"])
    time.sleep(1)
    _fire(hooks, "credentials_sent", ctx)
    cred_res = extract_credentials_from_pcap(pcap_host)
    bm = cred_res.get("best_match", {}) if cred_res.get("found") else {}
    cred_ok = bool(cred_res.get("found")) and bm.get("extracted_username") == "demo_user"
    al_det = wait_for_arp_alert(["100530", "100501"], mac=ATTACKER_MAC, since_iso=started, test_id=test_id, timeout=30)
    det_rid = str(((al_det or {}).get("rule") or {}).get("id", "")) if al_det else ""
    ctx["alert_100501"] = al_det
    ctx["alert_det"] = al_det
    _fire(hooks, "alert_seen", ctx)
    resp_skip = wait_for_response_event(test_id, "skipped_observe", timeout=30)
    ctx["response"] = resp_skip
    _fire(hooks, "response_seen", ctx)
    att_conn = is_attacker_connected()
    details += [f"poisoned_mac={mac_poison}", f"neighbor={raw_neigh}", f"login_ok={login_ok}",
                f"pcap_found={cred_ok}", f"alert_det={det_rid or 'none'}", f"resp_skipped_observe={bool(resp_skip)}",
                f"attacker_connected={att_conn}"]
    passed = (mac_poison == ATTACKER_MAC) and login_ok and cred_ok and bool(al_det) and bool(resp_skip) and att_conn
    err = None if passed else "Bukti dampak MITM atau respons OBSERVE belum lengkap (E-SC-I1). Lihat detail teknis."
    rows = [
        {"label": "ARP Victim Saat MITM", "value": f"{mac_poison} (diracuni Attacker)" if mac_poison == ATTACKER_MAC else mac_poison},
        {"label": "Login Dummy Victim", "value": "berhasil via jalur MITM" if login_ok else "gagal"},
        {"label": "Kredensial di PCAP", "value": "terbaca plaintext (lihat kartu Sudut Pandang Penyerang)" if cred_ok else "tidak ditemukan"},
        {"label": "Alert Wazuh (100501/100530)", "value": f"tercatat (rule {det_rid})" if al_det else "tidak ditemukan"},
        {"label": "Respons Control Node", "value": "dilewati (mode OBSERVE)" if resp_skip else "tidak ditemukan"},
        {"label": "Status Attacker", "value": "tetap terhubung" if att_conn else "terisolasi (tidak diharapkan)"},
    ]
    res = build_result("I-1", "Credential Exposure", "OBSERVE", test_id, rows, passed, err, rel_dir, details,
                       extra={"started_at": started, "wazuh_alerts": get_alerts_for_test_id(test_id), "pcap_rel": pcap_rel})
    ctx["result"] = res
    _fire(hooks, "done", ctx)
    return res


def run_scenario_p1(hooks=None):
    ts, rel_dir, abs_dir = make_evidence_dir("P-1")
    test_id = f"sc-p1-{ts}"
    started = _utc_iso()
    pcap_container = f"/evidence/P-1/{ts}/mitm.pcap"
    pcap_host = os.path.join(abs_dir, "mitm.pcap")
    pcap_rel = f"evidence/P-1/{ts}/mitm.pcap"
    ctx = {"test_id": test_id, "started_at": started, "scenario": "P-1", "pcap_rel": pcap_rel, "pcap_host": pcap_host}
    details = [f"test_id={test_id} scenario=P-1 mode=ENFORCE"]
    write_scenario_state(test_id, "P-1", "ENFORCE")
    _fire(hooks, "before_start", ctx)
    init_arp = count_file_lines(VICTIM_ARP_LOG)
    exec_container(
        "arp-ids-attacker",
        ["tcpdump", "-i", "any", "-s", "0", "-w", pcap_container, "tcp", "port", "80"],
        detach=True,
    )
    time.sleep(0.5)
    exec_container("arp-ids-attacker", ["python3", "/app/mitm_attack.py", "--action", "poison-once"])
    _fire(hooks, "attack_active", ctx)
    time.sleep(2)
    suri_al = find_suricata_alert_for_mac(ATTACKER_MAC, since_iso=started, timeout=20)
    mon_ev = find_victim_monitor_event(init_arp, test_id, ATTACKER_MAC)
    al_530 = wait_for_arp_alert(["100530"], mac=ATTACKER_MAC, since_iso=started, test_id=test_id, timeout=30)
    ctx["alert_100530"] = al_530
    _fire(hooks, "alert_seen", ctx)
    resp_iso = wait_for_response_event(test_id, "isolate", timeout=30)
    al_510 = wait_for_alert(test_id, "100510", timeout=30, agent_name="control-node")
    ctx.update({"response": resp_iso, "alert_100510": al_510})
    _fire(hooks, "response_seen", ctx)
    isolated = wait_attacker_isolated(timeout=15)
    ctx["isolated"] = isolated
    _fire(hooks, "isolated", ctx)
    exec_container("arp-ids-victim", ["ip", "neigh", "del", SERVICE_IP, "dev", "eth0"])
    http_after = victim_http_get()
    mac_after, raw_after = get_victim_neighbor()
    login_after_ok, _ = victim_dummy_login(f"{test_id}-post-iso")
    time.sleep(1)
    exec_container("arp-ids-attacker", ["pkill", "-INT", "-f", "tcpdump"])
    time.sleep(1)
    cred_after = extract_credentials_from_pcap(pcap_host)
    pcap_clean = os.path.isfile(pcap_host) and (not bool(cred_after.get("found")))
    ctx.update({"http_after": http_after, "mac_after": mac_after, "login_after_ok": login_after_ok, "pcap_clean": pcap_clean})
    _fire(hooks, "recovered", ctx)
    details += [f"suricata_alert_wazuh={bool(suri_al)}", f"victim_monitor={bool(mon_ev)}",
                f"alert_100530={bool(al_530)}", f"resp_isolate={bool(resp_iso)}",
                f"alert_100510={bool(al_510)}", f"isolated={isolated}",
                f"http_after={http_after}", f"neighbor_after={raw_after}",
                f"login_after_ok={login_after_ok}", f"pcap_exists={os.path.isfile(pcap_host)}",
                f"pcap_credentials_found={bool(cred_after.get('found'))}"]
    passed = (bool(suri_al) and bool(mon_ev) and bool(al_530) and bool(resp_iso)
              and bool(al_510) and isolated and http_after == "200"
              and mac_after == BASELINE_SERVER_MAC and login_after_ok and pcap_clean)
    err = None if passed else "Deteksi korelasi (100530), isolasi otomatis, atau bukti pasca-isolasi belum lengkap (E-SC-P1). Lihat detail teknis."
    rows = [
        {"label": "Alert Suricata di Wazuh", "value": f"tercatat ({ATTACKER_MAC})" if suri_al else "tidak ditemukan"},
        {"label": "Monitor Host (Victim)", "value": "perubahan tidak sah tercatat" if mon_ev else "tidak ditemukan"},
        {"label": "Alert Korelasi (100530)", "value": "tercatat (level 12)" if al_530 else "tidak ditemukan"},
        {"label": "Active Response (control-node)", "value": "isolasi berhasil (rule 100510)" if (resp_iso and al_510) else "gagal / tidak terekam"},
        {"label": "Isolasi Attacker", "value": "terputus dari suricata-net" if isolated else "masih terhubung"},
        {"label": "Pemulihan ARP Victim", "value": f"{mac_after} (sesuai trusted binding)" if mac_after == BASELINE_SERVER_MAC else mac_after},
        {"label": "Pemulihan HTTP → Server A", "value": f"{http_after} OK" if http_after == "200" else f"gagal ({http_after})"},
        {"label": "Login Ulang Pasca-Isolasi", "value": "berhasil langsung ke Server A" if login_after_ok else "gagal"},
        {"label": "PCAP Attacker Pasca-Isolasi", "value": "aman (tidak ada login baru di mitm.pcap)" if pcap_clean else "terbocor / PCAP tidak valid"},
    ]
    res = build_result("P-1", "Unauthorized ARP Poisoning", "ENFORCE", test_id, rows, passed, err, rel_dir, details,
                       extra={"started_at": started, "wazuh_alerts": get_alerts_for_test_id(test_id), "pcap_rel": pcap_rel})
    ctx["result"] = res
    _fire(hooks, "done", ctx)
    return res


def run_scenario_i2(hooks=None):
    ts, rel_dir, _ = make_evidence_dir("I-2")
    test_id = f"sc-i2-{ts}"
    ctx = {"test_id": test_id, "scenario": "I-2"}
    details = [f"test_id={test_id} scenario=I-2 mode=ENFORCE type=network_only"]
    write_scenario_state(test_id, "I-2", "ENFORCE")
    _fire(hooks, "before_start", ctx)
    # Pastikan jendela korelasi 10 detik dari pengujian sebelumnya sudah kedaluwarsa
    time.sleep(7)
    started = _utc_iso()
    ctx["started_at"] = started
    exec_container("arp-ids-victim", ["ip", "neigh", "del", SERVICE_IP, "dev", "eth0"])
    time.sleep(1)
    # Kirim 1 ARP reply tak diminta dari Attacker (tanpa entri neighbor di Victim, arp_accept=0)
    exec_container(
        "arp-ids-attacker",
        [
            "python3", "-c",
            f'from scapy.all import ARP, Ether, sendp; '
            f'sendp(Ether(dst="02:42:ac:1c:00:0a")/ARP(op=2, psrc="{SERVICE_IP}", hwsrc="{ATTACKER_MAC}", '
            f'pdst="172.28.0.10", hwdst="02:42:ac:1c:00:0a"), iface="eth0", verbose=False)',
        ],
    )
    time.sleep(2)
    mac_after, raw_neigh = get_victim_neighbor()
    al_504 = find_suricata_alert_for_mac(ATTACKER_MAC, since_iso=started, timeout=20, skew_sec=0)
    time.sleep(3)
    al_530 = wait_for_arp_alert(["100530"], mac=ATTACKER_MAC, since_iso=started, test_id=test_id, timeout=3, skew_sec=0)
    att_conn = is_attacker_connected()
    details += [
        f"victim_mac_after={mac_after}", f"neighbor={raw_neigh}",
        f"alert_100504={bool(al_504)}", f"alert_100530={bool(al_530)}",
        f"attacker_connected={att_conn}",
    ]
    passed = (mac_after == "unknown") and bool(al_504) and (not al_530) and att_conn
    err = None if passed else "Kontrol negatif I-2 (hanya bukti jaringan) gagal (E-SC-I2). Lihat detail teknis."
    rows = [
        {"label": "ARP Victim Setelah Reply", "value": "tetap kosong (arp_accept=0)" if mac_after == "unknown" else mac_after},
        {"label": "Alert Suricata (100504)", "value": f"tercatat ({ATTACKER_MAC})" if al_504 else "tidak ditemukan"},
        {"label": "Alert Korelasi (100530)", "value": "tidak ada (sesuai)" if not al_530 else "terpicu (false positive)"},
        {"label": "Isolasi Attacker", "value": "tidak ada" if att_conn else "terjadi isolasi (tidak diharapkan)"},
    ]
    res = build_result("I-2", "Kontrol Satu Bukti (Jaringan)", "ENFORCE", test_id, rows, passed, err, rel_dir, details,
                       extra={"started_at": started, "wazuh_alerts": get_alerts_for_test_id(test_id), "false_positive": bool(al_530) or (not att_conn)})
    ctx["result"] = res
    _fire(hooks, "done", ctx)
    return res


def run_scenario_i3(hooks=None):
    ts, rel_dir, _ = make_evidence_dir("I-3")
    test_id = f"sc-i3-{ts}"
    ctx = {"test_id": test_id, "scenario": "I-3"}
    details = [f"test_id={test_id} scenario=I-3 mode=ENFORCE type=endpoint_only"]
    write_scenario_state(test_id, "I-3", "ENFORCE")
    _fire(hooks, "before_start", ctx)
    # Pastikan jendela korelasi 10 detik dari pengujian sebelumnya sudah kedaluwarsa
    time.sleep(7)
    started = _utc_iso()
    ctx["started_at"] = started
    # Ubah tabel neighbor secara lokal di Victim tanpa mengirim paket ARP ke jaringan
    exec_container(
        "arp-ids-victim",
        ["ip", "neigh", "replace", SERVICE_IP, "lladdr", ATTACKER_MAC, "nud", "reachable", "dev", "eth0"],
    )
    time.sleep(2)
    mac_after, raw_neigh = get_victim_neighbor()
    al_501 = wait_for_alert(test_id, "100501", timeout=25)
    time.sleep(3)
    al_530 = wait_for_arp_alert(["100530"], mac=ATTACKER_MAC, since_iso=started, test_id=test_id, timeout=3, skew_sec=0)
    att_conn = is_attacker_connected()
    details += [
        f"victim_mac_after={mac_after}", f"neighbor={raw_neigh}",
        f"alert_100501={bool(al_501)}", f"alert_100530={bool(al_530)}",
        f"attacker_connected={att_conn}",
    ]
    passed = (mac_after == ATTACKER_MAC) and bool(al_501) and (not al_530) and att_conn
    err = None if passed else "Kontrol negatif I-3 (hanya bukti endpoint) gagal (E-SC-I3). Lihat detail teknis."
    rows = [
        {"label": "ARP Victim (Injeksi Lokal)", "value": mac_after},
        {"label": "Alert Endpoint (100501)", "value": "tercatat (level 10)" if al_501 else "tidak ditemukan"},
        {"label": "Alert Korelasi (100530)", "value": "tidak ada (sesuai)" if not al_530 else "terpicu (false positive)"},
        {"label": "Isolasi Attacker", "value": "tidak ada" if att_conn else "terjadi isolasi (tidak diharapkan)"},
    ]
    res = build_result("I-3", "Kontrol Satu Bukti (Endpoint)", "ENFORCE", test_id, rows, passed, err, rel_dir, details,
                       extra={"started_at": started, "wazuh_alerts": get_alerts_for_test_id(test_id), "false_positive": bool(al_530) or (not att_conn)})
    ctx["result"] = res
    _fire(hooks, "done", ctx)
    return res


def run_all_sequence():
    if not is_attacker_connected():
        reset_state()
    sequence = [
        ("A", run_scenario_a),
        ("N-1", run_scenario_n1),
        ("RESET", reset_state),
        ("I-1", run_scenario_i1),
        ("RESET", reset_state),
        ("P-1", run_scenario_p1),
    ]
    all_ok = True
    results = []
    for label, fn in sequence:
        res = fn()
        results.append(res)
        print(f"\n--- {label} ({res['mode']}) ---")
        print(format_cli_table(res))
        if not res["passed"]:
            all_ok = False
    return all_ok, results


def main():
    parser = argparse.ArgumentParser(description="Orkestrator Skenario ARP-IDS")
    parser.add_argument("scenario", choices=["reset", "a", "n1", "i1", "i2", "i3", "p1", "all"])
    parser.add_argument("--test-id", default="")
    parser.add_argument("--service-ip", default=SERVICE_IP)
    parser.add_argument("--old-mac", default=BASELINE_SERVER_MAC)
    parser.add_argument("--new-mac", default="02:42:ac:1c:00:28")
    parser.add_argument("--duration", type=int, default=30)
    parser.add_argument("--json", action="store_true", help="Cetak hasil dalam JSON terstruktur")
    args = parser.parse_args()

    if args.scenario == "all":
        ok, results = run_all_sequence()
        if args.json:
            print(json.dumps({"passed": ok, "results": results}, indent=2))
        sys.exit(0 if ok else 1)

    fn_map = {
        "reset": reset_state,
        "a": run_scenario_a,
        "n1": lambda: run_scenario_n1(args.test_id, args.service_ip, args.old_mac, args.new_mac, args.duration),
        "i1": run_scenario_i1,
        "i2": run_scenario_i2,
        "i3": run_scenario_i3,
        "p1": run_scenario_p1,
    }
    res = fn_map[args.scenario]()
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(format_cli_table(res))
    sys.exit(0 if res["passed"] else 1)


if __name__ == "__main__":
    main()
