#!/usr/bin/env python3
"""
Pembersihan lab ARP-IDS (`./lab.sh bersih`):
- Mode `--sedang` (default): arsipkan evidence/ ke evidence-arsip-<tanggal-jam>/,
  hapus HANYA indeks wazuh-alerts-* pada Wazuh Indexer (tanpa menyentuh indeks lain),
  dan jalankan reset_state().
- Mode `--total`: sama seperti `--sedang`, ditambah mengosongkan log runtime
  (logs/suricata/eve.json, logs/victim/*.json, logs/response/*.json) dan state AR.
- Mode `--dry-run`: tampilkan rencana aksi tanpa melakukan perubahan apa pun.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.environ.get("ARP_IDS_PROJECT_ROOT", os.path.dirname(SCRIPTS_DIR))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from scenario_runner import reset_state

WAZUH_ENV = os.path.join(PROJECT_ROOT, "wazuh-docker", "single-node", ".env")
EVIDENCE_DIR = os.path.join(PROJECT_ROOT, "evidence")
INDEXER_CANDIDATES = ("single-node-wazuh.indexer-1", "wazuh.indexer")

RUNTIME_LOG_FILES = [
    os.path.join(PROJECT_ROOT, "logs", "suricata", "eve.json"),
    os.path.join(PROJECT_ROOT, "logs", "victim", "victim-arp.json"),
    os.path.join(PROJECT_ROOT, "logs", "victim", "victim-app.json"),
    os.path.join(PROJECT_ROOT, "logs", "response", "arp-ids-response.json"),
]
AR_STATE_FILE = os.path.join(PROJECT_ROOT, "logs", "response", "arp-isolate-state.json")


def read_indexer_password():
    if not os.path.isfile(WAZUH_ENV):
        return ""
    with open(WAZUH_ENV, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if s.startswith("WAZUH_INDEXER_PASSWORD="):
                return s.split("=", 1)[1].strip()
    return ""


def find_indexer_container():
    for cand in INDEXER_CANDIDATES:
        p = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", cand],
            capture_output=True, text=True, check=False,
        )
        if p.returncode == 0 and p.stdout.strip() == "true":
            return cand
    return None


def indexer_curl(container, password, method, path):
    curl_cfg = f'user = "admin:{password}"\n'
    p = subprocess.run(
        [
            "docker", "exec", "-i", container,
            "curl", "-sk", "-K", "-", "-X", method,
            f"https://127.0.0.1:9200{path}",
        ],
        input=curl_cfg,
        capture_output=True,
        text=True,
        check=False,
    )
    return p.returncode, (p.stdout or "").strip()


def list_indexer_indices(container, password):
    rc, out = indexer_curl(container, password, "GET", "/_cat/indices?format=json&h=index,docs.count")
    if rc != 0 or not out:
        return [], []
    try:
        items = json.loads(out)
    except Exception:
        return [], []
    alert_indices = []
    other_indices = []
    for item in items:
        idx = str(item.get("index", ""))
        if not idx:
            continue
        if idx.startswith("wazuh-alerts-"):
            alert_indices.append(idx)
        else:
            other_indices.append(idx)
    return sorted(alert_indices), sorted(other_indices)


def archive_evidence(mode, archive_dir, dry_run=False):
    if not os.path.isdir(EVIDENCE_DIR):
        return []
    items = sorted(os.listdir(EVIDENCE_DIR))
    moved = []
    for name in items:
        if mode == "sedang" and name == "baseline-sebelum":
            continue
        moved.append(name)

    if dry_run:
        return moved

    os.makedirs(archive_dir, exist_ok=True)
    for name in moved:
        src = os.path.join(EVIDENCE_DIR, name)
        dst = os.path.join(archive_dir, name)
        if os.path.isdir(src):
            shutil.copytree(src, dst)
            shutil.rmtree(src)
        else:
            shutil.copy2(src, dst)
            os.remove(src)
    return moved


def truncate_runtime_logs(dry_run=False):
    touched = []
    for path in RUNTIME_LOG_FILES:
        if os.path.isfile(path):
            touched.append(os.path.relpath(path, PROJECT_ROOT))
            if not dry_run:
                with open(path, "w", encoding="utf-8"):
                    pass
    if os.path.isfile(AR_STATE_FILE):
        touched.append(os.path.relpath(AR_STATE_FILE, PROJECT_ROOT))
        if not dry_run:
            os.remove(AR_STATE_FILE)
    return touched


def main():
    parser = argparse.ArgumentParser(description="Pembersihan lab ARP-IDS secara aman.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--sedang", action="store_true", help="Arsipkan evidence/ (kecuali baseline-sebelum), hapus wazuh-alerts-*, reset_state")
    group.add_argument("--total", action="store_true", help="Arsipkan seluruh evidence/, hapus wazuh-alerts-*, kosongkan log runtime, reset_state")
    parser.add_argument("--dry-run", action="store_true", help="Tampilkan rencana tanpa mengeksekusi perubahan")
    args = parser.parse_args()

    mode = "total" if args.total else "sedang"
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    archive_name = f"evidence-arsip-{ts}"
    archive_dir = os.path.join(PROJECT_ROOT, archive_name)

    indexer = find_indexer_container()
    pw = read_indexer_password()
    alert_indices, other_indices = ([], [])
    if indexer and pw:
        alert_indices, other_indices = list_indexer_indices(indexer, pw)

    ev_items = archive_evidence(mode, archive_dir, dry_run=True)

    print(f"=== Rencana Pembersihan Lab ARP-IDS (mode: --{mode}{', DRY-RUN' if args.dry_run else ''}) ===")
    print(f"1. Direktori arsip      : {archive_name}/")
    print(f"   Item evidence/       : {', '.join(ev_items) if ev_items else '(kosong)'}")
    if mode == "sedang" and os.path.isdir(os.path.join(EVIDENCE_DIR, "baseline-sebelum")):
        print("   Dipertahankan        : evidence/baseline-sebelum/ (tidak disentuh pada --sedang)")
    print(f"2. Indeks dihapus       : {', '.join(alert_indices) if alert_indices else '(tidak ada indeks wazuh-alerts-*)'}")
    print(f"   Indeks tetap aman    : {len(other_indices)} indeks lain ({', '.join(other_indices[:6])}{'...' if len(other_indices) > 6 else ''})")
    if mode == "total":
        log_list = truncate_runtime_logs(dry_run=True)
        print(f"3. Log runtime          : akan dikosongkan ({', '.join(log_list) if log_list else 'tidak ada'})")
    else:
        print("3. Log runtime          : tidak diubah (--sedang)")
    print("4. Pemulihan state      : menjalankan reset_state()")

    if args.dry_run:
        print("\n[DRY-RUN] Tidak ada perubahan yang dilakukan.")
        sys.exit(0)

    try:
        ans = input("\nKetik 'YA' untuk melanjutkan pembersihan: ").strip()
    except EOFError:
        ans = ""
    if ans != "YA":
        print("[BATAL] Pembersihan dibatalkan oleh pengguna.")
        sys.exit(0)

    # 1. Arsipkan evidence/
    archived = archive_evidence(mode, archive_dir, dry_run=False)
    print(f"[OK] Arsip selesai: {len(archived)} item dipindahkan ke {archive_name}/ (direktori evidence/ tetap dipertahankan).")

    # 2. Hapus HANYA indeks wazuh-alerts-*
    deleted_indices = []
    if indexer and pw:
        for idx in alert_indices:
            if not idx.startswith("wazuh-alerts-"):
                continue
            rc, out = indexer_curl(indexer, pw, "DELETE", f"/{idx}")
            if rc == 0 and '"acknowledged":true' in out:
                deleted_indices.append(idx)
        print(f"[OK] Indeks wazuh-alerts-* dihapus: {len(deleted_indices)} ({', '.join(deleted_indices) if deleted_indices else 'tidak ada'}).")
        _, remaining_other = list_indexer_indices(indexer, pw)
        print(f"[OK] Indeks lain tetap utuh: {len(remaining_other)} indeks.")
    else:
        print("[WARN] Wazuh Indexer tidak berjalan atau kredensial tidak ditemukan; penghapusan indeks dilewati.")

    # 3. Kosongkan log runtime hanya pada --total
    if mode == "total":
        cleared = truncate_runtime_logs(dry_run=False)
        print(f"[OK] Log runtime dikosongkan: {len(cleared)} berkas.")

    # 4. Jalankan reset_state
    print("[*] Menjalankan reset_state()...")
    res = reset_state()
    print(f"[{'OK' if res.get('passed') else 'WARN'}] reset_state selesai: {res.get('status')}")
    sys.exit(0 if res.get("passed") else 1)


if __name__ == "__main__":
    main()
