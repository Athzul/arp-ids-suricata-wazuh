#!/usr/bin/env python3
"""
Linux Launcher for ARP Cache Poisoning Detection & Mitigation Lab
Starts Docker checks, Wazuh + Lab containers, UI 1 (:5000), and UI 2 (:5001),
and opens both web interfaces in the default browser.
"""

import os
import socket
import subprocess
import sys
import threading
import time
import webbrowser

import docker
from werkzeug.serving import make_server


def resolve_project_root():
    candidates = []
    if getattr(sys, "frozen", False):
        candidates.append(os.path.dirname(os.path.abspath(sys.executable)))
    candidates.append(os.path.dirname(os.path.abspath(__file__)))
    candidates.append(os.getcwd())
    for c in candidates:
        if os.path.isfile(os.path.join(c, "compose.yaml")):
            return c
    return candidates[0]


PROJECT_ROOT = resolve_project_root()
os.environ["ARP_IDS_PROJECT_ROOT"] = PROJECT_ROOT

GUI_DIR = os.path.join(PROJECT_ROOT, "gui")
SCRIPTS_DIR = os.path.join(PROJECT_ROOT, "scripts")
for p in (GUI_DIR, SCRIPTS_DIR):
    if os.path.isdir(p) and p not in sys.path:
        sys.path.insert(0, p)

# Import Flask apps (also ensures PyInstaller bundles them cleanly)
from app import app as ui1_app  # noqa: E402
from dashboard import app as ui2_app  # noqa: E402


def wait_for_docker(timeout_sec=180):
    print("[1/4] Memeriksa koneksi Docker Engine...")
    launched = False
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        try:
            client = docker.from_env()
            client.ping()
            ver = client.version().get("Version", "unknown")
            client.close()
            print(f"      [OK] Docker Engine aktif (versi {ver}).")
            return True
        except Exception:
            if not launched:
                print("      [!] Docker Engine belum berjalan. Jalankan: sudo systemctl start docker")
                print("      [*] Menunggu Docker Engine siap...", end="", flush=True)
                launched = True
            else:
                print(".", end="", flush=True)
            time.sleep(3)
    print("\n      [ERROR] Timeout menunggu Docker Engine siap.")
    return False


def run_compose(cmd, cwd, label):
    print(f"      -> {label} ...")
    proc = subprocess.run(cmd, cwd=cwd)
    if proc.returncode != 0:
        print(f"      [WARN] Command exited with code {proc.returncode}: {' '.join(cmd)}")
        return False
    return True


def start_containers():
    print("\n[2/4] Menjalankan stack Docker (Wazuh & Lab ARP-IDS)...")
    wazuh_dir = os.path.join(PROJECT_ROOT, "wazuh-docker", "single-node")
    wazuh_env = os.path.join(wazuh_dir, ".env")
    if os.path.isfile(os.path.join(wazuh_dir, "docker-compose.yml")) and os.path.isfile(wazuh_env):
        run_compose(["docker", "compose", "up", "-d"], cwd=wazuh_dir, label="Menyalakan Wazuh Single-Node (Manager/Indexer/Dashboard/Agent)")
    else:
        print("      [INFO] wazuh-docker/single-node/.env tidak ditemukan, melewati stack Wazuh penuh.")

    ok = run_compose(
        ["docker", "compose", "up", "-d", "--build"],
        cwd=PROJECT_ROOT,
        label="Build & start container lab (compose.yaml)",
    )
    if not ok:
        print("      [ERROR] Gagal menjalankan docker compose lab.")
        return False

    print("      [*] Memverifikasi status container...")
    required = [
        "arp-ids-victim",
        "arp-ids-attacker",
        "arp-ids-server",
        "arp-ids-suricata",
        "arp-ids-victim-monitor",
        "arp-ids-control-node",
    ]
    client = docker.from_env()
    try:
        for _ in range(20):
            all_up = True
            for name in required:
                try:
                    c = client.containers.get(name)
                    if c.status != "running":
                        all_up = False
                        break
                except Exception:
                    all_up = False
                    break
            if all_up:
                break
            time.sleep(1.5)

        for name in required + ["single-node-wazuh.manager-1", "single-node-wazuh.dashboard-1", "arp-ids-evebox"]:
            try:
                c = client.containers.get(name)
                print(f"         - {name:<32} : {c.status}")
            except Exception:
                print(f"         - {name:<32} : tidak ditemukan / opsional")
    finally:
        client.close()
    return True


def is_port_in_use(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def read_wazuh_credentials():
    env_path = os.path.join(PROJECT_ROOT, "wazuh-docker", "single-node", ".env")
    creds = {}
    if os.path.isfile(env_path):
        try:
            with open(env_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if "=" in line and not line.startswith("#"):
                        k, v = line.split("=", 1)
                        creds[k.strip()] = v.strip()
        except Exception:
            pass
    return creds


def start_web_servers():
    print("\n[3/4] Menjalankan Web Server UI 1 (:5000) & UI 2 (:5001)...")
    servers = []
    for port, flask_app, name in [
        (5000, ui1_app, "UI 1 (Panel Kontrol Simulasi)"),
        (5001, ui2_app, "UI 2 (Dashboard Pemantauan Read-Only)"),
    ]:
        if is_port_in_use(port):
            print(f"      [WARN] Port {port} sudah dipakai oleh proses lain. Melewati start {name}.")
            continue
        srv = make_server("127.0.0.1", port, flask_app, threaded=True)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        servers.append(srv)
        print(f"      [OK] {name} aktif di http://localhost:{port}")
    return servers


def print_guide():
    creds = read_wazuh_credentials()
    idx_pwd = creds.get("WAZUH_INDEXER_PASSWORD", "(lihat wazuh-docker/single-node/.env)")
    print("\n" + "=" * 74)
    print("  SIMULASI DETEKSI & MITIGASI ARP CACHE POISONING — KELOMPOK 7")
    print("=" * 74)
    print(f"  Workspace         : {PROJECT_ROOT}")
    print("  UI 1 (Kontrol)    : http://localhost:5000")
    print("  UI 2 (Monitoring) : http://localhost:5001")
    print("  EveBox (Suricata) : http://127.0.0.1:5636")
    print("  Wazuh Dashboard   : https://localhost:5601")
    print(f"  Login Wazuh       : username = admin | password = {idx_pwd}")
    print("-" * 74)
    print("  URUTAN LANGKAH DEMONSTRASI (via UI 1):")
    print("   1. Skenario A (NORMAL)   : Uji HTTP Baseline & Validasi Trusted Binding")
    print("   2. Skenario N-1 (ENFORCE): Registrasi Otorisasi & Redeploy Server A")
    print("   3. Reset State           : Kembalikan ke kondisi baseline awal")
    print("   4. Skenario I-1 (OBSERVE): ARP Spoofing + MITM + Bukti Kredensial PCAP")
    print("   5. Reset State           : Hentikan serangan & bersihkan ARP cache")
    print("   6. Skenario P-1 (ENFORCE): Serangan -> Rule 100501 -> Isolasi Attacker")
    print("=" * 74)
    print("  Tekan Ctrl+C atau tutup jendela ini untuk menghentikan server UI.\n")


def main():
    if not wait_for_docker():
        sys.exit(1)

    start_containers()
    servers = start_web_servers()
    print_guide()

    print("[4/4] Membuka UI 1 & UI 2 di browser default...")
    time.sleep(1.0)
    webbrowser.open("http://localhost:5000")
    time.sleep(0.5)
    webbrowser.open("http://localhost:5001")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[INFO] Menghentikan server UI...")
        for srv in servers:
            try:
                srv.shutdown()
            except Exception:
                pass


if __name__ == "__main__":
    main()
