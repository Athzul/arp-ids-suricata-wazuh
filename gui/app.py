#!/usr/bin/env python3
"""
UI 1 — Panel Kontrol Simulasi (http://localhost:5000)
Interactive simulation control console for ARP Cache Poisoning Detection & Mitigation.
Uses Docker Python SDK (docker.from_env()) via gui/telemetry.py.
"""

import json
import os
import subprocess
import sys
import threading
from datetime import datetime, timezone
from flask import Flask, jsonify, render_template_string, request

GUI_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.environ.get("ARP_IDS_PROJECT_ROOT", os.path.dirname(GUI_DIR))
if GUI_DIR not in sys.path:
    sys.path.insert(0, GUI_DIR)

from telemetry import (
    CONFIG_DIR,
    LOGS_DIR,
    SCRIPTS_DIR,
    VALID_MODES,
    get_infrastructure_status,
    get_mode,
    load_authorizations,
    log_panel_action,
    set_mode,
)

if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)
from check_pcap_credentials import extract_credentials_from_pcap
from register_authorization import register_authorization, reload_wazuh_manager_if_running

app = Flask(__name__)

cached_credential_result = None
current_execution = {
    "running": False,
    "scenario": None,
    "output": "",
    "returncode": None,
    "timestamp": None,
}
exec_lock = threading.Lock()


def get_latest_i1_pcap():
    i1_base = os.path.join(PROJECT_ROOT, "evidence", "I-1")
    if not os.path.exists(i1_base):
        return None
    subdirs = sorted(
        [d for d in os.listdir(i1_base) if os.path.isdir(os.path.join(i1_base, d))],
        reverse=True,
    )
    for sd in subdirs:
        p = os.path.join(i1_base, sd, "mitm.pcap")
        if os.path.exists(p):
            return p
    return None


def run_credential_extraction():
    global cached_credential_result
    pcap_path = get_latest_i1_pcap()
    if not pcap_path:
        return {"found": False, "error": "Belum ada file mitm.pcap di folder evidence/I-1"}

    res = extract_credentials_from_pcap(pcap_path)
    res["source_pcap"] = pcap_path
    cached_credential_result = res
    log_panel_action(
        "extract_credentials",
        {
            "source_pcap": pcap_path,
            "found": res.get("found", False),
            "extracted_user": res.get("best_match", {}).get("extracted_username") if res.get("found") else None,
            "extracted_pass": res.get("best_match", {}).get("extracted_password") if res.get("found") else None,
            "src_ip": res.get("best_match", {}).get("src_ip") if res.get("found") else None,
            "dst_ip": res.get("best_match", {}).get("dst_ip") if res.get("found") else None,
            "packet_timestamp": res.get("best_match", {}).get("timestamp") if res.get("found") else None,
        },
    )
    return res


def run_script_worker(scenario_key, payload=None):
    global current_execution
    payload = payload or {}

    py_args = [scenario_key]
    if scenario_key == "n1":
        if payload.get("test_id"):
            py_args += ["--test-id", str(payload["test_id"])]
        if payload.get("service_ip"):
            py_args += ["--service-ip", str(payload["service_ip"])]
        if payload.get("old_mac"):
            py_args += ["--old-mac", str(payload["old_mac"])]
        if payload.get("new_mac"):
            py_args += ["--new-mac", str(payload["new_mac"])]
        if payload.get("duration_minutes"):
            py_args += ["--duration", str(int(payload["duration_minutes"]))]
    cmd = [sys.executable, os.path.join(SCRIPTS_DIR, "scenario_runner.py")] + py_args
    display_name = f"scenario_runner.py {scenario_key}"

    with exec_lock:
        current_execution["running"] = True
        current_execution["scenario"] = display_name
        current_execution["output"] = f"[{datetime.now().strftime('%H:%M:%S')}] Memulai {display_name}...\n"
        current_execution["returncode"] = None
        current_execution["timestamp"] = datetime.now(timezone.utc).isoformat()

    log_panel_action("run_scenario", {"scenario": scenario_key, "cmd": cmd})

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            cwd=PROJECT_ROOT,
        )
        for line in iter(proc.stdout.readline, ""):
            with exec_lock:
                current_execution["output"] += line
        proc.wait()
        with exec_lock:
            current_execution["returncode"] = proc.returncode
            current_execution["output"] += f"\n[FINISHED] Exit code: {proc.returncode}\n"
        if scenario_key == "i1" and proc.returncode == 0:
            run_credential_extraction()
    except Exception as e:
        with exec_lock:
            current_execution["output"] += f"\n[ERROR] Gagal menjalankan skrip: {e}\n"
            current_execution["returncode"] = -1
    finally:
        with exec_lock:
            current_execution["running"] = False


@app.route("/")
def index():
    return render_template_string(HTML_TEMPLATE)


@app.route("/api/mode", methods=["GET", "POST"])
def api_mode():
    if request.method == "GET":
        return jsonify({"mode": get_mode(), "valid_modes": list(VALID_MODES)})
    payload = request.get_json(silent=True) or {}
    new_mode = (payload.get("mode") or "").strip().upper()
    if new_mode not in VALID_MODES:
        return jsonify({"error": f"Mode harus salah satu dari {VALID_MODES}"}), 400
    saved = set_mode(new_mode)
    return jsonify({"status": "ok", "mode": saved})


@app.route("/api/authorize", methods=["POST"])
def api_authorize():
    payload = request.get_json(silent=True) or {}
    test_id = (payload.get("test_id") or f"auth-n1-{datetime.now().strftime('%Y%m%d%H%M%S')}").strip()
    service_ip = (payload.get("service_ip") or "172.28.0.30").strip()
    old_mac = (payload.get("old_mac") or "02:42:ac:1c:00:1e").strip()
    new_mac = (payload.get("new_mac") or "02:42:ac:1c:00:28").strip()
    duration = int(payload.get("duration_minutes") or 30)
    try:
        entry = register_authorization(
            test_id=test_id,
            service_ip=service_ip,
            old_mac=old_mac,
            new_mac=new_mac,
            duration_minutes=duration,
        )
        reload_wazuh_manager_if_running()
        log_panel_action("register_authorization", entry)
        return jsonify({"status": "registered", "entry": entry})
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/api/credentials", methods=["GET", "POST"])
def api_credentials():
    result = run_credential_extraction()
    return jsonify(result)


@app.route("/api/run/<scenario>", methods=["POST"])
def run_scenario(scenario):
    valid_scenarios = {"reset", "a", "n1", "i1", "p1"}
    if scenario not in valid_scenarios:
        return jsonify({"error": "Skenario tidak dikenal"}), 400

    with exec_lock:
        if current_execution["running"]:
            return jsonify({"error": "Skenario lain sedang berjalan, tunggu selesai"}), 409

    payload = request.get_json(silent=True) or {}
    t = threading.Thread(target=run_script_worker, args=(scenario, payload))
    t.daemon = True
    t.start()
    return jsonify({"status": "started", "scenario": scenario})


@app.route("/api/execution")
def get_execution():
    with exec_lock:
        return jsonify(current_execution)


@app.route("/api/status")
def get_status():
    infra = get_infrastructure_status()
    auth_list = load_authorizations()

    ar_logs = []
    ar_file = os.path.join(LOGS_DIR, "active-responses.log")
    if os.path.exists(ar_file):
        try:
            with open(ar_file, "r", encoding="utf-8", errors="replace") as f:
                for line in reversed(f.readlines()[-8:]):
                    s = line.strip()
                    if not s:
                        continue
                    try:
                        ar_logs.append(json.loads(s))
                    except Exception:
                        ar_logs.append({"raw": s})
        except Exception:
            pass

    arp_events = []
    v_arp_file = os.path.join(LOGS_DIR, "victim-arp.json")
    if os.path.exists(v_arp_file):
        try:
            with open(v_arp_file, "r", encoding="utf-8", errors="replace") as f:
                for line in reversed(f.readlines()[-8:]):
                    s = line.strip()
                    if not s:
                        continue
                    try:
                        arp_events.append(json.loads(s))
                    except Exception:
                        arp_events.append({"raw": s})
        except Exception:
            pass

    return jsonify(
        {
            "timestamp": infra["timestamp"],
            "mode": infra["mode"],
            "docker_available": infra["docker_available"],
            "docker_error": infra["docker_error"],
            "network": infra["network"],
            "containers": infra["containers"],
            "victim_arp": infra["victim_arp"],
            "victim_server_mac": infra["victim_server_mac"],
            "server_actual_mac": infra["server_actual_mac"],
            "attacker": infra["attacker"],
            "http_check": infra["http_check"],
            "authorizations": auth_list,
            "recent_active_responses": ar_logs,
            "recent_arp_events": arp_events,
        }
    )


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>UI 1 — Panel Kontrol Simulasi ARP IDS (localhost:5000)</title>
  <style>
    :root {
      --bg: #0b101b;
      --panel: #131b2b;
      --panel-alt: #182235;
      --border: #27344d;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --blue: #3b82f6;
      --cyan: #06b6d4;
      --green: #10b981;
      --amber: #f59e0b;
      --red: #ef4444;
      --purple: #8b5cf6;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 18px 22px 28px;
      background: var(--bg);
      color: var(--text);
      font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
      font-size: 13.5px;
      line-height: 1.45;
    }
    a { color: inherit; text-decoration: none; }
    .topbar {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      padding-bottom: 14px;
      margin-bottom: 16px;
      border-bottom: 1px solid var(--border);
    }
    .title-wrap h1 {
      margin: 0;
      font-size: 1.35rem;
      font-weight: 700;
      letter-spacing: -0.01em;
    }
    .subtitle { color: var(--muted); font-size: 0.85rem; margin-top: 2px; }
    .nav-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 5px 11px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 600;
      border: 1px solid var(--border);
      background: var(--panel);
    }
    .pill-btn {
      cursor: pointer;
      transition: transform 0.12s ease, border-color 0.12s ease;
    }
    .pill-btn:hover { transform: translateY(-1px); border-color: var(--blue); }
    .pill-ui2 { background: rgba(59, 130, 246, 0.16); border-color: rgba(59, 130, 246, 0.5); color: #93c5fd; }
    .pill-wazuh { background: rgba(139, 92, 246, 0.16); border-color: rgba(139, 92, 246, 0.5); color: #c4b5fd; }
    .pill-evebox { background: rgba(6, 182, 212, 0.16); border-color: rgba(6, 182, 212, 0.5); color: #67e8f9; }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      margin-bottom: 14px;
      overflow: hidden;
    }
    .card-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 10px 14px;
      background: var(--panel-alt);
      border-bottom: 1px solid var(--border);
      font-weight: 600;
      font-size: 0.9rem;
    }
    .card-body { padding: 14px; }
    .infra-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(195px, 1fr));
      gap: 10px;
    }
    .node-box {
      background: #0f1624;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
    }
    .node-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 4px;
    }
    .node-name { font-weight: 700; font-size: 0.88rem; }
    .node-meta { color: var(--muted); font-size: 0.76rem; font-family: Consolas, monospace; }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.72rem;
      font-weight: 700;
      text-transform: uppercase;
    }
    .bg-ok { background: rgba(16, 185, 129, 0.18); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.4); }
    .bg-warn { background: rgba(245, 158, 11, 0.18); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.4); }
    .bg-bad { background: rgba(239, 68, 68, 0.18); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.4); }
    .bg-info { background: rgba(59, 130, 246, 0.18); color: #60a5fa; border: 1px solid rgba(59, 130, 246, 0.4); }
    .bg-muted { background: rgba(148, 163, 184, 0.15); color: #cbd5e1; border: 1px solid rgba(148, 163, 184, 0.35); }
    .controls-row {
      display: grid;
      grid-template-columns: 340px 1fr;
      gap: 14px;
    }
    @media (max-width: 1024px) {
      .controls-row { grid-template-columns: 1fr; }
    }
    .mode-group { display: flex; gap: 8px; margin-bottom: 8px; }
    .mode-btn {
      flex: 1;
      padding: 9px 10px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: #0f1624;
      color: var(--text);
      font-weight: 700;
      cursor: pointer;
      transition: all 0.15s ease;
    }
    .mode-btn:hover { border-color: var(--blue); }
    .mode-btn.active-NORMAL { background: rgba(16, 185, 129, 0.22); border-color: var(--green); color: #6ee7b7; }
    .mode-btn.active-OBSERVE { background: rgba(245, 158, 11, 0.22); border-color: var(--amber); color: #fde68a; }
    .mode-btn.active-ENFORCE { background: rgba(59, 130, 246, 0.24); border-color: var(--blue); color: #93c5fd; }
    .mode-desc { font-size: 0.78rem; color: var(--muted); }
    .scenario-btns {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }
    .btn {
      padding: 9px 14px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: #0f1624;
      color: var(--text);
      font-weight: 600;
      font-size: 0.84rem;
      cursor: pointer;
      transition: all 0.15s ease;
    }
    .btn:hover:not(:disabled) { transform: translateY(-1px); filter: brightness(1.12); }
    .btn:disabled { opacity: 0.5; cursor: not-allowed; }
    .btn-a { border-color: rgba(16, 185, 129, 0.55); background: rgba(16, 185, 129, 0.14); color: #6ee7b7; }
    .btn-n1 { border-color: rgba(6, 182, 212, 0.55); background: rgba(6, 182, 212, 0.14); color: #67e8f9; }
    .btn-i1 { border-color: rgba(239, 68, 68, 0.55); background: rgba(239, 68, 68, 0.14); color: #fca5a5; }
    .btn-p1 { border-color: rgba(59, 130, 246, 0.65); background: rgba(59, 130, 246, 0.18); color: #93c5fd; }
    .btn-reset { border-color: rgba(245, 158, 11, 0.55); background: rgba(245, 158, 11, 0.14); color: #fde68a; }
    .btn-sm { padding: 5px 10px; font-size: 0.76rem; }
    .n1-form {
      margin-top: 10px;
      padding: 10px;
      background: #0f1624;
      border: 1px dashed var(--border);
      border-radius: 8px;
      display: none;
    }
    .n1-form.open { display: block; }
    .form-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 8px;
      margin-bottom: 8px;
    }
    .field label { display: block; font-size: 0.72rem; color: var(--muted); margin-bottom: 2px; }
    .field input {
      width: 100%;
      padding: 6px 8px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--text);
      font-family: Consolas, monospace;
      font-size: 0.8rem;
    }
    .main-grid {
      display: grid;
      grid-template-columns: 5fr 7fr;
      gap: 14px;
    }
    @media (max-width: 1024px) {
      .main-grid { grid-template-columns: 1fr; }
    }
    .console-box {
      background: #05080f;
      color: #4ade80;
      font-family: Consolas, "Courier New", monospace;
      font-size: 0.78rem;
      height: 290px;
      overflow-y: auto;
      padding: 12px;
      border-radius: 8px;
      border: 1px solid #1e293b;
      white-space: pre-wrap;
      word-break: break-word;
    }
    pre {
      background: #090d16;
      color: #7dd3fc;
      padding: 10px;
      border-radius: 6px;
      border: 1px solid #1e293b;
      font-family: Consolas, monospace;
      font-size: 0.77rem;
      margin: 0;
      overflow-x: auto;
    }
    table { width: 100%; border-collapse: collapse; font-size: 0.78rem; }
    th, td { padding: 7px 10px; border-bottom: 1px solid var(--border); text-align: left; }
    th { color: var(--muted); font-weight: 600; background: #0f1624; }
    code { font-family: Consolas, monospace; color: #93c5fd; font-size: 0.78rem; }
    .kv-list { list-style: none; padding: 0; margin: 0; }
    .kv-list li {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 7px 0;
      border-bottom: 1px solid rgba(39, 52, 77, 0.6);
    }
    .kv-list li:last-child { border-bottom: none; }
    .cred-highlight { background: rgba(239, 68, 68, 0.14); color: #fecaca; font-weight: 700; }
  </style>
</head>
<body>
  <div class="topbar">
    <div class="title-wrap">
      <h1>Panel Kontrol Simulasi &mdash; Deteksi &amp; Mitigasi ARP Cache Poisoning</h1>
      <div class="subtitle">Kelompok 7 &bull; Suricata 8.0.7 &bull; Wazuh 4.14.9 &bull; Docker Bridge Network 172.28.0.0/24 &bull; UI 1 (Kontrol)</div>
    </div>
    <div class="nav-actions">
      <span id="top-mode-badge" class="pill">Mode: ...</span>
      <span id="last-update" class="pill" style="color:var(--muted)">Menghubungkan...</span>
      <a href="http://localhost:5001" target="_blank" class="pill pill-btn pill-ui2">📊 UI 2: Dashboard Pemantauan (:5001)</a>
      <a href="https://localhost:5601" target="_blank" class="pill pill-btn pill-wazuh">🛡️ Wazuh Dashboard (:5601)</a>
      <a href="http://127.0.0.1:5636" target="_blank" class="pill pill-btn pill-evebox">📡 EveBox (:5636)</a>
    </div>
  </div>

  <!-- 1. Status Infrastruktur Real-Time -->
  <div class="card">
    <div class="card-header">
      <span>1. Status Infrastruktur Real-Time (Docker Engine API &mdash; <code>docker.from_env()</code>)</span>
      <span id="docker-api-badge" class="badge bg-muted">Checking Docker...</span>
    </div>
    <div class="card-body">
      <div id="infra-grid" class="infra-grid"></div>
    </div>
  </div>

  <!-- 2. Mode Sistem & Eksekusi Skenario -->
  <div class="controls-row">
    <div class="card">
      <div class="card-header"><span>2. Pengatur Mode Sistem</span></div>
      <div class="card-body">
        <div class="mode-group">
          <button id="btn-mode-NORMAL" class="mode-btn" onclick="changeMode('NORMAL')">NORMAL</button>
          <button id="btn-mode-OBSERVE" class="mode-btn" onclick="changeMode('OBSERVE')">OBSERVE</button>
          <button id="btn-mode-ENFORCE" class="mode-btn" onclick="changeMode('ENFORCE')">ENFORCE</button>
        </div>
        <div id="mode-desc" class="mode-desc">
          <strong>NORMAL:</strong> Kondisi baseline tanpa isolasi otomatis.<br>
          <strong>OBSERVE:</strong> Isolasi otomatis dinonaktifkan untuk pengambilan bukti MITM (I-1).<br>
          <strong>ENFORCE:</strong> Wazuh Active Response aktif mengisolasi Attacker via Docker API (N-1 &amp; P-1).
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <span>3. Eksekusi Skenario Pengujian (Urutan Demo: A &rarr; N-1 &rarr; Reset &rarr; I-1 &rarr; Reset &rarr; P-1)</span>
        <button class="btn btn-sm" onclick="toggleN1Form()">⚙️ Parameter Otorisasi N-1</button>
      </div>
      <div class="card-body">
        <div class="scenario-btns">
          <button class="btn btn-a" onclick="triggerRun('a')">A &mdash; Baseline (NORMAL)</button>
          <button class="btn btn-n1" onclick="runN1()">N-1 &mdash; Authorized MAC Change (ENFORCE)</button>
          <button class="btn btn-i1" onclick="triggerRun('i1')">I-1 &mdash; Credential Exposure (OBSERVE)</button>
          <button class="btn btn-p1" onclick="triggerRun('p1')">P-1 &mdash; Unauthorized ARP Poisoning (ENFORCE)</button>
          <button class="btn btn-reset" onclick="triggerRun('reset')">🔄 Reset State</button>
        </div>

        <div id="n1-form" class="n1-form">
          <div style="font-weight:600; margin-bottom:6px; color:#67e8f9;">Catatan Otorisasi Redeployment Server A (N-1)</div>
          <div class="form-grid">
            <div class="field"><label>test_id</label><input id="n1-test-id" placeholder="auto-generated jika kosong"></div>
            <div class="field"><label>service_ip</label><input id="n1-service-ip" value="172.28.0.30"></div>
            <div class="field"><label>old_mac</label><input id="n1-old-mac" value="02:42:ac:1c:00:1e"></div>
            <div class="field"><label>new_mac</label><input id="n1-new-mac" value="02:42:ac:1c:00:28"></div>
            <div class="field"><label>valid_until (+menit)</label><input id="n1-duration" type="number" value="30" min="1" max="1440"></div>
          </div>
          <div style="display:flex; gap:8px;">
            <button class="btn btn-n1 btn-sm" onclick="registerOnlyN1()">Daftarkan Otorisasi Saja</button>
            <button class="btn btn-p1 btn-sm" onclick="runN1()">Daftarkan &amp; Jalankan Skenario N-1</button>
          </div>
        </div>
      </div>
    </div>
  </div>

  <!-- 3. Detail Status + Live Console -->
  <div class="main-grid">
    <div>
      <div class="card">
        <div class="card-header"><span>Konektivitas &amp; Status Jaringan Bridge</span></div>
        <div class="card-body">
          <ul class="kv-list">
            <li><span>Docker Bridge (<code>suricata-net</code>)</span><span id="attacker-net-badge" class="badge bg-muted">-</span></li>
            <li><span>Victim &rarr; Server A (<code>http://172.28.0.30/</code>)</span><span id="http-badge" class="badge bg-muted">-</span></li>
            <li><span>MAC Aktual Server A</span><code id="server-mac-val">-</code></li>
            <li><span>MAC Server A di ARP Victim</span><code id="victim-mac-val">-</code></li>
          </ul>
        </div>
      </div>

      <div class="card">
        <div class="card-header"><span>Victim Neighbor Cache (<code>ip neigh show</code>)</span></div>
        <div class="card-body"><pre id="victim-arp">Memuat...</pre></div>
      </div>

      <div class="card">
        <div class="card-header"><span>Catatan Otorisasi Aktif (<code>authorized-changes.json</code>)</span></div>
        <div class="card-body" style="padding:0; overflow-x:auto;">
          <table>
            <thead>
              <tr><th>Test ID</th><th>Service IP</th><th>Old &rarr; New MAC</th><th>Berlaku</th></tr>
            </thead>
            <tbody id="auth-table">
              <tr><td colspan="4" style="text-align:center; color:var(--muted);">Memuat...</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <div>
      <div class="card">
        <div class="card-header">
          <span>4. Live Log Eksekusi Skenario</span>
          <span id="exec-status" class="badge bg-muted">Idle</span>
        </div>
        <div class="card-body">
          <div id="console-output" class="console-box">Siap. Pilih skenario atau Reset State di atas untuk memulai.</div>
        </div>
      </div>

      <div class="card" style="border-color: rgba(245, 158, 11, 0.5);">
        <div class="card-header">
          <span style="color:#fbbf24;">🔓 Bukti Packet Capture Kredensial Plaintext (Skenario I-1)</span>
          <button class="btn btn-sm" onclick="loadCredentials()">🔍 Ekstrak PCAP Terbaru</button>
        </div>
        <div class="card-body" id="cred-display">
          <span style="color:var(--muted);">Menunggu hasil capture I-1 (<code>mitm.pcap</code>)...</span>
        </div>
      </div>

      <div class="card">
        <div class="card-header"><span>Log Active Response &amp; Victim ARP Monitor Terbaru</span></div>
        <div class="card-body" style="display:grid; gap:10px;">
          <div>
            <div style="font-size:0.75rem; color:var(--muted); margin-bottom:4px;">Active Response (<code>logs/active-responses.log</code>):</div>
            <pre id="ar-tail" style="max-height:115px; overflow-y:auto;">-</pre>
          </div>
          <div>
            <div style="font-size:0.75rem; color:var(--muted); margin-bottom:4px;">Victim ARP Monitor (<code>logs/victim-arp.json</code>):</div>
            <pre id="arp-tail" style="max-height:115px; overflow-y:auto;">-</pre>
          </div>
        </div>
      </div>
    </div>
  </div>

<script>
  function toggleN1Form() {
    document.getElementById('n1-form').classList.toggle('open');
  }

  function renderMode(mode) {
    const badge = document.getElementById('top-mode-badge');
    badge.innerText = 'Mode: ' + mode;
    badge.style.borderColor = mode === 'ENFORCE' ? '#3b82f6' : (mode === 'OBSERVE' ? '#f59e0b' : '#10b981');
    ['NORMAL', 'OBSERVE', 'ENFORCE'].forEach(m => {
      const btn = document.getElementById('btn-mode-' + m);
      btn.className = 'mode-btn' + (m === mode ? ' active-' + m : '');
    });
  }

  function changeMode(mode) {
    fetch('/api/mode', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({mode})
    }).then(r => r.json()).then(d => {
      if (d.mode) renderMode(d.mode);
    });
  }

  function registerOnlyN1() {
    const payload = {
      test_id: document.getElementById('n1-test-id').value.trim(),
      service_ip: document.getElementById('n1-service-ip').value.trim(),
      old_mac: document.getElementById('n1-old-mac').value.trim(),
      new_mac: document.getElementById('n1-new-mac').value.trim(),
      duration_minutes: parseInt(document.getElementById('n1-duration').value || '30', 10)
    };
    fetch('/api/authorize', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload)
    }).then(r => r.json()).then(d => {
      if (d.error) alert('Gagal: ' + d.error);
      else updateStatus();
    });
  }

  function runN1() {
    const payload = {
      test_id: document.getElementById('n1-test-id').value.trim(),
      service_ip: document.getElementById('n1-service-ip').value.trim(),
      old_mac: document.getElementById('n1-old-mac').value.trim(),
      new_mac: document.getElementById('n1-new-mac').value.trim(),
      duration_minutes: parseInt(document.getElementById('n1-duration').value || '30', 10)
    };
    triggerRun('n1', payload);
  }

  function triggerRun(scenario, payload) {
    fetch('/api/run/' + scenario, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload || {})
    }).then(r => r.json()).then(d => {
      if (d.error) alert('Error: ' + d.error);
      else updateConsole();
    });
  }

  function updateStatus() {
    fetch('/api/status').then(r => r.json()).then(data => {
      document.getElementById('last-update').innerText = 'Update: ' + new Date(data.timestamp).toLocaleTimeString();
      renderMode(data.mode);

      const dBadge = document.getElementById('docker-api-badge');
      if (data.docker_available) {
        dBadge.className = 'badge bg-ok';
        dBadge.innerText = 'Docker Engine API Ready';
      } else {
        dBadge.className = 'badge bg-bad';
        dBadge.innerText = 'Docker Offline';
      }

      const order = ['victim', 'attacker', 'server', 'suricata', 'wazuh_manager', 'control_node'];
      const grid = document.getElementById('infra-grid');
      grid.innerHTML = order.map(k => {
        const c = data.containers[k] || {};
        let badgeCls = 'bg-bad';
        let badgeTxt = c.status || 'offline';
        if (c.running) {
          badgeCls = 'bg-ok';
          badgeTxt = 'RUNNING';
        }
        if (k === 'attacker' && c.running && !data.attacker.connected) {
          badgeCls = 'bg-warn';
          badgeTxt = 'ISOLATED';
        }
        if (k === 'attacker' && data.attacker.attack_active) {
          badgeCls = 'bg-bad';
          badgeTxt = 'MITM ACTIVE';
        }
        return `
          <div class="node-box">
            <div class="node-head">
              <span class="node-name">${c.label || k}</span>
              <span class="badge ${badgeCls}">${badgeTxt}</span>
            </div>
            <div class="node-meta">${c.ip || '-'} &bull; ${c.mac || '-'}</div>
            <div style="font-size:0.74rem; color:var(--muted); margin-top:3px;">${c.role || ''}</div>
          </div>`;
      }).join('');

      const attNet = document.getElementById('attacker-net-badge');
      if (data.attacker.connected) {
        attNet.className = 'badge bg-ok';
        attNet.innerText = 'Connected (suricata-net)';
      } else {
        attNet.className = 'badge bg-bad';
        attNet.innerText = 'ISOLATED';
      }

      const httpBadge = document.getElementById('http-badge');
      if (data.http_check === '200') {
        httpBadge.className = 'badge bg-ok';
        httpBadge.innerText = 'HTTP 200 OK';
      } else {
        httpBadge.className = 'badge bg-bad';
        httpBadge.innerText = 'Status: ' + data.http_check;
      }

      document.getElementById('server-mac-val').innerText = data.server_actual_mac || '-';
      document.getElementById('victim-mac-val').innerText = data.victim_server_mac || '-';
      document.getElementById('victim-arp').innerText = data.victim_arp || '-';

      const tbody = document.getElementById('auth-table');
      if (data.authorizations && data.authorizations.length) {
        tbody.innerHTML = data.authorizations.map(a => `
          <tr>
            <td><code>${a.test_id}</code></td>
            <td>${a.service_ip}</td>
            <td><code>${a.old_mac || '-'}</code> &rarr; <code>${a.new_mac}</code></td>
            <td><span class="badge ${a.active ? 'bg-info' : 'bg-muted'}">${a.remaining}</span></td>
          </tr>`).join('');
      } else {
        tbody.innerHTML = '<tr><td colspan="4" style="text-align:center; color:var(--muted);">Belum ada otorisasi</td></tr>';
      }

      document.getElementById('ar-tail').innerText = data.recent_active_responses.length
        ? data.recent_active_responses.map(x => JSON.stringify(x)).join('\\n')
        : 'Belum ada log Active Response';

      document.getElementById('arp-tail').innerText = data.recent_arp_events.length
        ? data.recent_arp_events.map(x => JSON.stringify(x)).join('\\n')
        : 'Belum ada event Victim ARP Monitor';
    }).catch(e => console.error(e));
  }

  let wasRunning = false;
  function updateConsole() {
    fetch('/api/execution').then(r => r.json()).then(data => {
      const badge = document.getElementById('exec-status');
      const box = document.getElementById('console-output');
      if (data.running) {
        badge.className = 'badge bg-warn';
        badge.innerText = 'Running ' + data.scenario;
      } else if (data.returncode === 0) {
        badge.className = 'badge bg-ok';
        badge.innerText = 'PASS (' + data.scenario + ')';
        if (wasRunning && data.scenario === 'scenario_runner.py i1') {
          loadCredentials();
        }
      } else if (data.returncode !== null) {
        badge.className = 'badge bg-bad';
        badge.innerText = 'FAIL (' + data.scenario + ')';
      } else {
        badge.className = 'badge bg-muted';
        badge.innerText = 'Idle';
      }
      wasRunning = !!data.running;
      if (data.output) {
        box.innerText = data.output;
        box.scrollTop = box.scrollHeight;
      }
    });
  }

  function loadCredentials() {
    const box = document.getElementById('cred-display');
    box.innerHTML = '<span style="color:#67e8f9;">Membedah PCAP terbaru...</span>';
    fetch('/api/credentials', { method: 'POST' }).then(r => r.json()).then(data => {
      if (!data.found) {
        box.innerHTML = `<span style="color:#f87171;">${data.error || 'Kredensial tidak ditemukan.'}</span>`;
        return;
      }
      const b = data.best_match;
      box.innerHTML = `
        <table>
          <tbody>
            <tr><th style="width:180px;">File PCAP</th><td><code>${data.source_pcap}</code></td></tr>
            <tr><th>Waktu Tangkap</th><td>${b.timestamp} (Packet #${b.packet_index})</td></tr>
            <tr><th>Alur IP / MAC</th><td><code>${b.src_ip}</code> (${b.src_mac}) &rarr; <code>${b.dst_ip}</code> (${b.dst_mac})</td></tr>
            <tr><th>HTTP Request</th><td><code>${b.http_request}</code></td></tr>
            <tr class="cred-highlight"><th>Username Plaintext</th><td>${b.extracted_username}</td></tr>
            <tr class="cred-highlight"><th>Password Plaintext</th><td>${b.extracted_password}</td></tr>
            <tr><th>Raw Body</th><td><code>${b.raw_body}</code></td></tr>
          </tbody>
        </table>`;
    });
  }

  setInterval(updateStatus, 2500);
  setInterval(updateConsole, 1000);
  updateStatus();
  updateConsole();
  loadCredentials();
</script>
</body>
</html>
"""

if __name__ == "__main__":
    print("[INFO] Starting UI 1 (Panel Kontrol Simulasi) on http://localhost:5000 ...")
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
