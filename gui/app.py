#!/usr/bin/env python3
"""
Panel Kontrol Simulasi ARP-IDS (http://127.0.0.1:5000).
Memanggil modul orkestrasi Fase 3 secara langsung tanpa duplikasi logika.
"""

import json
import os
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from flask import Flask, jsonify, render_template_string, request, send_file

GUI_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.environ.get("ARP_IDS_PROJECT_ROOT", os.path.dirname(GUI_DIR))
SCRIPTS_DIR = os.path.join(PROJECT_ROOT, "scripts")
CONFIG_DIR = os.path.join(PROJECT_ROOT, "config")
EVIDENCE_DIR = os.path.join(PROJECT_ROOT, "evidence")
PANEL_LOG = os.path.join(GUI_DIR, "panel-actions.log")

if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from check_pcap_credentials import extract_credentials_from_pcap
from lab_docker import is_attacker_connected, run_cmd
from lab_report import sanitize_text
from lab_wazuh import get_active_agents, get_alerts_for_test_id
from scenario_runner import (
    reset_state,
    run_scenario_a,
    run_scenario_i1,
    run_scenario_n1,
    run_scenario_p1,
)

app = Flask(__name__)
VALID_MODES = ("NORMAL", "OBSERVE", "ENFORCE")
DEMO_STEPS = [
    {"idx": 0, "key": "a", "id": "A", "name": "Baseline", "mode": "NORMAL",
     "prereq": "Container lab aktif dan tidak ada serangan berjalan."},
    {"idx": 1, "key": "n1", "id": "N-1", "name": "Perubahan MAC Sah", "mode": "ENFORCE",
     "prereq": "Baseline A selesai; otorisasi didaftarkan sebelum redeploy."},
    {"idx": 2, "key": "reset", "id": "Reset", "name": "Reset State (1)", "mode": "ENFORCE",
     "prereq": "Kembalikan Server A ke MAC baseline sebelum uji MITM."},
    {"idx": 3, "key": "i1", "id": "I-1", "name": "Credential Exposure", "mode": "OBSERVE",
     "prereq": "Lab dalam baseline bersih; mode OBSERVE agar bukti PCAP terekam."},
    {"idx": 4, "key": "reset", "id": "Reset", "name": "Reset State (2)", "mode": "ENFORCE",
     "prereq": "Hentikan MITM dan bersihkan ARP cache sebelum uji mitigasi."},
    {"idx": 5, "key": "p1", "id": "P-1", "name": "ARP Poisoning Tidak Sah", "mode": "ENFORCE",
     "prereq": "Lab bersih dalam mode ENFORCE agar Active Response mengisolasi penyerang."},
]

state_lock = threading.Lock()
run_state = {
    "running": False,
    "active_idx": None,
    "sequence_running": False,
    "started_at": None,
    "steps": {s["idx"]: {"status": "belum", "result": None} for s in DEMO_STEPS},
}


def log_panel_action(action, details):
    safe = sanitize_text(json.dumps(details, separators=(",", ":")))
    entry = {"timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), "action": action, "info": safe}
    with open(PANEL_LOG, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry) + "\n")


def read_mode():
    p = os.path.join(CONFIG_DIR, "mode.txt")
    if os.path.isfile(p):
        val = open(p, encoding="utf-8").read().strip().upper()
        if val in VALID_MODES:
            return val
    return "ENFORCE"


def write_mode(mode):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    with open(os.path.join(CONFIG_DIR, "mode.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(mode + "\n")
    log_panel_action("set_mode", {"mode": mode})


def container_running(name):
    rc, out, _ = run_cmd(["docker", "inspect", "-f", "{{.State.Running}}", name])
    return rc == 0 and out.strip() == "true"


def get_latest_i1_pcap():
    base = os.path.join(EVIDENCE_DIR, "I-1")
    if not os.path.isdir(base):
        return None
    for sub in sorted(os.listdir(base), reverse=True):
        cand = os.path.join(base, sub, "mitm.pcap")
        if os.path.isfile(cand):
            return cand
    return None


def parse_pcap_attacker_view(pcap_path):
    res = extract_credentials_from_pcap(pcap_path)
    rel = os.path.relpath(pcap_path, PROJECT_ROOT)
    rows = []
    for m in res.get("matches", []):
        rows.append({
            "packet": m.get("packet_index"),
            "time": m.get("timestamp", "")[:19].replace("T", " "),
            "ip_path": f"{m.get('src_ip')} -> {m.get('dst_ip')}",
            "mac_path": f"{m.get('src_mac')} -> {m.get('dst_mac')}",
            "request": m.get("http_request", "POST /login"),
            "username": m.get("extracted_username", ""),
            "password": m.get("extracted_password", ""),
        })
    return {
        "found": bool(rows),
        "pcap_rel": rel,
        "rows": rows,
        "tshark_cmd": f'tshark -r {rel} -Y "http.request.method == POST" -T fields -e frame.number -e ip.src -e ip.dst -e eth.src -e eth.dst -e http.file_data',
        "note": "Terlihat di Wazuh: aktivitas ARP (100501/100530). Tidak terlihat di Wazuh: isi kredensial.",
    }


def _execute_step(step_idx, n1_params=None):
    step = DEMO_STEPS[step_idx]
    n1_params = n1_params or {}
    key = step["key"]
    started = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    with state_lock:
        run_state["running"] = True
        run_state["active_idx"] = step_idx
        run_state["started_at"] = started
        run_state["steps"][step_idx]["status"] = "berjalan"
    log_panel_action("run_step", {"idx": step_idx, "scenario": step["id"]})
    try:
        if key == "a":
            res = run_scenario_a()
        elif key == "n1":
            res = run_scenario_n1(
                test_id=n1_params.get("test_id", ""),
                new_mac=n1_params.get("new_mac", "02:42:ac:1c:00:28"),
                duration=int(n1_params.get("duration", 30)),
            )
        elif key == "i1":
            res = run_scenario_i1()
        elif key == "p1":
            res = run_scenario_p1()
        else:
            res = reset_state()
        res["started_at"] = started
        with state_lock:
            run_state["steps"][step_idx]["result"] = res
            run_state["steps"][step_idx]["status"] = "lulus" if res.get("passed") else "gagal"
        return bool(res.get("passed"))
    except Exception:
        with state_lock:
            run_state["steps"][step_idx]["status"] = "gagal"
            run_state["steps"][step_idx]["result"] = {
                "scenario": step["id"], "name": step["name"], "mode": step["mode"],
                "passed": False, "status": "GAGAL", "rows": [{"label": "Hasil", "value": "GAGAL"}],
                "error": "Eksekusi skenario terhenti karena gangguan layanan (E-UI-01). Periksa status container.",
                "started_at": started, "wazuh_alerts": [],
            }
        return False
    finally:
        with state_lock:
            if not run_state["sequence_running"]:
                run_state["running"] = False


def _run_sequence_worker(n1_params):
    with state_lock:
        run_state["sequence_running"] = True
        run_state["running"] = True
    try:
        for s in DEMO_STEPS:
            ok = _execute_step(s["idx"], n1_params=n1_params)
            if not ok:
                break
            time.sleep(2)
    finally:
        with state_lock:
            run_state["sequence_running"] = False
            run_state["running"] = False


@app.route("/")
def index():
    return render_template_string(HTML_TEMPLATE, root_dir=str(PROJECT_ROOT).replace("\\", "/"))


@app.route("/api/status")
def api_status():
    rc_d, _, _ = run_cmd(["docker", "info", "--format", "{{.ServerVersion}}"])
    agents = get_active_agents()
    active_agents = sum(1 for a in agents if a.get("status", "").lower() == "active")
    return jsonify({
        "mode": read_mode(),
        "services": {
            "docker": rc_d == 0,
            "wazuh": container_running("single-node-wazuh.manager-1"),
            "suricata": container_running("arp-ids-suricata"),
            "monitor": container_running("arp-ids-victim-monitor"),
            "control_node": container_running("arp-ids-control-node"),
        },
        "agents_active": active_agents,
        "agents_total": 3,
        "attacker_connected": is_attacker_connected(),
    })


@app.route("/api/mode", methods=["POST"])
def api_mode():
    mode = ((request.get_json(silent=True) or {}).get("mode") or "").strip().upper()
    if mode not in VALID_MODES:
        return jsonify({"error": "Mode harus NORMAL, OBSERVE, atau ENFORCE."}), 400
    write_mode(mode)
    return jsonify({"mode": mode})


@app.route("/api/state")
def api_state():
    with state_lock:
        snapshot = {
            "running": run_state["running"],
            "sequence_running": run_state["sequence_running"],
            "active_idx": run_state["active_idx"],
            "steps": [],
        }
        for s in DEMO_STEPS:
            st = run_state["steps"][s["idx"]]
            res = st["result"]
            detail_text = ""
            alerts = []
            if res:
                dpath = os.path.join(PROJECT_ROOT, res.get("detail_log", ""))
                if os.path.isfile(dpath):
                    detail_text = open(dpath, encoding="utf-8", errors="replace").read()
                if res.get("test_id"):
                    alerts = get_alerts_for_test_id(res["test_id"], limit=6, since_iso=res.get("started_at"))
            snapshot["steps"].append({
                **s,
                "status": st["status"],
                "result": res,
                "detail_text": detail_text,
                "wazuh_alerts": alerts,
            })
    return jsonify(snapshot)


@app.route("/api/run/<int:step_idx>", methods=["POST"])
def api_run_step(step_idx):
    if step_idx < 0 or step_idx >= len(DEMO_STEPS):
        return jsonify({"error": "Langkah tidak ditemukan."}), 400
    with state_lock:
        if run_state["running"]:
            return jsonify({"error": "Skenario lain sedang berjalan. Tunggu hingga selesai."}), 409
    params = request.get_json(silent=True) or {}
    t = threading.Thread(target=_execute_step, args=(step_idx, params), daemon=True)
    t.start()
    return jsonify({"status": "started", "idx": step_idx})


@app.route("/api/run-all", methods=["POST"])
def api_run_all():
    with state_lock:
        if run_state["running"]:
            return jsonify({"error": "Skenario lain sedang berjalan. Tunggu hingga selesai."}), 409
    params = request.get_json(silent=True) or {}
    t = threading.Thread(target=_run_sequence_worker, args=(params,), daemon=True)
    t.start()
    return jsonify({"status": "started"})


@app.route("/api/attacker-view")
def api_attacker_view():
    pcap = get_latest_i1_pcap()
    if not pcap:
        return jsonify({"found": False, "rows": [], "note": "Jalankan skenario I-1 terlebih dahulu untuk menghasilkan mitm.pcap."})
    return jsonify(parse_pcap_attacker_view(pcap))


@app.route("/api/pcap/download")
def api_pcap_download():
    pcap = get_latest_i1_pcap()
    if not pcap:
        return jsonify({"error": "File PCAP belum tersedia."}), 404
    return send_file(pcap, as_attachment=True, download_name="mitm.pcap")


@app.route("/api/cdb-list")
def api_cdb_list():
    """Read-only viewer isi CDB list authorized-mac langsung dari Wazuh Manager."""
    try:
        proc = subprocess.run(
            ["docker", "exec", "single-node-wazuh.manager-1", "cat", "/var/ossec/etc/lists/authorized-mac"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode != 0:
            return jsonify({"ok": False, "entries": [], "note": "Wazuh Manager belum aktif atau CDB list belum tersedia."})
        entries = []
        for ln in proc.stdout.splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            if ":" in s:
                k, v = s.split(":", 1)
                entries.append({"key": k.strip(), "value": v.strip()})
            else:
                entries.append({"key": s, "value": ""})
        return jsonify({"ok": True, "entries": entries, "count": len(entries)})
    except Exception:
        return jsonify({"ok": False, "entries": [], "note": "Gagal membaca CDB list dari Wazuh Manager."})


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Panel Kontrol Simulasi ARP-IDS</title>
  <style>
    :root {
      --bg: #f8fafc;
      --surface: #ffffff;
      --surface-alt: #f1f5f9;
      --border: #cbd5e1;
      --text: #0f172a;
      --muted: #475569;
      --accent: #1d4ed8;
      --accent-bg: #eff6ff;
      --ok: #15803d;
      --ok-bg: #f0fdf4;
      --err: #b91c1c;
      --err-bg: #fef2f2;
      --warn: #a16207;
      --warn-bg: #fefce8;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0f172a;
        --surface: #1e293b;
        --surface-alt: #0f172a;
        --border: #334155;
        --text: #f1f5f9;
        --muted: #94a3b8;
        --accent: #60a5fa;
        --accent-bg: #172554;
        --ok: #4ade80;
        --ok-bg: #052e16;
        --err: #f87171;
        --err-bg: #450a0a;
        --warn: #facc15;
        --warn-bg: #422006;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      font-size: 14px;
      line-height: 1.5;
    }
    button:focus-visible, a:focus-visible, input:focus-visible, summary:focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: 2px;
    }
    .statusbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      padding: 12px 24px;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
    }
    .brand { font-size: 16px; font-weight: 700; }
    .status-items { display: flex; flex-wrap: wrap; align-items: center; gap: 16px; }
    .dot-item { display: inline-flex; align-items: center; gap: 6px; font-size: 14px; color: var(--text); }
    .dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; background: var(--muted); }
    .dot.up { background: var(--ok); }
    .dot.down { background: var(--err); }
    .seg { display: inline-flex; border: 1px solid var(--border); border-radius: 4px; overflow: hidden; }
    .seg button {
      border: 0; border-right: 1px solid var(--border); background: var(--surface); color: var(--text);
      padding: 6px 12px; font-size: 14px; font-weight: 600; cursor: pointer;
    }
    .seg button:last-child { border-right: 0; }
    .seg button.active { background: var(--accent); color: #ffffff; }

    .layout {
      display: grid;
      grid-template-columns: 320px 1fr;
      gap: 24px;
      max-width: 1360px;
      margin: 0 auto;
      padding: 24px;
    }
    @media (max-width: 960px) { .layout { grid-template-columns: 1fr; } }

    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 4px;
      margin-bottom: 16px;
    }
    .card-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 12px 16px;
      border-bottom: 1px solid var(--border);
      background: var(--surface-alt);
      font-weight: 700;
      font-size: 15px;
    }
    .card-body { padding: 16px; }

    .step-item {
      padding: 12px;
      border-bottom: 1px solid var(--border);
      cursor: pointer;
    }
    .step-item:last-child { border-bottom: 0; }
    .step-item.selected { background: var(--accent-bg); border-left: 3px solid var(--accent); padding-left: 9px; }
    .step-top { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; }
    .step-title { font-weight: 700; font-size: 14px; }
    .step-mode { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; color: var(--muted); }
    .step-prereq { font-size: 13px; color: var(--muted); margin: 4px 0 8px; }
    .step-foot { display: flex; justify-content: space-between; align-items: center; gap: 8px; }

    .btn {
      display: inline-flex; align-items: center; justify-content: center;
      padding: 6px 12px; border-radius: 4px; border: 1px solid var(--border);
      background: var(--surface); color: var(--text); font-size: 14px; font-weight: 600;
      cursor: pointer; text-decoration: none;
    }
    .btn:hover:not(:disabled) { border-color: var(--accent); color: var(--accent); }
    .btn:disabled { opacity: 0.5; cursor: not-allowed; }
    .btn-primary { background: var(--accent); border-color: var(--accent); color: #ffffff; }
    .btn-primary:hover:not(:disabled) { opacity: 0.92; color: #ffffff; }

    .st-text { font-size: 13px; font-weight: 600; }
    .st-lulus { color: var(--ok); }
    .st-gagal { color: var(--err); }
    .st-berjalan { color: var(--accent); }
    .st-belum { color: var(--muted); }

    .warn-box {
      padding: 10px 12px; border: 1px solid var(--warn); background: var(--warn-bg);
      color: var(--warn); border-radius: 4px; margin-bottom: 16px; font-size: 14px;
    }
    .err-box {
      padding: 10px 12px; border: 1px solid var(--err); background: var(--err-bg);
      color: var(--err); border-radius: 4px; margin-top: 12px; font-size: 14px;
    }

    table { width: 100%; border-collapse: collapse; font-size: 14px; font-variant-numeric: tabular-nums; }
    th, td { padding: 8px 12px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }
    th { background: var(--surface-alt); font-weight: 600; color: var(--muted); }
    .result-table td:first-child { width: 240px; color: var(--muted); font-weight: 600; }
    .result-table td:last-child { font-weight: 600; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }

    details { border: 1px solid var(--border); border-radius: 4px; background: var(--surface); margin-bottom: 16px; }
    summary { padding: 12px 16px; font-weight: 600; cursor: pointer; background: var(--surface-alt); }
    .drawer-body { padding: 16px; border-top: 1px solid var(--border); }
    .form-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }
    @media (max-width: 720px) { .form-grid { grid-template-columns: 1fr; } }
    label { display: block; font-size: 13px; color: var(--muted); margin-bottom: 4px; }
    input {
      width: 100%; padding: 8px; border: 1px solid var(--border); border-radius: 4px;
      background: var(--bg); color: var(--text); font-size: 14px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    }
    pre.detail-pre {
      margin: 0; padding: 12px; background: var(--bg); border: 1px solid var(--border);
      border-radius: 4px; overflow-x: auto; font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 13px; white-space: pre-wrap;
    }
    .cmd-row { display: flex; gap: 8px; align-items: center; margin-top: 12px; }
    .cmd-row input { flex: 1; }
    .note-line { margin-top: 12px; padding: 8px 12px; background: var(--surface-alt); border-left: 3px solid var(--accent); font-size: 14px; }
    .code-link { font-size: 11px; font-weight: 500; color: var(--accent); text-decoration: none; background: var(--accent-bg); padding: 2px 6px; border-radius: 4px; margin-left: 6px; }
    .code-link:hover { text-decoration: underline; }
  </style>
</head>
<body>
  <header class="statusbar">
    <div class="brand">Panel Kontrol Simulasi ARP-IDS</div>
    <div class="status-items">
      <div class="seg" role="group" aria-label="Mode sistem">
        <button id="m-NORMAL" onclick="setMode('NORMAL')">NORMAL</button>
        <button id="m-OBSERVE" onclick="setMode('OBSERVE')">OBSERVE</button>
        <button id="m-ENFORCE" onclick="setMode('ENFORCE')">ENFORCE</button>
      </div>
      <span class="dot-item"><span id="d-docker" class="dot"></span>Docker</span>
      <span class="dot-item"><span id="d-wazuh" class="dot"></span>Wazuh</span>
      <span class="dot-item"><span id="d-suricata" class="dot"></span>Suricata</span>
      <span class="dot-item"><span id="d-monitor" class="dot"></span>Monitor</span>
      <span class="dot-item"><span id="d-control" class="dot"></span>Control Node</span>
    </div>
  </header>

  <main class="layout">
    <aside>
      <div class="card">
        <div class="card-head">
          <span>Urutan demonstrasi <a class="code-link" href="vscode://file/{{ root_dir }}/scripts/scenario_runner.py" title="Buka scenario_runner.py di VS Code">kode</a></span>
          <button id="btn-run-all" class="btn btn-primary" onclick="runAll()">Jalankan berurutan</button>
        </div>
        <div id="step-list"></div>
      </div>
    </aside>

    <section>
      <div id="order-warning" class="warn-box" style="display:none;"></div>

      <div class="card">
        <div class="card-head">
          <span><span id="result-title">Hasil skenario</span> <a class="code-link" href="vscode://file/{{ root_dir }}/gui/app.py" title="Buka gui/app.py di VS Code">kode</a></span>
          <span id="result-status" class="st-text st-belum">belum dijalankan</span>
        </div>
        <div class="card-body" id="result-body">
          Pilih langkah pada rel kiri lalu klik <strong>Jalankan</strong> untuk melihat hasil pengujian.
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <span>Dari Wazuh (<span id="agent-count">0/3</span> agent aktif) <a class="code-link" href="vscode://file/{{ root_dir }}/wazuh-docker/single-node/config/wazuh_cluster/local_rules.xml" title="Buka local_rules.xml di VS Code">rules</a> · <a class="code-link" href="vscode://file/{{ root_dir }}/scripts/arp-isolate.py" title="Buka arp-isolate.py di VS Code">active-response</a></span>
          <a id="btn-open-wazuh" class="btn" href="https://localhost:5601/app/dashboards#/view/arp-ids-dashboard" target="_blank" rel="noopener">Buka di Wazuh</a>
        </div>
        <div class="card-body" style="padding:0; overflow-x:auto;">
          <table>
            <thead>
              <tr><th>Waktu</th><th>Agent</th><th>Rule</th><th>Level</th><th>Deskripsi</th></tr>
            </thead>
            <tbody id="wazuh-tbody">
              <tr><td colspan="5" style="color:var(--muted);">Belum ada alert untuk langkah ini.</td></tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <span>Daftar Otorisasi CDB (etc/lists/authorized-mac) <a class="code-link" href="vscode://file/{{ root_dir }}/scripts/wazuh_sync_lists.py" title="Buka wazuh_sync_lists.py di VS Code">kode</a></span>
          <div style="display:flex; gap:6px;">
            <button class="btn" onclick="pollCdb()">Muat ulang</button>
            <a class="btn" href="https://localhost:5601/app/wz-home" target="_blank" rel="noopener">Buka CDB di Wazuh</a>
          </div>
        </div>
        <div class="card-body" style="padding:0; overflow-x:auto;">
          <table>
            <thead>
              <tr><th>Kunci (IP_MAC)</th><th>Status Otorisasi</th></tr>
            </thead>
            <tbody id="cdb-tbody">
              <tr><td colspan="2" style="color:var(--muted);">Memuat daftar CDB dari Wazuh Manager...</td></tr>
            </tbody>
          </table>
        </div>
      </div>

      <details id="drawer-n1">
        <summary>Parameter N-1 (Otorisasi Redeploy Server A)</summary>
        <div class="drawer-body">
          <div class="form-grid">
            <div><label for="n1-id">ID uji (opsional)</label><input id="n1-id" placeholder="otomatis"></div>
            <div><label for="n1-mac">MAC baru Server A</label><input id="n1-mac" value="02:42:ac:1c:00:28"></div>
            <div><label for="n1-dur">Masa berlaku (menit)</label><input id="n1-dur" type="number" min="1" max="1440" value="30"></div>
          </div>
        </div>
      </details>

      <div id="attacker-card" class="card" style="display:none;">
        <div class="card-head">
          <span>Sudut pandang penyerang (PCAP Skenario I-1) <a class="code-link" href="vscode://file/{{ root_dir }}/scripts/check_pcap_credentials.py" title="Buka check_pcap_credentials.py di VS Code">kode</a></span>
          <a class="btn" href="/api/pcap/download">Unduh PCAP</a>
        </div>
        <div class="card-body">
          <div style="overflow-x:auto;">
            <table>
              <thead>
                <tr><th>Paket</th><th>Waktu</th><th>Jalur IP</th><th>Jalur MAC</th><th>Request</th><th>Username</th><th>Password</th></tr>
              </thead>
              <tbody id="attacker-tbody"></tbody>
            </table>
          </div>
          <div class="cmd-row">
            <input id="tshark-cmd" readonly aria-label="Perintah tshark">
            <button class="btn" onclick="copyTshark()">Salin perintah</button>
          </div>
          <div id="attacker-note" class="note-line"></div>
        </div>
      </div>

      <details id="drawer-detail">
        <summary>Detail teknis</summary>
        <div class="drawer-body">
          <pre id="detail-pre" class="detail-pre">Belum ada catatan teknis untuk langkah ini.</pre>
        </div>
      </details>
    </section>
  </main>

<script>
  let selectedIdx = 0;
  let lastState = null;

  function esc(s) {
    return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  }

  function n1Params() {
    return {
      test_id: document.getElementById('n1-id').value.trim(),
      new_mac: document.getElementById('n1-mac').value.trim() || '02:42:ac:1c:00:28',
      duration: parseInt(document.getElementById('n1-dur').value || '30', 10)
    };
  }

  function setMode(m) {
    fetch('/api/mode', {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({mode: m})
    }).then(() => pollStatus());
  }

  function checkOrderWarning(idx) {
    const box = document.getElementById('order-warning');
    if (!lastState) return;
    const skipped = lastState.steps.slice(0, idx).filter(s => s.status !== 'lulus');
    if (skipped.length > 0) {
      box.style.display = 'block';
      box.textContent = 'Peringatan urutan: langkah sebelumnya (' + skipped.map(s => s.id).join(', ') + ') belum lulus. Eksekusi tetap diizinkan.';
    } else {
      box.style.display = 'none';
    }
  }

  function runStep(idx, ev) {
    if (ev) ev.stopPropagation();
    selectedIdx = idx;
    checkOrderWarning(idx);
    fetch('/api/run/' + idx, {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(n1Params())
    }).then(r => r.json()).then(d => {
      if (d.error) alert(d.error);
      pollState();
    });
  }

  function runAll() {
    document.getElementById('order-warning').style.display = 'none';
    fetch('/api/run-all', {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(n1Params())
    }).then(r => r.json()).then(d => {
      if (d.error) alert(d.error);
      pollState();
    });
  }

  function selectStep(idx) {
    selectedIdx = idx;
    renderState();
  }

  function copyTshark() {
    const inp = document.getElementById('tshark-cmd');
    inp.select();
    navigator.clipboard.writeText(inp.value).catch(() => {});
  }

  function loadAttackerView() {
    fetch('/api/attacker-view').then(r => r.json()).then(d => {
      const card = document.getElementById('attacker-card');
      if (!d.found) { card.style.display = 'none'; return; }
      card.style.display = 'block';
      document.getElementById('attacker-tbody').innerHTML = d.rows.map(r => `
        <tr>
          <td class="mono">#${esc(r.packet)}</td>
          <td class="mono">${esc(r.time)}</td>
          <td class="mono">${esc(r.ip_path)}</td>
          <td class="mono">${esc(r.mac_path)}</td>
          <td class="mono">${esc(r.request)}</td>
          <td class="mono">${esc(r.username)}</td>
          <td class="mono">${esc(r.password)}</td>
        </tr>`).join('');
      document.getElementById('tshark-cmd').value = d.tshark_cmd || '';
      document.getElementById('attacker-note').textContent = d.note || '';
    }).catch(() => {});
  }

  function renderState() {
    if (!lastState) return;
    const running = lastState.running;
    document.getElementById('btn-run-all').disabled = running;
    document.getElementById('step-list').innerHTML = lastState.steps.map(s => `
      <div class="step-item ${s.idx === selectedIdx ? 'selected' : ''}" onclick="selectStep(${s.idx})">
        <div class="step-top">
          <span class="step-title">${esc(s.id)} &mdash; ${esc(s.name)}</span>
          <span class="step-mode">${esc(s.mode)}</span>
        </div>
        <div class="step-prereq">${esc(s.prereq)}</div>
        <div class="step-foot">
          <span class="st-text st-${esc(s.status)}">${esc(s.status)}</span>
          <button class="btn" ${running ? 'disabled' : ''} onclick="runStep(${s.idx}, event)">Jalankan</button>
        </div>
      </div>`).join('');

    const cur = lastState.steps[selectedIdx];
    document.getElementById('result-title').textContent = `Hasil: ${cur.id} — ${cur.name} (${cur.mode})`;
    const stEl = document.getElementById('result-status');
    stEl.className = 'st-text st-' + cur.status;
    stEl.textContent = cur.status;

    const body = document.getElementById('result-body');
    if (cur.status === 'berjalan') {
      body.innerHTML = 'Sedang menjalankan pengujian dan menunggu verifikasi Wazuh...';
    } else if (cur.result && cur.result.rows) {
      let html = '<table class="result-table"><tbody>' + cur.result.rows.map(r => {
        let cls = '';
        if (r.label === 'Hasil') cls = r.value === 'LULUS' ? 'st-lulus' : 'st-gagal';
        return `<tr><td>${esc(r.label)}</td><td class="${cls}">${esc(r.value)}</td></tr>`;
      }).join('') + '</tbody></table>';
      if (cur.result.error) html += `<div class="err-box">${esc(cur.result.error)}</div>`;
      body.innerHTML = html;
    } else {
      body.innerHTML = 'Pilih langkah lalu klik <strong>Jalankan</strong> untuk melihat hasil pengujian.';
    }

    const wzLink = document.getElementById('btn-open-wazuh');
    if (cur.result && cur.result.started_at) {
      const fromIso = encodeURIComponent(cur.result.started_at);
      wzLink.href = `https://localhost:5601/app/dashboards#/view/arp-ids-dashboard?_g=(time:(from:'${fromIso}',to:now))`;
    } else {
      wzLink.href = 'https://localhost:5601/app/dashboards#/view/arp-ids-dashboard';
    }

    const wt = document.getElementById('wazuh-tbody');
    const als = cur.wazuh_alerts || [];
    if (als.length) {
      wt.innerHTML = als.map(a => `
        <tr>
          <td class="mono">${esc((a.timestamp || '').slice(11, 19))}</td>
          <td class="mono">${esc(a.agent)}</td>
          <td class="mono">${esc(a.rule_id)}</td>
          <td class="mono">${esc(a.level)}</td>
          <td>${esc(a.description)}</td>
        </tr>`).join('');
    } else {
      wt.innerHTML = '<tr><td colspan="5" style="color:var(--muted);">Belum ada alert Wazuh untuk test_id langkah ini.</td></tr>';
    }

    document.getElementById('detail-pre').textContent = cur.detail_text || 'Belum ada catatan teknis untuk langkah ini.';

    const i1Step = lastState.steps[3];
    if (cur.idx === 3 || (i1Step && i1Step.status === 'lulus')) {
      loadAttackerView();
    } else {
      document.getElementById('attacker-card').style.display = 'none';
    }
  }

  function pollStatus() {
    fetch('/api/status').then(r => r.json()).then(d => {
      ['NORMAL', 'OBSERVE', 'ENFORCE'].forEach(m => {
        document.getElementById('m-' + m).className = d.mode === m ? 'active' : '';
      });
      const map = {docker:'d-docker', wazuh:'d-wazuh', suricata:'d-suricata', monitor:'d-monitor', control_node:'d-control'};
      Object.entries(map).forEach(([k, id]) => {
        document.getElementById(id).className = 'dot ' + (d.services[k] ? 'up' : 'down');
      });
      document.getElementById('agent-count').textContent = `${d.agents_active}/${d.agents_total}`;
    }).catch(() => {});
  }

  function pollState() {
    fetch('/api/state').then(r => r.json()).then(d => {
      if (d.running && d.active_idx !== null) selectedIdx = d.active_idx;
      lastState = d;
      renderState();
    }).catch(() => {});
  }

  function pollCdb() {
    fetch('/api/cdb-list').then(r => r.json()).then(d => {
      const tb = document.getElementById('cdb-tbody');
      if (!d.ok) {
        tb.innerHTML = `<tr><td colspan="2" style="color:var(--muted);">${esc(d.note || 'CDB list belum tersedia.')}</td></tr>`;
      } else if (d.entries && d.entries.length) {
        tb.innerHTML = d.entries.map(e => `<tr><td><code>${esc(e.key)}</code></td><td>${esc(e.value)}</td></tr>`).join('');
      } else {
        tb.innerHTML = '<tr><td colspan="2" style="color:var(--muted);">Kosong (belum ada perubahan MAC sementara yang diotorisasi — baseline bersih).</td></tr>';
      }
    }).catch(() => {});
  }

  pollStatus();
  pollState();
  pollCdb();
  setInterval(pollStatus, 4000);
  setInterval(pollState, 2000);
  setInterval(pollCdb, 3000);
</script>
</body>
</html>
"""

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
