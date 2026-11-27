#!/usr/bin/env python3
"""
UI 2 — Dashboard Pemantauan & Keamanan Read-Only (http://localhost:5001)
Strictly read-only monitoring dashboard with 4 KPI cards, live Docker Bridge Network
172.28.0.0/24 topology diagram, event correlation table, and 5-stage decision trail.
"""

import os
import sys
from flask import Flask, jsonify, render_template_string, request

GUI_DIR = os.path.dirname(os.path.abspath(__file__))
if GUI_DIR not in sys.path:
    sys.path.insert(0, GUI_DIR)

from telemetry import get_dashboard_data

app = Flask(__name__)


@app.route("/")
def index():
    return render_template_string(DASHBOARD_TEMPLATE)


@app.route("/api/dashboard")
def api_dashboard():
    time_range = request.args.get("time_range", "all")
    scenario = request.args.get("scenario", "all")
    return jsonify(get_dashboard_data(time_range=time_range, scenario_filter=scenario))


DASHBOARD_TEMPLATE = """<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>UI 2 — Dashboard Pemantauan & Mitigasi ARP Cache Poisoning (localhost:5001)</title>
  <style>
    :root {
      --bg: #0a0f1a;
      --panel: #111928;
      --panel-alt: #162033;
      --border: #25324a;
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
      padding: 16px 22px 28px;
      background: var(--bg);
      color: var(--text);
      font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
      font-size: 13px;
      line-height: 1.45;
    }
    a { color: inherit; text-decoration: none; }
    .header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      padding: 12px 16px;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      margin-bottom: 14px;
    }
    .header-left { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
    .header-left h1 { margin: 0; font-size: 1.18rem; font-weight: 700; }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 3px 10px;
      border-radius: 999px;
      font-size: 0.72rem;
      font-weight: 700;
      text-transform: uppercase;
    }
    .b-ro { background: rgba(148, 163, 184, 0.16); color: #cbd5e1; border: 1px solid rgba(148, 163, 184, 0.45); }
    .b-normal { background: rgba(16, 185, 129, 0.2); color: #6ee7b7; border: 1px solid rgba(16, 185, 129, 0.5); }
    .b-observe { background: rgba(245, 158, 11, 0.2); color: #fde68a; border: 1px solid rgba(245, 158, 11, 0.5); }
    .b-enforce { background: rgba(59, 130, 246, 0.22); color: #93c5fd; border: 1px solid rgba(59, 130, 246, 0.55); }
    .b-danger { background: rgba(239, 68, 68, 0.2); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.55); }
    .b-cyan { background: rgba(6, 182, 212, 0.18); color: #67e8f9; border: 1px solid rgba(6, 182, 212, 0.45); }
    .header-right { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
    select, .nav-link {
      background: #0d1422;
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 7px;
      padding: 6px 10px;
      font-size: 0.8rem;
      font-weight: 600;
    }
    .nav-link:hover { border-color: var(--blue); }

    /* 4 KPI Cards */
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 12px;
      margin-bottom: 14px;
    }
    @media (max-width: 1100px) { .kpi-grid { grid-template-columns: repeat(2, 1fr); } }
    @media (max-width: 640px) { .kpi-grid { grid-template-columns: 1fr; } }
    .kpi-card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 13px 15px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
    }
    .kpi-title { font-size: 0.78rem; color: var(--muted); font-weight: 600; text-transform: uppercase; letter-spacing: 0.03em; }
    .kpi-value { font-size: 1.45rem; font-weight: 700; margin: 6px 0 4px; color: #f8fafc; }
    .kpi-sub { font-size: 0.76rem; color: var(--muted); }
    .kpi-pills { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 6px; }

    /* Middle Split */
    .mid-grid {
      display: grid;
      grid-template-columns: 5fr 7fr;
      gap: 14px;
      margin-bottom: 14px;
    }
    @media (max-width: 1120px) { .mid-grid { grid-template-columns: 1fr; } }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      overflow: hidden;
      display: flex;
      flex-direction: column;
    }
    .card-header {
      padding: 10px 14px;
      background: var(--panel-alt);
      border-bottom: 1px solid var(--border);
      font-weight: 700;
      font-size: 0.88rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .card-body { padding: 12px 14px; flex: 1; }

    /* Topology Diagram */
    .topo-wrap {
      position: relative;
      background: radial-gradient(circle at center, #131f36 0%, #0b111e 100%);
      border: 1px solid #1e2d48;
      border-radius: 9px;
      padding: 10px;
      min-height: 335px;
    }
    svg.topo-svg { width: 100%; height: 320px; display: block; }
    .topo-legend {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-top: 8px;
      font-size: 0.74rem;
      color: var(--muted);
    }
    .legend-dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 4px; }

    /* Events Table */
    .table-scroll { max-height: 315px; overflow-y: auto; border: 1px solid var(--border); border-radius: 8px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.77rem; }
    th, td { padding: 7px 9px; border-bottom: 1px solid rgba(37, 50, 74, 0.7); text-align: left; }
    th {
      position: sticky;
      top: 0;
      background: #131c2e;
      color: var(--muted);
      font-weight: 700;
      z-index: 2;
    }
    tbody tr { cursor: pointer; transition: background 0.1s ease; }
    tbody tr:hover { background: rgba(59, 130, 246, 0.1); }
    tbody tr.selected { background: rgba(59, 130, 246, 0.22); outline: 1px solid rgba(59, 130, 246, 0.6); }
    .table-hint { margin-top: 8px; font-size: 0.76rem; color: var(--muted); font-style: italic; }
    code { font-family: Consolas, monospace; color: #93c5fd; font-size: 0.75rem; }

    /* Bottom 5-Stage Decision Trail */
    .stages-grid {
      display: grid;
      grid-template-columns: repeat(5, minmax(0, 1fr));
      gap: 10px;
    }
    @media (max-width: 1200px) { .stages-grid { grid-template-columns: repeat(2, 1fr); } }
    @media (max-width: 680px) { .stages-grid { grid-template-columns: 1fr; } }
    .stage-card {
      background: #0d1422;
      border: 1px solid var(--border);
      border-top: 3px solid var(--blue);
      border-radius: 8px;
      padding: 10px 12px;
    }
    .stage-card.s1 { border-top-color: #06b6d4; }
    .stage-card.s2 { border-top-color: #8b5cf6; }
    .stage-card.s3 { border-top-color: #f59e0b; }
    .stage-card.s4 { border-top-color: #ef4444; }
    .stage-card.s5 { border-top-color: #10b981; }
    .stage-title { font-weight: 700; font-size: 0.82rem; margin-bottom: 8px; color: #f1f5f9; }
    .stage-kv { margin-bottom: 5px; font-size: 0.75rem; }
    .stage-kv .k { color: var(--muted); display: block; font-size: 0.7rem; }
    .stage-kv .v { color: #e2e8f0; word-break: break-word; font-weight: 500; }
  </style>
</head>
<body>
  <!-- HEADER -->
  <div class="header">
    <div class="header-left">
      <h1>Dashboard Pemantauan &amp; Mitigasi Serangan ARP Cache Poisoning</h1>
      <span class="badge b-ro">READ-ONLY</span>
      <span id="mode-badge" class="badge b-enforce">MODE: ENFORCE</span>
    </div>
    <div class="header-right">
      <label style="font-size:0.76rem; color:var(--muted);">Rentang waktu:
        <select id="filter-time" onchange="refreshDashboard()">
          <option value="all">Semua Waktu</option>
          <option value="15m">15 Menit Terakhir</option>
          <option value="1h">1 Jam Terakhir</option>
          <option value="24h">24 Jam Terakhir</option>
        </select>
      </label>
      <label style="font-size:0.76rem; color:var(--muted);">Skenario:
        <select id="filter-scenario" onchange="refreshDashboard()">
          <option value="all">Semua</option>
          <option value="A">A: Baseline</option>
          <option value="N-1">N-1: Authorized MAC</option>
          <option value="I-1">I-1: Credential Exposure</option>
          <option value="P-1">P-1: Unauthorized ARP</option>
        </select>
      </label>
      <a href="http://localhost:5000" target="_blank" class="nav-link">🎛️ UI 1: Panel Kontrol (:5000)</a>
      <a href="https://localhost:5601" target="_blank" class="nav-link">🛡️ Wazuh (:5601)</a>
    </div>
  </div>

  <!-- 4 KPI CARDS -->
  <div class="kpi-grid">
    <div class="kpi-card">
      <div class="kpi-title">1. Event ARP &amp; Korelasi Diproses</div>
      <div class="kpi-value" id="kpi-total">0</div>
      <div class="kpi-sub" id="kpi-sources">Suricata EVE JSON: 0 · Victim ARP Monitor: 0</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-title">2. Hasil Klasifikasi</div>
      <div class="kpi-pills" id="kpi-class-pills">
        <span class="badge b-normal">Normal: 0</span>
        <span class="badge b-cyan">Authorized MAC: 0</span>
        <span class="badge b-danger">MITM / Poisoning: 0</span>
      </div>
      <div class="kpi-sub" style="margin-top:6px;">Evaluasi pemetaan IP-MAC vs CDB List &amp; Trusted Binding</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-title">3. Tindakan Mitigasi (Wazuh)</div>
      <div class="kpi-pills" id="kpi-mit-pills">
        <span class="badge b-observe">Observe Only: 0</span>
        <span class="badge b-cyan">Authorized Bypass: 0</span>
        <span class="badge b-enforce">Docker Isolation: 0</span>
      </div>
      <div class="kpi-sub" style="margin-top:6px;">Active Response via Control Node &amp; Docker Engine API</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-title">4. Verifikasi Dampak &amp; Pemulihan</div>
      <div class="kpi-pills" id="kpi-verif-pills">
        <span class="badge b-ro">Attacker: -</span>
        <span class="badge b-ro">HTTP: -</span>
      </div>
      <div class="kpi-sub" id="kpi-neighbor" style="margin-top:6px;">Neighbor 172.28.0.30 &rarr; -</div>
    </div>
  </div>

  <!-- MIDDLE PANEL: TOPOLOGY (LEFT) + LOG TABLE (RIGHT) -->
  <div class="mid-grid">
    <div class="card">
      <div class="card-header">
        <span>Topologi Jaringan (Docker Bridge Network 172.28.0.0/24)</span>
        <span id="topo-state-badge" class="badge b-normal">Normal</span>
      </div>
      <div class="card-body">
        <div class="topo-wrap">
          <svg id="topo-svg" class="topo-svg" viewBox="0 0 600 320"></svg>
        </div>
        <div class="topo-legend">
          <span><span class="legend-dot" style="background:#10b981;"></span>normal</span>
          <span><span class="legend-dot" style="background:#3b82f6;"></span>dipantau</span>
          <span><span class="legend-dot" style="background:#ef4444;"></span>serangan aktif</span>
          <span><span class="legend-dot" style="background:#f59e0b;"></span>diisolasi (Active Response)</span>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <span>Tabel Log Kejadian Deteksi dan Mitigasi</span>
        <span id="table-count" style="font-size:0.76rem; color:var(--muted);">0 kejadian</span>
      </div>
      <div class="card-body">
        <div class="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Waktu</th>
                <th>Sumber Telemetry</th>
                <th>Node / IP-MAC</th>
                <th>Klasifikasi Event</th>
                <th>Status Otorisasi</th>
                <th>Tindakan Wazuh</th>
                <th>Verifikasi</th>
              </tr>
            </thead>
            <tbody id="events-tbody">
              <tr><td colspan="7" style="text-align:center; color:var(--muted);">Memuat data telemetry...</td></tr>
            </tbody>
          </table>
        </div>
        <div class="table-hint">Baris dapat dipilih untuk menampilkan detail kejadian di bawah.</div>
      </div>
    </div>
  </div>

  <!-- BOTTOM PANEL: 5-STAGE DECISION TRAIL -->
  <div class="card">
    <div class="card-header">
      <span>Detail Kejadian Terpilih &mdash; Jejak Keputusan 5 Tahap</span>
      <span id="selected-event-label" style="font-size:0.78rem; color:#93c5fd;">Belum ada baris dipilih</span>
    </div>
    <div class="card-body">
      <div class="stages-grid" id="stages-grid">
        <div class="stage-card s1"><div class="stage-title">1. Deteksi</div><div class="stage-kv"><span class="v">Pilih baris pada tabel log di atas.</span></div></div>
        <div class="stage-card s2"><div class="stage-title">2. Konteks &amp; Otorisasi</div></div>
        <div class="stage-card s3"><div class="stage-title">3. Analisis SIEM (Wazuh Manager)</div></div>
        <div class="stage-card s4"><div class="stage-title">4. Eksekusi Active Response</div></div>
        <div class="stage-card s5"><div class="stage-title">5. Verifikasi Dampak &amp; Pemulihan</div></div>
      </div>
    </div>
  </div>

<script>
  let currentEvents = [];
  let selectedEventId = null;

  function stateColor(st) {
    if (st === 'serangan aktif') return '#ef4444';
    if (st === 'diisolasi') return '#f59e0b';
    if (st === 'dipantau') return '#3b82f6';
    if (st === 'normal') return '#10b981';
    return '#64748b';
  }

  function renderTopology(topo) {
    const svg = document.getElementById('topo-svg');
    const nodes = topo.nodes || {};
    const v = nodes.victim || {};
    const a = nodes.attacker || {};
    const s = nodes.server || {};
    const su = nodes.suricata || {};
    const wz = nodes.wazuh_control || {};

    const mitm = !!topo.mitm_active;
    const isolated = !!topo.attacker_isolated;

    const badge = document.getElementById('topo-state-badge');
    if (isolated) {
      badge.className = 'badge b-observe';
      badge.innerText = 'Attacker Diisolasi';
    } else if (mitm) {
      badge.className = 'badge b-danger';
      badge.innerText = 'Serangan MITM Aktif';
    } else {
      badge.className = 'badge b-normal';
      badge.innerText = 'Bridge Normal';
    }

    // Coordinates
    // Bridge Bus: y=145, x=45..555
    // Victim (95, 55), Attacker (300, 55), Server A (505, 55)
    // Suricata (165, 250), Wazuh+Control (435, 250)
    const vLineColor = mitm ? '#ef4444' : '#10b981';
    const aLineColor = isolated ? '#64748b' : (mitm ? '#ef4444' : '#3b82f6');
    const aLineDash = isolated ? 'stroke-dasharray="6,5"' : '';
    const sLineColor = mitm ? '#ef4444' : '#10b981';

    function drawNode(cx, cy, w, h, title, sub1, sub2, st) {
      const col = stateColor(st);
      const x = cx - w / 2, y = cy - h / 2;
      return `
        <g>
          <rect x="${x}" y="${y}" width="${w}" height="${h}" rx="10" fill="#131c2e" stroke="${col}" stroke-width="2"/>
          <text x="${cx}" y="${y + 20}" text-anchor="middle" fill="#f8fafc" font-size="12" font-weight="700">${title}</text>
          <text x="${cx}" y="${y + 36}" text-anchor="middle" fill="#94a3b8" font-size="10.5" font-family="Consolas,monospace">${sub1}</text>
          <rect x="${cx - 48}" y="${y + 44}" width="96" height="17" rx="8" fill="${col}" fill-opacity="0.2" stroke="${col}" stroke-opacity="0.6"/>
          <text x="${cx}" y="${y + 56}" text-anchor="middle" fill="${col}" font-size="9.5" font-weight="700">[${st || 'offline'}]</text>
          ${sub2 ? `<text x="${cx}" y="${y + 74}" text-anchor="middle" fill="#64748b" font-size="9" font-family="Consolas,monospace">${sub2}</text>` : ''}
        </g>`;
    }

    svg.innerHTML = `
      <!-- Docker Bridge Bus -->
      <rect x="35" y="136" width="530" height="22" rx="6" fill="#0f172a" stroke="#334155" stroke-width="1.5"/>
      <text x="300" y="151" text-anchor="middle" fill="#93c5fd" font-size="10.5" font-weight="700">Docker Bridge Network (172.28.0.0/24 &bull; suricata-net)</text>

      <!-- Connections to Bridge -->
      <line x1="95" y1="92" x2="95" y2="136" stroke="${vLineColor}" stroke-width="2.5"/>
      <line x1="300" y1="92" x2="300" y2="136" stroke="${aLineColor}" stroke-width="${mitm ? 3 : 2}" ${aLineDash}/>
      <line x1="505" y1="92" x2="505" y2="136" stroke="${sLineColor}" stroke-width="2.5"/>

      <!-- MITM Red Spoof Arc -->
      ${mitm && !isolated ? `<path d="M 145 55 Q 222 10 250 55" fill="none" stroke="#ef4444" stroke-width="2" stroke-dasharray="4,3"/>
      <path d="M 350 55 Q 427 10 455 55" fill="none" stroke="#ef4444" stroke-width="2" stroke-dasharray="4,3"/>
      <text x="300" y="16" text-anchor="middle" fill="#fca5a5" font-size="10" font-weight="700">ARP Spoofing / MITM Intercept</text>` : ''}

      <!-- Severed X mark when Attacker is isolated -->
      ${isolated ? `<circle cx="300" cy="114" r="10" fill="#1e293b" stroke="#f59e0b" stroke-width="1.5"/>
      <text x="300" y="118" text-anchor="middle" fill="#fbbf24" font-size="11" font-weight="700">✕</text>` : ''}

      <!-- Sensors & SIEM links -->
      <line x1="165" y1="158" x2="165" y2="210" stroke="#06b6d4" stroke-width="2" stroke-dasharray="4,3"/>
      <line x1="435" y1="158" x2="435" y2="210" stroke="#8b5cf6" stroke-width="2"/>
      <line x1="255" y1="250" x2="345" y2="250" stroke="#8b5cf6" stroke-width="2"/>
      <text x="300" y="244" text-anchor="middle" fill="#c4b5fd" font-size="9.5">EVE + ARP JSON</text>

      ${drawNode(95, 55, 145, 72, 'Victim', v.ip || '172.28.0.10', v.mac || '', v.state)}
      ${drawNode(300, 55, 145, 72, 'Attacker', a.ip || '172.28.0.20', a.mac || '', a.state)}
      ${drawNode(505, 55, 145, 72, 'Server A', s.ip || '172.28.0.30', s.mac || '', s.state)}
      ${drawNode(165, 250, 175, 74, 'Suricata 8.0.7', 'Sensor eth0 (EVE JSON)', '', su.state)}
      ${drawNode(435, 250, 200, 74, 'Wazuh Manager + Control Node', 'SIEM & Docker Engine API', '', wz.state)}
    `;
  }

  function renderStages(ev) {
    const grid = document.getElementById('stages-grid');
    const lbl = document.getElementById('selected-event-label');
    if (!ev) {
      lbl.innerText = 'Belum ada baris dipilih';
      return;
    }
    lbl.innerText = `${ev.time_display} · ${ev.telemetry_source} · ${ev.classification}`;
    const s = ev.stages || {};
    const d = s.detection || {}, c = s.context || {}, si = s.siem || {}, ar = s.active_response || {}, v = s.verification || {};

    grid.innerHTML = `
      <div class="stage-card s1">
        <div class="stage-title">1. Deteksi</div>
        <div class="stage-kv"><span class="k">Sumber Sensor</span><span class="v">${d.sensor || '-'}</span></div>
        <div class="stage-kv"><span class="k">Test ID / Service IP</span><span class="v"><code>${d.test_id || '-'}</code> &bull; <code>${d.service_ip || '-'}</code></span></div>
        <div class="stage-kv"><span class="k">previous_mac &rarr; observed_mac</span><span class="v"><code>${d.previous_mac || '-'}</code> &rarr; <code>${d.observed_mac || '-'}</code></span></div>
        <div class="stage-kv"><span class="k">Aktivitas Suricata</span><span class="v">${d.suricata_packet || '-'}</span></div>
      </div>
      <div class="stage-card s2">
        <div class="stage-title">2. Konteks &amp; Otorisasi</div>
        <div class="stage-kv"><span class="k">Mode Sistem Saat Kejadian</span><span class="v"><strong>${c.mode || '-'}</strong></span></div>
        <div class="stage-kv"><span class="k">Authorized MAC Change</span><span class="v">${c.authorized_match || '-'}</span></div>
        <div class="stage-kv"><span class="k">Valid Window (valid_from &ndash; valid_until)</span><span class="v"><code>${c.valid_window || '-'}</code></span></div>
        <div class="stage-kv"><span class="k">MITRE ATT&amp;CK</span><span class="v">${c.mitre || 'T1557.002'}</span></div>
      </div>
      <div class="stage-card s3">
        <div class="stage-title">3. Analisis SIEM (Wazuh Manager)</div>
        <div class="stage-kv"><span class="k">Rule ID / Severity</span><span class="v">Rule <code>${si.rule_id || '-'}</code> &bull; Level <strong>${si.severity ?? '-'}</strong></span></div>
        <div class="stage-kv"><span class="k">Korelasi Jaringan &amp; Endpoint</span><span class="v">${si.correlation || '-'}</span></div>
        <div class="stage-kv"><span class="k">Verdict SIEM</span><span class="v">${si.verdict || '-'}</span></div>
      </div>
      <div class="stage-card s4">
        <div class="stage-title">4. Eksekusi Active Response</div>
        <div class="stage-kv"><span class="k">Control Node</span><span class="v"><code>${ar.control_node || '-'}</code></span></div>
        <div class="stage-kv"><span class="k">Script &amp; API</span><span class="v"><code>${ar.script || '-'}</code></span></div>
        <div class="stage-kv"><span class="k">Status Tindakan</span><span class="v"><strong>${ar.status || '-'}</strong> (HTTP ${ar.docker_status || '-'})</span></div>
        <div class="stage-kv"><span class="k">Alasan</span><span class="v">${ar.reason || '-'}</span></div>
      </div>
      <div class="stage-card s5">
        <div class="stage-title">5. Verifikasi Dampak &amp; Pemulihan</div>
        <div class="stage-kv"><span class="k">Isolasi Attacker (172.28.0.0/24)</span><span class="v">${v.attacker_isolation || '-'}</span></div>
        <div class="stage-kv"><span class="k">Neighbor Entry Victim</span><span class="v"><code>${v.victim_neighbor || '-'}</code></span></div>
        <div class="stage-kv"><span class="k">Uji HTTP ke Server A</span><span class="v"><strong>${v.http_status || '-'}</strong></span></div>
      </div>
    `;
  }

  function selectEvent(id) {
    selectedEventId = id;
    const found = currentEvents.find(e => e.id === id) || currentEvents[0];
    renderTable();
    renderStages(found);
  }

  function clsBadge(cls) {
    if (cls === 'Normal') return '<span class="badge b-normal">Normal</span>';
    if (cls === 'Authorized MAC Change') return '<span class="badge b-cyan">Authorized MAC</span>';
    return '<span class="badge b-danger">MITM / Unauthorized ARP</span>';
  }

  function renderTable() {
    const tbody = document.getElementById('events-tbody');
    document.getElementById('table-count').innerText = currentEvents.length + ' kejadian';
    if (!currentEvents.length) {
      tbody.innerHTML = '<tr><td colspan="7" style="text-align:center; color:var(--muted);">Tidak ada event pada filter ini.</td></tr>';
      return;
    }
    tbody.innerHTML = currentEvents.map(ev => `
      <tr class="${ev.id === selectedEventId ? 'selected' : ''}" onclick="selectEvent('${ev.id.replace(/'/g, "\\'")}')">
        <td><code>${ev.time_display}</code></td>
        <td>${ev.telemetry_source}</td>
        <td><code>${ev.node_ip_mac}</code></td>
        <td>${clsBadge(ev.classification)}</td>
        <td>${ev.auth_status}</td>
        <td>${ev.wazuh_action}</td>
        <td>${ev.verification}</td>
      </tr>
    `).join('');
  }

  function refreshDashboard() {
    const tr = document.getElementById('filter-time').value;
    const sc = document.getElementById('filter-scenario').value;
    fetch(`/api/dashboard?time_range=${encodeURIComponent(tr)}&scenario=${encodeURIComponent(sc)}`)
      .then(r => r.json())
      .then(data => {
        const mode = data.mode || 'ENFORCE';
        const mb = document.getElementById('mode-badge');
        mb.innerText = 'MODE: ' + mode;
        mb.className = 'badge ' + (mode === 'OBSERVE' ? 'b-observe' : (mode === 'NORMAL' ? 'b-normal' : 'b-enforce'));

        const k = data.kpis || {};
        document.getElementById('kpi-total').innerText = k.total_events ?? 0;
        document.getElementById('kpi-sources').innerText =
          `Suricata EVE JSON: ${k.suricata_arp_count ?? 0} · Victim ARP Monitor: ${k.victim_monitor_count ?? 0}`;

        const c = k.classification || {};
        document.getElementById('kpi-class-pills').innerHTML = `
          <span class="badge b-normal">Normal: ${c.normal ?? 0}</span>
          <span class="badge b-cyan">Authorized MAC: ${c.authorized ?? 0}</span>
          <span class="badge b-danger">MITM / Poisoning: ${c.malicious ?? 0}</span>`;

        const m = k.mitigation || {};
        document.getElementById('kpi-mit-pills').innerHTML = `
          <span class="badge b-observe">Observe Only: ${m.observe ?? 0}</span>
          <span class="badge b-cyan">Authorized Bypass: ${m.bypass ?? 0}</span>
          <span class="badge b-enforce">Docker Isolation: ${m.isolation ?? 0}</span>`;

        document.getElementById('kpi-verif-pills').innerHTML = `
          <span class="badge ${k.attacker_isolated ? 'b-observe' : 'b-normal'}">Attacker: ${k.attacker_status || '-'}</span>
          <span class="badge ${String(k.http_status) === '200' ? 'b-normal' : 'b-danger'}">HTTP Server A: ${k.http_status || '-'}</span>`;
        document.getElementById('kpi-neighbor').innerText = `Neighbor 172.28.0.30 -> ${k.victim_server_mac || '-'}`;

        renderTopology(data.topology || {});

        currentEvents = data.events || [];
        if (currentEvents.length) {
          if (!selectedEventId || !currentEvents.some(e => e.id === selectedEventId)) {
            selectedEventId = currentEvents[0].id;
          }
          renderTable();
          renderStages(currentEvents.find(e => e.id === selectedEventId));
        } else {
          selectedEventId = null;
          renderTable();
          renderStages(null);
        }
      })
      .catch(err => console.error(err));
  }

  setInterval(refreshDashboard, 3000);
  refreshDashboard();
</script>
</body>
</html>
"""

if __name__ == "__main__":
    print("[INFO] Starting UI 2 (Dashboard Pemantauan Read-Only) on http://localhost:5001 ...")
    app.run(host="127.0.0.1", port=5001, debug=False, threaded=True)
