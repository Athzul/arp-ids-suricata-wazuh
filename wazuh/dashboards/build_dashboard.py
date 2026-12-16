#!/usr/bin/env python3
"""
Menghasilkan wazuh/dashboards/arp-ids.ndjson (OpenSearch Dashboards Saved Objects)
untuk dashboard 'ARP-IDS: Deteksi dan Mitigasi'.
Semua nama field diverifikasi langsung dari mapping wazuh-alerts-4.x-* (type=keyword, tanpa .keyword).
"""

import json
import os

DASH_DIR = os.path.dirname(os.path.abspath(__file__))
OUT_FILE = os.path.join(DASH_DIR, "arp-ids.ndjson")
INDEX_PATTERN_ID = "wazuh-alerts-*"

ARP_RULES_QUERY = (
    'rule.id:(100500 OR 100501 OR 100502 OR 100503 OR 100504 '
    'OR 100505 OR 100510 OR 100511 OR 100512 OR 100530)'
)

RULE_COLORS = {
    "100500": "#64748b",
    "100503": "#94a3b8",
    "100505": "#2e7d32",
    "100502": "#2e7d32",
    "100504": "#b45309",
    "100511": "#b45309",
    "100501": "#c62828",
    "100510": "#c62828",
    "100530": "#991b1b",
    "100512": "#64748b",
}


def make_search_source(query_str):
    return json.dumps({
        "query": {"query": query_str, "language": "kuery"},
        "filter": [],
        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
    })


def ref_index():
    return [{
        "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
        "type": "index-pattern",
        "id": INDEX_PATTERN_ID,
    }]


def make_metric(obj_id, title, query_str, agg_type="count", field=None, label="Jumlah"):
    agg = {"id": "1", "enabled": True, "type": agg_type, "schema": "metric", "params": {"customLabel": label}}
    if field:
        agg["params"]["field"] = field
    vis_state = {
        "title": title,
        "type": "metric",
        "aggs": [agg],
        "params": {
            "addTooltip": True,
            "addLegend": False,
            "type": "metric",
            "metric": {
                "percentageMode": False,
                "useRanges": False,
                "colorSchema": "Green to Red",
                "metricColorMode": "None",
                "colorsRange": [{"from": 0, "to": 10000}],
                "labels": {"show": True},
                "invertColors": False,
                "style": {"bgFill": "#000", "bgColor": False, "labelColor": False, "subText": "", "fontSize": 42},
            },
        },
    }
    return {
        "id": obj_id,
        "type": "visualization",
        "attributes": {
            "title": title,
            "visState": json.dumps(vis_state),
            "uiStateJSON": "{}",
            "description": title,
            "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": make_search_source(query_str)},
        },
        "references": ref_index(),
    }


def make_timeline():
    vis_state = {
        "title": "Garis waktu alert ARP-IDS per rule.id",
        "type": "histogram",
        "aggs": [
            {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": "Jumlah alert"}},
            {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment",
             "params": {"field": "@timestamp", "useNormalizedOpenSearchInterval": True, "interval": "auto", "min_doc_count": 1}},
            {"id": "3", "enabled": True, "type": "terms", "schema": "group",
             "params": {"field": "rule.id", "size": 10, "order": "desc", "orderBy": "1", "customLabel": "Rule ID"}},
        ],
        "params": {
            "type": "histogram",
            "grid": {"categoryLines": False},
            "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom", "show": True,
                              "labels": {"show": True, "filter": True, "truncate": 100}, "title": {}}],
            "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left", "show": True,
                           "labels": {"show": True}, "title": {"text": "Alert"}}],
            "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked",
                              "data": {"label": "Jumlah alert", "id": "1"}, "valueAxis": "ValueAxis-1"}],
            "addTooltip": True,
            "addLegend": True,
            "legendPosition": "right",
        },
    }
    return {
        "id": "arp-ids-viz-timeline",
        "type": "visualization",
        "attributes": {
            "title": "Garis waktu alert per rule.id",
            "visState": json.dumps(vis_state),
            "uiStateJSON": json.dumps({"vis": {"colors": RULE_COLORS}}),
            "description": "Distribusi waktu alert ARP-IDS bertumpuk berdasarkan rule.id",
            "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": make_search_source(ARP_RULES_QUERY)},
        },
        "references": ref_index(),
    }


def make_mac_donut():
    vis_state = {
        "title": "MAC teramati untuk 172.28.0.30",
        "type": "pie",
        "aggs": [
            {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": "Event"}},
            {"id": "2", "enabled": True, "type": "terms", "schema": "segment",
             "params": {"field": "data.observed_mac", "size": 8, "order": "desc", "orderBy": "1", "customLabel": "Observed MAC"}},
        ],
        "params": {
            "type": "pie",
            "addTooltip": True,
            "addLegend": True,
            "legendPosition": "right",
            "isDonut": True,
            "labels": {"show": False, "values": True, "last_level": True, "truncate": 100},
        },
    }
    colors = {
        "02:42:ac:1c:00:1e": "#2e7d32",
        "02:42:ac:1c:00:28": "#2e7d32",
        "02:42:ac:1c:00:14": "#c62828",
    }
    return {
        "id": "arp-ids-viz-mac-donut",
        "type": "visualization",
        "attributes": {
            "title": "MAC teramati untuk 172.28.0.30",
            "visState": json.dumps(vis_state),
            "uiStateJSON": json.dumps({"vis": {"colors": colors}}),
            "description": "Proporsi MAC address yang diamati Victim untuk IP layanan 172.28.0.30",
            "version": 1,
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": make_search_source('data.service_ip: "172.28.0.30" AND data.observed_mac: *')
            },
        },
        "references": ref_index(),
    }


def make_data_table(obj_id, title, query_str, fields):
    aggs = [{"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": "Jumlah"}}]
    for idx, (fname, flabel) in enumerate(fields, start=2):
        aggs.append({
            "id": str(idx), "enabled": True, "type": "terms", "schema": "bucket",
            "params": {"field": fname, "size": 10, "order": "desc", "orderBy": "1", "customLabel": flabel},
        })
    vis_state = {
        "title": title,
        "type": "table",
        "aggs": aggs,
        "params": {
            "perPage": 8,
            "showPartialRows": False,
            "showMetricsAtAllLevels": False,
            "showTotal": False,
            "totalFunc": "sum",
            "percentageCol": "",
        },
    }
    return {
        "id": obj_id,
        "type": "visualization",
        "attributes": {
            "title": title,
            "visState": json.dumps(vis_state),
            "uiStateJSON": "{}",
            "description": title,
            "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": make_search_source(query_str)},
        },
        "references": ref_index(),
    }


def make_saved_search(obj_id, title, query_str, columns):
    return {
        "id": obj_id,
        "type": "search",
        "attributes": {
            "title": title,
            "description": title,
            "hits": 0,
            "columns": columns,
            "sort": [["@timestamp", "desc"]],
            "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": make_search_source(query_str)},
        },
        "references": ref_index(),
    }


def make_markdown_legend():
    md = (
        "### Cara Membaca Skenario ARP-IDS\n\n"
        "- **A (NORMAL):** Baseline komunikasi HTTP normal (`100500`, `100503`), tidak ada `100501`.\n"
        "- **N-1 (ENFORCE):** Redeploy Server A dengan MAC terdaftar di CDB list -> muncul `100502` (hijau), tanpa isolasi.\n"
        "- **I-1 (OBSERVE):** MITM aktif untuk bukti kredensial -> muncul `100501` (merah) & `100511` (`skipped_observe`), attacker tetap terhubung.\n"
        "- **P-1 (ENFORCE):** ARP poisoning tidak sah -> `100504` (Suricata) + `100501` (Victim) -> `control-node` mengisolasi attacker (`100510`, merah) -> pulih (`100505`).\n\n"
        "**Warna:** Merah = tidak sah / isolasi, Hijau = sah / pulih, Kuning = peringatan / dilewati, Abu = telemetri."
    )
    vis_state = {
        "title": "Panduan Skenario & Legenda",
        "type": "markdown",
        "aggs": [],
        "params": {"fontSize": 12, "openLinksInNewTab": False, "markdown": md},
    }
    return {
        "id": "arp-ids-viz-legend",
        "type": "visualization",
        "attributes": {
            "title": "Panduan Skenario & Legenda",
            "visState": json.dumps(vis_state),
            "uiStateJSON": "{}",
            "description": "Legenda skenario A, N-1, I-1, P-1",
            "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})},
        },
        "references": [],
    }


def make_dashboard():
    panels = [
        ("1", "visualization", "arp-ids-metric-agents",  {"x": 0,  "y": 0,  "w": 12, "h": 7,  "i": "1"}),
        ("2", "visualization", "arp-ids-metric-unauth",  {"x": 12, "y": 0,  "w": 12, "h": 7,  "i": "2"}),
        ("3", "visualization", "arp-ids-metric-auth",    {"x": 24, "y": 0,  "w": 12, "h": 7,  "i": "3"}),
        ("4", "visualization", "arp-ids-metric-isolate", {"x": 36, "y": 0,  "w": 12, "h": 7,  "i": "4"}),
        ("5", "visualization", "arp-ids-viz-timeline",   {"x": 0,  "y": 7,  "w": 32, "h": 14, "i": "5"}),
        ("6", "visualization", "arp-ids-viz-mac-donut",  {"x": 32, "y": 7,  "w": 16, "h": 14, "i": "6"}),
        ("7", "search",        "arp-ids-search-trail",   {"x": 0,  "y": 21, "w": 48, "h": 15, "i": "7"}),
        ("8", "visualization", "arp-ids-viz-suricata",   {"x": 0,  "y": 36, "w": 24, "h": 13, "i": "8"}),
        ("9", "visualization", "arp-ids-viz-victim",     {"x": 24, "y": 36, "w": 24, "h": 13, "i": "9"}),
        ("10", "search",       "arp-ids-search-resp",    {"x": 0,  "y": 49, "w": 32, "h": 12, "i": "10"}),
        ("11", "visualization","arp-ids-viz-legend",     {"x": 32, "y": 49, "w": 16, "h": 12, "i": "11"}),
    ]
    panels_json = []
    references = []
    for pid, ptype, obj_id, grid in panels:
        ref_name = f"panel_{pid}"
        panels_json.append({
            "version": "2.19.0",
            "gridData": grid,
            "panelIndex": pid,
            "embeddableConfig": {},
            "panelRefName": ref_name,
        })
        references.append({"name": ref_name, "type": ptype, "id": obj_id})

    return {
        "id": "arp-ids-dashboard",
        "type": "dashboard",
        "attributes": {
            "title": "ARP-IDS: Deteksi dan Mitigasi",
            "hits": 0,
            "description": "Pemantauan deteksi dan mitigasi ARP Cache Poisoning (Kelompok 7)",
            "panelsJSON": json.dumps(panels_json),
            "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
            "version": 1,
            "timeRestore": True,
            "timeTo": "now",
            "timeFrom": "now-15m",
            "refreshInterval": {"pause": False, "value": 5000},
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})
            },
        },
        "references": references,
    }


def build():
    objects = [
        {
            "id": INDEX_PATTERN_ID,
            "type": "index-pattern",
            "attributes": {"title": INDEX_PATTERN_ID, "timeFieldName": "@timestamp"},
            "references": [],
        },
        make_metric("arp-ids-metric-agents", "Sensor aktif", ARP_RULES_QUERY, agg_type="cardinality", field="agent.name", label="Sensor aktif"),
        make_metric("arp-ids-metric-unauth", "Korelasi serangan (100530)", 'rule.id: "100530"', label="Alert 100530"),
        make_metric("arp-ids-metric-auth", "Perubahan sah (100502)", 'rule.id: "100502"', label="Alert 100502"),
        make_metric("arp-ids-metric-isolate", "Isolasi dijalankan (100510)", 'rule.id: "100510"', label="Isolasi 100510"),
        make_timeline(),
        make_mac_donut(),
        make_saved_search(
            "arp-ids-search-trail",
            "Jejak kejadian",
            ARP_RULES_QUERY,
            ["agent.name", "rule.id", "rule.level", "rule.description", "data.service_ip", "data.previous_mac", "data.observed_mac", "data.test_id"],
        ),
        make_data_table(
            "arp-ids-viz-suricata",
            "Sensor jaringan (Suricata)",
            'agent.name: "suricata-sensor" AND data.arp.opcode: *',
            [("data.arp.opcode", "Opcode"), ("data.arp.src_ip", "Source IP"), ("data.arp.src_mac", "Source MAC")],
        ),
        make_data_table(
            "arp-ids-viz-victim",
            "Monitor host (Victim)",
            'agent.name: "victim-arp-monitor" AND data.observed_mac: *',
            [("data.change_type", "Tipe perubahan"), ("data.observed_mac", "Observed MAC")],
        ),
        make_saved_search(
            "arp-ids-search-resp",
            "Respons (Control Node)",
            'agent.name: "control-node" AND rule.id: (100510 OR 100511 OR 100512)',
            ["data.action", "data.success", "data.test_id", "data.target"],
        ),
        make_markdown_legend(),
        make_dashboard(),
    ]
    with open(OUT_FILE, "w", encoding="utf-8", newline="\n") as f:
        for obj in objects:
            f.write(json.dumps(obj, separators=(",", ":")) + "\n")
    print(f"[OK] Dihasilkan {len(objects)} saved objects ke {os.path.relpath(OUT_FILE)}")
    return OUT_FILE


if __name__ == "__main__":
    build()
