#!/usr/bin/env python3
"""Pelaporan ringkas, sanitasi detail teknis, dan penyimpanan bukti skenario."""

import json
import os
import re
from datetime import datetime, timezone

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.environ.get("ARP_IDS_PROJECT_ROOT", os.path.dirname(SCRIPTS_DIR))
EVIDENCE_DIR = os.path.join(PROJECT_ROOT, "evidence")


def sanitize_text(text):
    if not text:
        return ""
    s = str(text)
    s = s.replace(PROJECT_ROOT + "/", "").replace(PROJECT_ROOT, ".")
    s = re.sub(r"DummyPass123!", "[REDACTED]", s)
    s = re.sub(r"WAZUH_[A-Z_]*PASSWORD=\S+", "WAZUH_SECRET=[REDACTED]", s)
    return s


def make_evidence_dir(scenario_id):
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    rel_dir = os.path.join("evidence", scenario_id, ts)
    abs_dir = os.path.join(PROJECT_ROOT, rel_dir)
    os.makedirs(abs_dir, exist_ok=True)
    return ts, rel_dir, abs_dir


def write_detail_log(abs_dir, lines):
    sanitized = [sanitize_text(line) for line in lines]
    path = os.path.join(abs_dir, "detail.log")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(sanitized) + "\n")
    return path


def build_result(scenario_id, name, mode, test_id, rows, passed, error_msg, rel_evidence, details, extra=None):
    write_detail_log(os.path.join(PROJECT_ROOT, rel_evidence), details)
    summary_rows = list(rows) + [{"label": "Hasil", "value": "LULUS" if passed else "GAGAL"}]
    payload = {
        "scenario": scenario_id,
        "name": name,
        "mode": mode,
        "test_id": test_id,
        "passed": bool(passed),
        "status": "LULUS" if passed else "GAGAL",
        "rows": summary_rows,
        "error": sanitize_text(error_msg) if error_msg else None,
        "evidence_dir": rel_evidence,
        "detail_log": os.path.join(rel_evidence, "detail.log"),
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    if extra:
        payload.update(extra)
    with open(os.path.join(PROJECT_ROOT, rel_evidence, "summary.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(payload, f, indent=2)
    return payload


def format_cli_table(result):
    lines = []
    for row in result.get("rows", []):
        lines.append(f"{row['label']:<28} {row['value']}")
    if result.get("error"):
        lines.append(f"{'Keterangan':<28} {result['error']}")
    return "\n".join(lines)
