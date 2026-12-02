#!/usr/bin/env python3
"""
Harness pengumpul bukti (evidence) per skenario ARP-IDS.
Menjalankan urutan skenario dari keadaan bersih (reset) dan menyalin seluruh
artefak bukti (summary.json, detail.log, PCAP, dan snapshot alert) ke direktori target.
"""

import argparse
import json
import os
import shutil
import sys
from datetime import datetime, timezone

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.environ.get("ARP_IDS_PROJECT_ROOT", os.path.dirname(SCRIPTS_DIR))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from lab_report import format_cli_table
from scenario_runner import (
    reset_state,
    run_scenario_a,
    run_scenario_i1,
    run_scenario_n1,
    run_scenario_p1,
)

SCENARIO_MAP = {
    "a": ("A", run_scenario_a),
    "n1": ("N-1", run_scenario_n1),
    "i1": ("I-1", run_scenario_i1),
    "p1": ("P-1", run_scenario_p1),
}


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def copy_scenario_evidence(result, dest_root, label):
    src_rel = result.get("evidence_dir")
    if not src_rel:
        return None
    src_abs = os.path.join(PROJECT_ROOT, src_rel)
    if not os.path.isdir(src_abs):
        return None
    dest_dir = os.path.join(dest_root, label)
    if os.path.exists(dest_dir):
        shutil.rmtree(dest_dir)
    shutil.copytree(src_abs, dest_dir)
    return dest_dir


def main():
    parser = argparse.ArgumentParser(description="Pengumpul bukti lengkap skenario ARP-IDS.")
    parser.add_argument(
        "--output-dir",
        default=os.path.join(PROJECT_ROOT, "evidence", "baseline-sebelum"),
        help="Direktori tujuan penyimpanan salinan bukti",
    )
    parser.add_argument(
        "--scenarios",
        nargs="+",
        default=["a", "n1", "i1", "p1"],
        choices=list(SCENARIO_MAP.keys()),
        help="Daftar skenario yang dijalankan berurutan",
    )
    parser.add_argument(
        "--no-reset",
        action="store_true",
        help="Jangan menjalankan reset sebelum setiap skenario",
    )
    args = parser.parse_args()

    out_dir = os.path.abspath(args.output_dir)
    os.makedirs(out_dir, exist_ok=True)

    manifest = {
        "captured_at": utc_now(),
        "output_dir": os.path.relpath(out_dir, PROJECT_ROOT),
        "scenarios": [],
        "all_passed": True,
    }

    if not args.no_reset:
        print("[*] Menjalankan reset awal ke baseline bersih...")
        r0 = reset_state()
        print(format_cli_table(r0))
        copy_scenario_evidence(r0, out_dir, "RESET-awal")
        if not r0.get("passed"):
            manifest["all_passed"] = False

    for key in args.scenarios:
        label, fn = SCENARIO_MAP[key]
        if not args.no_reset and key != args.scenarios[0]:
            print(f"\n[*] Reset baseline sebelum skenario {label}...")
            rr = reset_state()
            if not rr.get("passed"):
                print(f"[WARN] Reset sebelum {label} belum sepenuhnya bersih.")
        print(f"\n[*] Menjalankan skenario {label}...")
        res = fn()
        print(format_cli_table(res))
        copied = copy_scenario_evidence(res, out_dir, label)
        entry = {
            "scenario": label,
            "test_id": res.get("test_id"),
            "mode": res.get("mode"),
            "passed": bool(res.get("passed")),
            "status": res.get("status"),
            "source_evidence": res.get("evidence_dir"),
            "captured_dir": os.path.relpath(copied, PROJECT_ROOT) if copied else None,
            "error": res.get("error"),
        }
        manifest["scenarios"].append(entry)
        if not entry["passed"]:
            manifest["all_passed"] = False

    manifest_path = os.path.join(out_dir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(manifest, f, indent=2)

    print(f"\n[*] Manifest bukti disimpan di: {manifest_path}")
    print(f"[*] Status keseluruhan: {'LULUS' if manifest['all_passed'] else 'GAGAL'}")
    sys.exit(0 if manifest["all_passed"] else 1)


if __name__ == "__main__":
    main()
