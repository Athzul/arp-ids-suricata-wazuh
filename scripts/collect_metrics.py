#!/usr/bin/env python3
"""
Pengumpul metrik pengujian berulang ARP-IDS (Bagian E).
Menjalankan matriks penuh:
- A (5x), N-1 (5x), I-1 (5x), P-1 (10x), I-2 (5x), I-3 (5x)
- Ditambah 3 pola urutan acak.
Menghitung DR = TP / (TP + FN) dan FPR = FP / (FP + TN) tanpa metrik latensi.
Kontrol negatif untuk FPR: A, N-1, I-2, I-3.
Skenario positif untuk DR: I-1, P-1.

Catatan: skrip ini hanya merupakan lab harness (pemicu & pencatat hasil),
tidak memuat logika deteksi atau keputusan respons.
"""

import argparse
import csv
import json
import os
import sys
from datetime import datetime, timezone

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.environ.get("ARP_IDS_PROJECT_ROOT", os.path.dirname(SCRIPTS_DIR))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from scenario_runner import (
    reset_state,
    run_scenario_a,
    run_scenario_i1,
    run_scenario_i2,
    run_scenario_i3,
    run_scenario_n1,
    run_scenario_p1,
)

DEFAULT_RUNS_CSV = os.path.join(PROJECT_ROOT, "docs", "laporan", "data", "runs.csv")
DEFAULT_RANDOM_CSV = os.path.join(PROJECT_ROOT, "docs", "laporan", "data", "urutan_acak.csv")
DEFAULT_SUMMARY_JSON = os.path.join(PROJECT_ROOT, "docs", "laporan", "data", "summary.json")

SCENARIO_RUNNERS = {
    "A": run_scenario_a,
    "N-1": run_scenario_n1,
    "I-1": run_scenario_i1,
    "I-2": run_scenario_i2,
    "I-3": run_scenario_i3,
    "P-1": run_scenario_p1,
}

POSITIVE_SCENARIOS = {"I-1", "P-1"}
NEGATIVE_SCENARIOS = {"A", "N-1", "I-2", "I-3"}

# Tiga pola urutan acak deterministik mencakup seluruh 6 skenario
RANDOM_PATTERNS = [
    ("pola-1", ["P-1", "A", "I-2", "I-1", "N-1", "I-3"]),
    ("pola-2", ["N-1", "I-3", "P-1", "A", "I-2", "I-1"]),
    ("pola-3", ["I-1", "I-2", "N-1", "P-1", "I-3", "A"]),
]

RUNS_FIELDNAMES = [
    "run_index",
    "phase",
    "scenario",
    "polarity",
    "outcome",
    "test_id",
    "mode",
    "passed",
    "status",
    "started_at",
    "finished_at",
    "evidence_dir",
    "error",
]

RANDOM_FIELDNAMES = [
    "pattern_id",
    "sequence_order",
    "step_index",
    "scenario",
    "polarity",
    "outcome",
    "test_id",
    "mode",
    "passed",
    "status",
    "evidence_dir",
    "error",
]


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def classify_outcome(scenario_name, passed):
    if scenario_name in POSITIVE_SCENARIOS:
        return "positive", ("TP" if passed else "FN")
    return "negative", ("TN" if passed else "FP")


def ensure_parent_dir(path):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)


def write_csv(path, fieldnames, rows):
    ensure_parent_dir(path)
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in fieldnames})


def compute_confusion(rows):
    tp = sum(1 for r in rows if r["outcome"] == "TP")
    fn = sum(1 for r in rows if r["outcome"] == "FN")
    fp = sum(1 for r in rows if r["outcome"] == "FP")
    tn = sum(1 for r in rows if r["outcome"] == "TN")
    dr = round(tp / (tp + fn), 6) if (tp + fn) > 0 else None
    fpr = round(fp / (fp + tn), 6) if (fp + tn) > 0 else None
    return {
        "TP": tp,
        "FN": fn,
        "FP": fp,
        "TN": tn,
        "DR": dr,
        "FPR": fpr,
    }


def build_summary(run_rows, random_rows):
    by_scenario = {}
    for row in run_rows:
        sc = row["scenario"]
        bucket = by_scenario.setdefault(sc, {"polarity": row["polarity"], "total": 0, "passed": 0, "failed": 0})
        bucket["total"] += 1
        if row["passed"]:
            bucket["passed"] += 1
        else:
            bucket["failed"] += 1

    for sc, bucket in by_scenario.items():
        bucket["pass_rate_pct"] = round((bucket["passed"] / bucket["total"]) * 100.0, 2) if bucket["total"] else 0.0

    by_pattern = {}
    for row in random_rows:
        pid = row["pattern_id"]
        bucket = by_pattern.setdefault(pid, {"sequence": row["sequence_order"], "total": 0, "passed": 0, "failed": 0})
        bucket["total"] += 1
        if row["passed"]:
            bucket["passed"] += 1
        else:
            bucket["failed"] += 1

    failures = []
    for row in run_rows + random_rows:
        if not row["passed"]:
            failures.append({
                "phase": row.get("phase", row.get("pattern_id", "")),
                "scenario": row["scenario"],
                "outcome": row["outcome"],
                "test_id": row["test_id"],
                "evidence_dir": row["evidence_dir"],
                "error": row["error"],
            })

    return {
        "generated_at": utc_now(),
        "total_matrix_runs": len(run_rows),
        "total_matrix_passed": sum(1 for r in run_rows if r["passed"]),
        "total_random_runs": len(random_rows),
        "total_random_passed": sum(1 for r in random_rows if r["passed"]),
        "matrix_metrics": compute_confusion(run_rows),
        "overall_metrics": compute_confusion(run_rows + random_rows),
        "by_scenario": by_scenario,
        "by_pattern": by_pattern,
        "failures": failures,
    }


def main():
    parser = argparse.ArgumentParser(description="Pengumpul metrik DR & FPR pengujian berulang ARP-IDS.")
    parser.add_argument("--count-a", type=int, default=5, help="Jumlah pengulangan skenario A (default: 5)")
    parser.add_argument("--count-n1", type=int, default=5, help="Jumlah pengulangan skenario N-1 (default: 5)")
    parser.add_argument("--count-i1", type=int, default=5, help="Jumlah pengulangan skenario I-1 (default: 5)")
    parser.add_argument("--count-p1", type=int, default=10, help="Jumlah pengulangan skenario P-1 (default: 10)")
    parser.add_argument("--count-i2", type=int, default=5, help="Jumlah pengulangan skenario I-2 (default: 5)")
    parser.add_argument("--count-i3", type=int, default=5, help="Jumlah pengulangan skenario I-3 (default: 5)")
    parser.add_argument("--skip-random", action="store_true", help="Lewati 3 pola urutan acak")
    parser.add_argument("--max-patterns", type=int, default=3, help="Jumlah pola urutan acak (default: 3)")
    parser.add_argument("--runs-csv", default=DEFAULT_RUNS_CSV, help="Path keluaran CSV matriks utama")
    parser.add_argument("--random-csv", default=DEFAULT_RANDOM_CSV, help="Path keluaran CSV urutan acak")
    parser.add_argument("--summary-json", default=DEFAULT_SUMMARY_JSON, help="Path keluaran ringkasan JSON")
    args = parser.parse_args()

    matrix = [
        ("A", args.count_a),
        ("N-1", args.count_n1),
        ("I-1", args.count_i1),
        ("P-1", args.count_p1),
        ("I-2", args.count_i2),
        ("I-3", args.count_i3),
    ]

    run_rows = []
    random_rows = []
    run_idx = 0

    print("[*] Memulai pengumpulan metrik DR & FPR ARP-IDS (tanpa metrik latensi)...")
    for scenario_name, count in matrix:
        for i in range(1, count + 1):
            run_idx += 1
            print(f"[{run_idx}] Reset baseline sebelum {scenario_name} ({i}/{count})...", flush=True)
            reset_res = reset_state()
            if not reset_res.get("passed"):
                print(f"    [WARN] Reset sebelum {scenario_name} belum sepenuhnya bersih.", flush=True)
            print(f"[{run_idx}] Menjalankan {scenario_name} ({i}/{count})...", flush=True)
            res = SCENARIO_RUNNERS[scenario_name]()
            passed = bool(res.get("passed"))
            polarity, outcome = classify_outcome(scenario_name, passed)
            row = {
                "run_index": run_idx,
                "phase": "matrix",
                "scenario": scenario_name,
                "polarity": polarity,
                "outcome": outcome,
                "test_id": res.get("test_id", ""),
                "mode": res.get("mode", ""),
                "passed": passed,
                "status": res.get("status", ""),
                "started_at": res.get("started_at", ""),
                "finished_at": res.get("timestamp", ""),
                "evidence_dir": res.get("evidence_dir", ""),
                "error": res.get("error") or "",
            }
            run_rows.append(row)
            print(f"    -> {scenario_name}: {row['status']} [{outcome}] (test_id={row['test_id']})", flush=True)
            write_csv(args.runs_csv, RUNS_FIELDNAMES, run_rows)

    if not args.skip_random:
        for pattern_id, seq in RANDOM_PATTERNS[:max(0, args.max_patterns)]:
            seq_str = " -> ".join(seq)
            print(f"[*] Menjalankan pola urutan acak {pattern_id}: {seq_str}", flush=True)
            for step_idx, scenario_name in enumerate(seq, start=1):
                reset_state()
                res = SCENARIO_RUNNERS[scenario_name]()
                passed = bool(res.get("passed"))
                polarity, outcome = classify_outcome(scenario_name, passed)
                rrow = {
                    "pattern_id": pattern_id,
                    "sequence_order": seq_str,
                    "step_index": step_idx,
                    "scenario": scenario_name,
                    "polarity": polarity,
                    "outcome": outcome,
                    "test_id": res.get("test_id", ""),
                    "mode": res.get("mode", ""),
                    "passed": passed,
                    "status": res.get("status", ""),
                    "evidence_dir": res.get("evidence_dir", ""),
                    "error": res.get("error") or "",
                }
                random_rows.append(rrow)
                print(f"    -> {pattern_id} langkah {step_idx} ({scenario_name}): {rrow['status']} [{outcome}]", flush=True)
                write_csv(args.random_csv, RANDOM_FIELDNAMES, random_rows)

    write_csv(args.runs_csv, RUNS_FIELDNAMES, run_rows)
    write_csv(args.random_csv, RANDOM_FIELDNAMES, random_rows)

    summary = build_summary(run_rows, random_rows)
    ensure_parent_dir(args.summary_json)
    with open(args.summary_json, "w", encoding="utf-8", newline="\n") as f:
        json.dump(summary, f, indent=2)

    mm = summary["matrix_metrics"]
    om = summary["overall_metrics"]
    print("\n=== Ringkasan Metrik DR & FPR ===")
    print(f"Matriks utama : {summary['total_matrix_passed']}/{summary['total_matrix_runs']} LULUS | "
          f"TP={mm['TP']} FN={mm['FN']} FP={mm['FP']} TN={mm['TN']} | DR={mm['DR']} FPR={mm['FPR']}")
    if not args.skip_random:
        print(f"Urutan acak   : {summary['total_random_passed']}/{summary['total_random_runs']} LULUS")
        print(f"Gabungan      : TP={om['TP']} FN={om['FN']} FP={om['FP']} TN={om['TN']} | DR={om['DR']} FPR={om['FPR']}")
    if summary["failures"]:
        print(f"Kegagalan ({len(summary['failures'])}):")
        for fail in summary["failures"]:
            print(f"  - [{fail['phase']}] {fail['scenario']} ({fail['test_id']}): {fail['error']} ({fail['evidence_dir']})")
    print(f"Berkas CSV    : {args.runs_csv}")
    print(f"Urutan acak   : {args.random_csv}")
    print(f"Ringkasan     : {args.summary_json}")

    all_ok = (
        summary["total_matrix_passed"] == summary["total_matrix_runs"]
        and summary["total_random_passed"] == summary["total_random_runs"]
    )
    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
