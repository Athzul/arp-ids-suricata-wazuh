# PROGRESS — Refactoring Keputusan Respons ke Wazuh (Fase 0–5)

## Fase 0 — Baseline & Pemulihan Berkas Hilang

### Berkas yang Dirujuk tetapi Tidak Ada di Repo
- `scripts/collect_metrics.py` (dibuat baru: mendukung matriks default A=5x, N-1=5x, I-1=5x, P-1=10x + 3 pola urutan acak, menulis CSV & `summary.json`)
- `scripts/capture_evidence.py` (dibuat baru: menjalankan reset + skenario dan menyalin artefak ke direktori bukti target)
- `docs/laporan/data/runs.csv` (dihasilkan oleh `collect_metrics.py`)
- `docs/laporan/data/urutan_acak.csv` (dihasilkan oleh `collect_metrics.py`)

### Berkas Diubah / Dibuat
- `scripts/collect_metrics.py`
- `scripts/capture_evidence.py`
- `docs/laporan/data/runs.csv`
- `docs/laporan/data/urutan_acak.csv`
- `docs/laporan/data/summary.json`
- `evidence/baseline-sebelum/` (artefak runtime, tidak di-commit karena `evidence/` di-ignore)

### Perintah Verifikasi & Keluaran Ringkas
1. `./lab.sh up`
   - Keluaran: `[OK] Agent aktif: suricata-sensor=002, victim-arp-monitor=003, control-node=001`, `[OK] Bootstrap Wazuh selesai`, `[OK] Dashboard 'ARP-IDS: Deteksi dan Mitigasi' berhasil diimpor (13 objek).`
2. `.venv/bin/python scripts/capture_evidence.py --output-dir evidence/baseline-sebelum`
   - Keluaran: `RESET-awal: LULUS`, `A: LULUS`, `N-1: LULUS`, `I-1: LULUS`, `P-1: LULUS`, `Status keseluruhan: LULUS`.
3. `.venv/bin/python scripts/collect_metrics.py --count-a 1 --count-n1 1 --count-i1 1 --count-p1 1 --max-patterns 1`
   - Keluaran: `Matriks utama : 4/4 LULUS`, `Urutan acak : 4/4 LULUS`. Berkas `docs/laporan/data/runs.csv`, `docs/laporan/data/urutan_acak.csv`, dan `docs/laporan/data/summary.json` tertulis valid.

### Hal yang Belum Terbukti
- Matriks penuh (A=5x, N-1=5x, I-1=5x, P-1=10x + 3 pola urutan acak) belum dijalankan pada baseline sebelum perubahan; dijadwalkan dijalankan penuh pada Fase 5 setelah seluruh perubahan selesai (namun `collect_metrics.py` sudah diverifikasi berjalan end-to-end dengan mode smoke 1x + 1 pola acak).

### Status Fase 0
- **LULUS** — semua skenario lulus dari keadaan bersih dan tersimpan di `evidence/baseline-sebelum/`.
