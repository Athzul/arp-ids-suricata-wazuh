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

---

## Fase 1 — Standarisasi Bukti ARP

### Berkas Diubah
- `monitor/victim-arp-monitor.sh`: menambahkan objek bersarang `"arp":{"src_mac":"<observed_mac>","src_ip":"<service_ip>"}` tanpa menghapus field lama; tidak mengeluarkan objek `arp` saat `observed_mac = "unknown"`.
- `wazuh/rules/arp-ids_rules.xml`: menambahkan grup `arp_evidence` pada rule `100504` dan `100501` (tanpa mengubah ID rule 100500–100512).

### Perintah Verifikasi & Keluaran Ringkas
1. `grep '"event_type":"arp"' logs/suricata/eve.json | tail -n 5`
   - Keluaran: mengonfirmasi field Suricata adalah `"arp":{"src_mac":"...","src_ip":"..."}`.
2. `docker restart arp-ids-victim-monitor && docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control restart`
   - Keluaran: `arp-ids-victim-monitor` dan `Wazuh v4.14.9` restart bersih (`Completed.`).
3. Uji `wazuh-logtest` melalui `scripts/run_wazuh_logtest.py`:
   - Event Suricata ARP reply MAC attacker: `rule_id=100504 level=7 alert=True`, `arp.src_mac: '02:42:ac:1c:00:14'`, `groups: ['arp_ids', 'arp_ids', 'arp_spoof_signal', 'arp_evidence']`.
   - Event Victim untrusted mapping MAC attacker: `rule_id=100501 level=10 alert=True`, `arp.src_mac: '02:42:ac:1c:00:14'`, `groups: ['arp_ids', 'arp_ids', 'arp_evidence']`.
   - Event Victim authorized mapping: `rule_id=100502 level=3 alert=True`, `arp.src_mac: '02:42:ac:1c:00:1e'`.
4. `docker exec arp-ids-victim ip neigh del 172.28.0.30 dev eth0 && sleep 1 && tail -n 2 logs/victim/victim-arp.json`
   - Keluaran: baris dengan `observed_mac":"unknown"` tidak memiliki objek `"arp"`, sedangkan baris dengan MAC valid memiliki `"arp":{"src_mac":"...","src_ip":"172.28.0.30"}`.

### Hal yang Belum Terbukti
- Tidak ada; seluruh kriteria Fase 1 telah dibuktikan lewat log nyata dan `wazuh-logtest`.

### Status Fase 1
- **LULUS**
