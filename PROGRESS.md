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

---

## Fase 2 — Korelasi Rule 100530 (BERHENTI — T3 Gagal di `wazuh-logtest`)

### Berkas Diubah
- `wazuh/rules/arp-ids_rules.xml`: menambahkan rule `100530` (`level="12"`, `frequency="2"`, `timeframe="10"`, `<if_matched_group>arp_evidence</if_matched_group>`, `<same_field>arp.src_mac</same_field>`, `<different_field>event_type</different_field>`, MITRE `T1557.002`).
- Belum mengubah `wazuh_manager.conf`, `scripts/wazuh_bootstrap.py`, atau `scripts/scenario_runner.py` karena T3 tidak lulus.

### Perintah Verifikasi & Keluaran Asli
1. Uji T1–T6 via `scripts/run_wazuh_logtest.py` terhadap `wazuh-logtest v4.14.9`:
   ```
   PASS | T1: 2x Suricata 100504 saja (expect NO 100530) | fired_ids=['100504', '100520']
   PASS | T2: 1x Victim 100501 saja (expect NO 100530) | fired_ids=['100501']
   FAIL | T3: 100504 lalu 100501 MAC sama (expect 100530) | fired_ids=['100504', '100501']
   PASS | T4: 100504 (MAC lain) lalu 100501 (expect NO 100530) | fired_ids=['100504', '100501']
   PASS | T5: N-1 (MAC terdaftar CDB 02:42:ac:1c:00:28) (expect NO 100530) | fired_ids=['100504', '100502']
   PASS | T6: urutan terbalik 100501 lalu 100504 MAC sama (expect 100530) | fired_ids=['100501', '100530']
   ALL_OK = False
   ```
2. Probe tambahan urutan event:
   ```
   A [suri, suri, vic]: ['100504', '100520', '100501']
   B [suri, vic, vic]: ['100504', '100501', '100501']
   C [vic, vic]: ['100501', '100501']
   ```
3. `docker exec -i single-node-wazuh.manager-1 /var/ossec/bin/wazuh-logtest -v` (T3):
   - Pada event 1 (`suri_att`): `100504` cocok → mencoba child `100520`, lalu mencoba `100530`.
   - Pada event 2 (`vic_att`): `100501` cocok → mencoba child `100530` → tidak menyala (`id: '100501'`).
   - Sebaliknya pada T6 (`vic_att` lalu `suri_att`): `100530` menyala (`level: '12'`, `frequency: '2'`).

### Hal yang Belum Terbukti
- Kombinasi `<if_matched_group>arp_evidence</if_matched_group>` + `<same_field>arp.src_mac</same_field>` + `<different_field>event_type</different_field>` pada Wazuh 4.14.9 bersifat **asimetris** (T6 menyala, T3 gagal), sehingga tidak memenuhi kriteria T3 (`100504` lalu `100501` → menyala).
- Alternatif korelasi (seperti dua rule arah eksplisit `100530`/`100531` berbasis `<if_sid>` + `<if_matched_sid>` + `<same_field>arp.src_mac</same_field>`, atau memisahkan `100520` dari `100504`) belum diterapkan karena menunggu keputusan pengguna.

### Status Fase 2
- **BERHENTI** — sesuai instruksi Fase 2, eksekusi dihentikan sebelum perubahan AR dan sebelum Fase 3 untuk melaporkan hasil logtest dan meminta pilihan alternatif.

---

## Fase 2 (Lanjutan & Verifikasi Final) — Korelasi Rule 100530 (`LULUS`)

### Temuan & Solusi
1. **Konflik sibling frequency rule `100520`**: menonaktifkan sementara `100520` membuat seluruh T1–T6 **PASS** pada `wazuh-logtest` (`T3: ['100504', '100530']`, `T6: ['100501', '100530']`). Rule `100520` dihapus permanen sesuai langkah 1.
2. **Korelasi lintas agen di Wazuh 4.14.9**: pada uji langsung (`suricata-sensor` agen `002` + `victim-arp-monitor` agen `003`), `100530` memerlukan `<global_frequency />` (secara default `frequency` di Wazuh 4.x hanya menghitung per-agen).

### Berkas Diubah
- `wazuh/rules/arp-ids_rules.xml`: menghapus `100520`, menambahkan `<global_frequency />` pada `100530`.
- `wazuh-docker/single-node/config/wazuh_cluster/wazuh_manager.conf`: mengubah `<rules_id>` Active Response dari `100501` ke `100530`.
- `scripts/wazuh_bootstrap.py`: mengubah `<rules_id>` template Active Response dari `100501` ke `100530`.
- `scripts/lab_wazuh.py`: menambahkan `wait_for_arp_alert` dan `find_suricata_alert_for_mac` untuk verifikasi bukti Suricata via alert Wazuh (MAC + jendela waktu).
- `scripts/scenario_runner.py`: memperbarui P-1 agar menunggu alert `100530` dan memeriksa bukti Suricata lewat alert Wazuh (bukan `eve.json` mentah), serta menyesuaikan I-1 untuk `100501/100530`.
- `scripts/arp-isolate.py`: penyesuaian awal agar menerima `rule_id=100530` dan membaca `alert.data.arp.src_mac` (sebelum refactoring penuh di Fase 3).

### Perintah Verifikasi & Keluaran Ringkas
1. Uji `wazuh-logtest` T1–T6 (tanpa `100520`, dengan `<global_frequency />`):
   - `T1`: `['100504', '100504']` (PASS)
   - `T2`: `['100501']` (PASS)
   - `T3`: `['100504', '100530']` (PASS)
   - `T4`: `['100504', '100501']` (PASS)
   - `T5`: `['100500', '100502']` (PASS, MAC terdaftar CDB)
   - `T6`: `['100501', '100530']` (PASS)
2. `.venv/bin/python scripts/wazuh_bootstrap.py`
   - Keluaran: `[OK] Bootstrap Wazuh selesai (Active Response -> control-node ID 001).`
3. `sleep 5 && ./lab.sh reset && ./lab.sh run i1 && ./lab.sh reset && ./lab.sh run p1`
   - `I-1`: `LULUS` (`rule 100530`, `skipped_observe`, attacker tetap terhubung).
   - `P-1`: `LULUS` (`Alert Suricata di Wazuh`, `Alert Korelasi (100530)`, `rule 100510`, 1 isolasi di `arp-ids-response.json`, pemulihan ARP & HTTP 200 OK).

### Hal yang Belum Terbukti
- Tidak ada; T1–T6, I-1, dan P-1 seluruhnya lulus end-to-end.

### Status Fase 2
- **LULUS**
