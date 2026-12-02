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

---

## Fase 3 — Active Response Dinamis & Stateful (`LULUS`)

### Catatan Stdin Asli Wazuh 4.14.9 (`wazuh-execd` pada `control-node`)
Sebelum menulis parser, payload asli stdin ditangkap dari `wazuh-execd` (timeout uji 15 detik):
1. `command="add"` (`11:50:43.756Z`):
   `{"version":1,"origin":{"name":"node01","module":"wazuh-execd"},"command":"add","parameters":{"extra_args":[],"alert":{"rule":{"id":"100530","level":12,...},"data":{"event_type":"arp","arp":{"src_mac":"02:42:ac:1c:00:14","src_ip":"172.28.0.30",...}}},"program":"active-response/bin/arp-isolate.py"}}`
2. Skrip mengirim `check_keys` ke stdout (`{"version":1,"origin":{"name":"arp-isolate","module":"active-response"},"command":"check_keys","parameters":{"keys":["02:42:ac:1c:00:14"]}}`), dan `wazuh-execd` membalas pada stdin (`11:50:43.757Z`):
   `{"version":1,"origin":{"name":"node01","module":"wazuh-execd"},"command":"continue","parameters":{...}}`
3. Setelah timeout 15 detik (`11:50:59.810Z`), `wazuh-execd` memanggil skrip dengan:
   `{"version":1,"origin":{"name":"node01","module":"wazuh-execd"},"command":"delete","parameters":{"extra_args":[],"alert":{...,"data":{"arp":{"src_mac":"02:42:ac:1c:00:14",...}}},"program":"active-response/bin/arp-isolate.py"}}`

### Berkas Diubah / Dibuat
- `compose.yaml`: menambahkan label `arp-ids.isolatable: "true"` pada service `attacker`.
- `wazuh-docker/single-node/config/wazuh_cluster/wazuh_manager.conf`: mengubah `<timeout_allowed>yes</timeout_allowed>` pada `<command>arp-isolate</command>` dan menambahkan `<timeout>300</timeout>` pada `<active-response>`.
- `scripts/wazuh_bootstrap.py`: menyinkronkan `<timeout_allowed>yes</timeout_allowed>` dan `<timeout>` (default 300 detik, dapat diubah lewat env `ARP_IDS_AR_TIMEOUT`).
- `scripts/arp-isolate.py`: menghapus konstanta tetap `ATTACKER_CONTAINER`/`ATTACKER_IP`/`ATTACKER_MAC`; ekstraksi MAC dari `alert.data.arp.src_mac` (fallback `observed_mac`); pencarian container dinamis via inspeksi jaringan `suricata-net` (Docker SDK); `aborted_no_target` bila tidak ada container cocok; allowlist berbasis label `arp-ids.isolatable=true` dan penolakan aset terlindungi (`rejected_protected`); handshake `check_keys` (`continue`/`abort`); penyimpanan state di `arp-isolate-state.json` (folder log yang bisa ditulis) dan reconnect otomatis dengan IP/MAC asli pada `command="delete"`.
- `scripts/test_arp_isolate.py`: 5 unit test dengan Docker SDK palsu (`FakeDockerClient`).

### Perintah Verifikasi & Keluaran Ringkas
1. `.venv/bin/python -m unittest -v scripts/test_arp_isolate.py`
   - Keluaran: `Ran 5 tests in 0.323s — OK` (`unknown_mac_aborts`, `protected_asset_rejected`, `unlabeled_container_rejected`, `check_keys_abort_skips_disconnect`, `attacker_disconnect_and_delete_reconnects_original_ip_mac`).
2. `docker compose up -d --build control-node` + `ARP_IDS_AR_TIMEOUT=15` + `./lab.sh reset && ./lab.sh run p1` + tunggu 20 detik tanpa harness:
   - `P-1`: `LULUS` (`Alert Korelasi (100530)`, `rule 100510`, `Isolasi Attacker: terputus dari suricata-net`, pemulihan ARP & HTTP 200 OK).
   - Sesaat setelah P-1: `networks=` (terputus).
   - Setelah timeout 15 detik tanpa harness: `networks=arp-ids-suricata-wazuh-lab_suricata-net:172.28.0.20/02:42:ac:1c:00:14` (tersambung kembali otomatis dengan IP dan MAC asli; log `arp-ids-response.json` mencatat `isolate` pukul `11:54:29.989Z` dan `restore` pukul `11:54:45.260Z`).
3. `.venv/bin/python scripts/wazuh_bootstrap.py`
   - Mengembalikan `<timeout>` ke default `300` detik.

### Hal yang Belum Terbukti
- Tidak ada untuk kriteria Fase 3; penghapusan `check_authorized_mac()` dan `authorized-changes.json` dari `arp-isolate.py` dijadwalkan di Fase 4.

### Status Fase 3
- **LULUS**

---

## Bagian A — Hapus Otorisasi Lokal AR, Rule 100511, dan N-1 (`LULUS`)

### Berkas Diubah
- `scripts/arp-isolate.py`: menghapus fungsi `check_authorized_mac()` dan pembacaan `authorized-changes.json` (otorisasi MAC kini hanya dinilai oleh CDB list di rule Wazuh); mendokumentasikan `mode.txt` semata-mata sebagai kill-switch eksekusi (`OBSERVE`/`NORMAL` = lewati, `ENFORCE` = eksekusi).
- `wazuh/rules/arp-ids_rules.xml`: menyesuaikan rule `100511` menjadi `<action>skipped_observe|skipped_normal</action>` (tanpa `cancelled_authorized`, ID rule tetap `100511`).
- `scripts/scenario_runner.py`: memastikan N-1 juga memverifikasi `alert_100530=False`.

### Perintah Verifikasi & Keluaran Ringkas
1. `.venv/bin/python -m unittest -v scripts/test_arp_isolate.py` → `Ran 5 tests in 0.305s — OK`.
2. `docker compose up -d --build control-node && docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control restart && sleep 8 && ./lab.sh reset && ./lab.sh run n1 && ./lab.sh reset && ./lab.sh run p1`
   - `N-1`: `LULUS` (`Alert Wazuh (100502): tercatat`, `100501`: tidak ada, `100530`: tidak ada, `Isolasi Attacker`: tidak ada).
   - `P-1`: `LULUS` (`100530`, `100510`, isolasi dan pemulihan HTTP 200 OK).

### Status Bagian A
- **LULUS**

---

## Bagian B — Kontrol Negatif Satu Bukti I-2 & I-3 (`LULUS`)

### Verifikasi Perilaku Jaringan Linux
- `docker exec arp-ids-victim cat /proc/sys/net/ipv4/conf/eth0/arp_accept` → `0`.
- Setelah `ip neigh del 172.28.0.30 dev eth0` dan 1 ARP reply tak diminta dari Attacker: `NEIGH_AFTER=[]` (Linux tidak membuat entri neighbor baru, sehingga I-2 berjalan nyata di jaringan tanpa simulasi).

### Berkas Diubah
- `scripts/scenario_runner.py`: menambahkan `run_scenario_i2` (hanya bukti jaringan → `100504`, tanpa `100530` & tanpa isolasi) dan `run_scenario_i3` (hanya bukti endpoint via `ip neigh replace` lokal → `100501`, tanpa `100530` & tanpa isolasi).
- `lab.sh`: menambahkan dukungan `./lab.sh run i2` dan `./lab.sh run i3`.

### Perintah Verifikasi & Keluaran Ringkas
- `./lab.sh reset && ./lab.sh run i2 && ./lab.sh reset && ./lab.sh run i3`:
  - `I-2`: `LULUS` (`ARP Victim Setelah Reply: tetap kosong`, `100504: tercatat`, `100530: tidak ada`, `Isolasi Attacker: tidak ada`).
  - `I-3`: `LULUS` (`100501: tercatat`, `100530: tidak ada`, `Isolasi Attacker: tidak ada`).

### Status Bagian B
- **LULUS**

---

## Bagian C — Verifikasi Login Ulang & PCAP Pasca-Isolasi di P-1 (`LULUS`)

### Berkas Diubah
- `scripts/scenario_runner.py`: pada `run_scenario_p1`, menjalankan `tcpdump -i any -s 0 -w /evidence/P-1/<ts>/mitm.pcap tcp port 80` di `arp-ids-attacker`, lalu setelah isolasi dan pemulihan ARP Victim menjalankan `victim_dummy_login(f"{test_id}-post-iso")`, menghentikan `tcpdump`, dan memverifikasi lewat `extract_credentials_from_pcap` bahwa `mitm.pcap` tidak berisi kredensial/login baru.

### Perintah Verifikasi & Keluaran Ringkas
- `./lab.sh reset && ./lab.sh run p1`:
  - `Isolasi Attacker: terputus dari suricata-net`
  - `Pemulihan ARP Victim: 02:42:ac:1c:00:1e (sesuai trusted binding)`
  - `Pemulihan HTTP → Server A: 200 OK`
  - `Login Ulang Pasca-Isolasi: berhasil langsung ke Server A`
  - `PCAP Attacker Pasca-Isolasi: aman (tidak ada login baru di mitm.pcap)`
  - `Hasil: LULUS`

### Status Bagian C
- **LULUS**

---

## Bagian D — Perintah `./lab.sh bersih` (`LULUS`)

### Berkas Diubah / Dibuat
- `scripts/lab_cleanup.py`: implementasi `--sedang`, `--total`, `--dry-run`, dan konfirmasi interaktif (`Ketik 'YA' untuk melanjutkan pembersihan`). Mengarsipkan `evidence/` ke `evidence-arsip-<tanggal-jam>/` tanpa menghapus direktori `evidence/`, menghapus HANYA indeks berawalan `wazuh-alerts-` di Wazuh Indexer (tanpa menyentuh indeks `.kibana*`, `wazuh-monitoring-*`, dsb.), dan menjalankan `reset_state()`.
- `lab.sh`: menambahkan subperintah `bersih`.
- `.gitignore`: menambahkan `evidence-arsip-*/`.

### Perintah Verifikasi & Keluaran Ringkas
1. `./lab.sh bersih --sedang --dry-run` → menampilkan rencana arsip + 6 indeks `wazuh-alerts-*` + 21 indeks lain tetap aman (`[DRY-RUN] Tidak ada perubahan yang dilakukan.`).
2. `./lab.sh bersih --total --dry-run` → menampilkan rencana penuh termasuk log runtime tanpa mengubah apa pun.
3. `echo "TIDAK" | ./lab.sh bersih --sedang` → `[BATAL] Pembersihan dibatalkan oleh pengguna.`
4. `echo "YA" | ./lab.sh bersih --sedang` → `[OK] Arsip selesai: 7 item dipindahkan ke evidence-arsip-20261202-121043/`, `[OK] Indeks wazuh-alerts-* dihapus: 6`, `[OK] Indeks lain tetap utuh: 21 indeks`, `[OK] reset_state selesai: LULUS`, dan `evidence/baseline-sebelum` tetap utuh.

### Status Bagian D
- **LULUS**

---

## Bagian E — Metrik DR & FPR (`collect_metrics.py`) (`LULUS — 1 Siklus Penuh`)

### Berkas Diubah
- `scripts/collect_metrics.py`: diperbarui untuk menghitung hanya `DR = TP/(TP+FN)` (positif: `I-1`, `P-1`) dan `FPR = FP/(FP+TN)` (kontrol negatif: `A`, `N-1`, `I-2`, `I-3`), tanpa metrik latensi, dengan default matriks penuh (A=5x, N-1=5x, I-1=5x, P-1=10x, I-2=5x, I-3=5x + 3 pola urutan acak).
- `scripts/lab_docker.py`: menambahkan `clear_control_node_ar_timers()` (`wazuh-control restart` pada `arp-ids-control-node` + tunggu status `Active`) dalam `restore_attacker_network()` untuk mengosongkan tabel timer stateful 300 detik di memori `wazuh-execd` antar pengujian beruntun.
- `docs/laporan/data/runs.csv`, `docs/laporan/data/urutan_acak.csv`, `docs/laporan/data/summary.json`.

### Perintah Verifikasi & Keluaran Ringkas
1. `./lab.sh reset && ./lab.sh run p1 && ./lab.sh reset && ./lab.sh run p1` → **2/2 P-1 beruntun LULUS** (mengatasi `check_keys -> abort` dari timer 300 detik `wazuh-execd`).
2. Eksekusi matriks penuh (dibatalkan pengguna pada run ke-30 untuk beralih ke 1 siklus): sempat mencatat **29/29 LULUS** (`A` 5/5, `N-1` 5/5, `I-1` 5/5, `P-1` 10/10, `I-2` 4/5 sebelum dibatalkan).
3. `.venv/bin/python scripts/collect_metrics.py --count-a 1 --count-n1 1 --count-i1 1 --count-p1 1 --count-i2 1 --count-i3 1 --skip-random`:
   - `A: LULUS [TN]` (`sc-a-20261202-125632`)
   - `N-1: LULUS [TN]` (`sc-n1-20261202-125654`)
   - `I-1: LULUS [TP]` (`sc-i1-20261202-125752`)
   - `P-1: LULUS [TP]` (`sc-p1-20261202-125819`)
   - `I-2: LULUS [TN]` (`sc-i2-20261202-125844`)
   - `I-3: LULUS [TN]` (`sc-i3-20261202-125920`)
   - Ringkasan: `6/6 LULUS | TP=2 FN=0 FP=0 TN=4 | DR=1.0 FPR=0.0` (0 kegagalan).

### Hal yang Belum Terbukti
- Matriks penuh 35 eksekusi + 3 pola urutan acak (18 eksekusi) belum dijalankan sampai selesai sesuai permintaan pengguna untuk memverifikasi 1 siklus terlebih dahulu; dapat dijalankan kapan saja dengan `.venv/bin/python scripts/collect_metrics.py`.

### Status Bagian E
- **LULUS (1 siklus penuh 6/6, DR=1.0, FPR=0.0)**
