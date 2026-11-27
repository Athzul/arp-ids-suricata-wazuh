# Deteksi dan Mitigasi Serangan Adversary-in-the-Middle melalui ARP Cache Poisoning Menggunakan Suricata dan Wazuh pada Lingkungan Virtual Berbasis Docker

Repositori tugas mata kuliah Keamanan Data dan Jaringan Telekomunikasi (Kelompok 7).
Proyek ini mengimplementasikan sensor terdistribusi (Suricata 8.0.7 dan Victim ARP Monitor), korelasi SIEM Wazuh 4.14.9 menggunakan CDB List, serta Active Response berbasis Docker Engine API untuk mengisolasi attacker dan memulihkan konektivitas jaringan.

---

## 1. Topologi Jaringan & Komponen

Lingkungan lab berjalan sepenuhnya di atas Docker Bridge Network terisolasi `172.28.0.0/24` (`suricata-net`):

| Node / Container | IP Address | MAC Address Baseline | Peran |
| :--- | :--- | :--- | :--- |
| **`arp-ids-victim`** | `172.28.0.10` | `02:42:ac:1c:00:0a` | Klien target yang dipantau |
| **`arp-ids-attacker`** | `172.28.0.20` | `02:42:ac:1c:00:14` | Node penyerang (Scapy ARP poisoning & packet capture) |
| **`arp-ids-server`** | `172.28.0.30` | `02:42:ac:1c:00:1e` | HTTP service (Server A / Server B) |
| **`arp-ids-suricata`** | *(net: victim)* | *(shared with victim)* | Sensor telemetri pasif ARP (`eve.json`) |
| **`arp-ids-victim-monitor`**| *(net: victim)* | *(shared with victim)* | Monitor ARP lokal & pelapor event `auth_key` |
| **`arp-ids-control-node`** | *(host/agent)* | *(Docker agent)* | Wazuh Agent eksekutor Active Response (`arp-isolate.py`) |
| **`wazuh.manager`** | *(single-node)* | - | SIEM correlator, ruleset, CDB List, Active Response engine |

> [!CAUTION]
> **Peringatan Keamanan Docker Socket:**
> Pemasangan `/var/run/docker.sock` ke dalam container (`control-node` dan `wazuh.manager`) memberikan kontrol setara hak akses `root` pada host. Konfigurasi ini **HANYA** diperuntukkan bagi lingkungan lab simulasi tertutup lokal.

---

## 2. Prasyarat Sistem

1. **Host Linux** dengan **Docker Engine** & **Docker Compose plugin** (`docker compose`).
2. **Kapasitas Memori Docker:** Minimal 6–8 GB RAM tersedia (terutama bila menjalankan seluruh stack Wazuh Indexer & Dashboard).
3. **Konfigurasi Kernel:** `sudo sysctl -w vm.max_map_count=262144` (diperlukan oleh OpenSearch / Wazuh Indexer).
4. **Port Binding:**
   - UI 1 (Panel Kontrol): `127.0.0.1:5000`
   - UI 2 (Dashboard Monitoring Read-Only): `127.0.0.1:5001`
   - EveBox (Suricata): `127.0.0.1:5636`
   - Wazuh Dashboard: `127.0.0.1:5601`
5. **Python 3.10+** pada host lokal dengan pustaka `flask`, `docker`, `scapy` (otomatis disiapkan oleh `./start_linux.sh`).

---

## 3. Menjalankan Lab & Wazuh

### Cara Cepat (1 Perintah di Linux)
```bash
./start_linux.sh
```
Skrip ini akan memverifikasi Docker Engine, menyiapkan `.venv` Python bila diperlukan, menyalakan stack Wazuh Single-Node & container lab, serta menjalankan UI 1 (`:5000`) dan UI 2 (`:5001`).

### Cara Manual
```bash
# Langkah A: Inisialisasi Stack Wazuh (Single Node)
cd wazuh-docker/single-node && docker compose up -d && cd ../..

# Langkah B: Jalankan Container Lab
docker compose up -d --build
```

---

## 4. Urutan Pengujian Skenario (End-to-End Demo)

Pengujian mengacu pada **Tabel 4 dan Tabel 5** Dokumen Desain Proyek (`Desain Proyek/Kelompok 7_Draft_Tugas_Keamanan_Jaringan.pdf`):

### Urutan Eksekusi (CLI Linux):
1. **Reset State:**
   ```bash
   python3 scripts/scenario_runner.py reset
   ```
   *Menghentikan serangan, mengembalikan attacker ke network, mereset otorisasi, memastikan Server A aktif pada baseline MAC `02:42:ac:1c:00:1e`, dan membersihkan ARP cache.*

2. **Skenario A (Baseline - Normal):**
   ```bash
   python3 scripts/scenario_runner.py a
   ```
   *Memastikan victim dapat mengakses HTTP Server A (HTTP 200), ARP cache sesuai trusted binding, dan tidak memicu isolasi.*

3. **Skenario N-1 (Negative Test - Authorized MAC Change):**
   ```bash
   python3 scripts/scenario_runner.py n1
   ```
   *Mendaftarkan otorisasi perubahan MAC ke `authorized-changes.json` dan CDB List (`authorized-mac`), meredeploy Server A dengan MAC baru `02:42:ac:1c:00:28`. Wazuh mencocokkan Rule 100502 (Level 2), Rule 100501 tidak terpicu, dan attacker tidak diisolasi.*
   *(Catatan: Reload Wazuh Manager saat pembaruan CDB list terukur membutuhkan waktu ~2–4 detik).*

4. **Reset State:**
   ```bash
   python3 scripts/scenario_runner.py reset
   ```

5. **Skenario I-1 (Impact Test - Credential Exposure in OBSERVE Mode):**
   ```bash
   python3 scripts/scenario_runner.py i1
   ```
   *Attacker melakukan ARP poisoning dua arah dan merekam lalu lintas via `tcpdump`. Victim mengirimkan kredensial dummy via `POST /login`. Skrip pemeriksa membuktikan kredensial dummy (`username=demo_user`, `password=DummyPass123!`) terekam plaintext di PCAP. Attacker tetap terhubung karena mode OBSERVE.*

6. **Reset State:**
   ```bash
   python3 scripts/scenario_runner.py reset
   ```

7. **Skenario P-1 (Positive Test - Unauthorized ARP Poisoning in ENFORCE Mode):**
   ```bash
   python3 scripts/scenario_runner.py p1
   ```
   *Attacker melakukan ARP poisoning tanpa otorisasi. Suricata mencatat event di `eve.json` dan Monitor mencatat perubahan mapping di `victim-arp.json`. Wazuh Rule 100501 menyala (Level 10), Active Response mengeksekusi `arp-isolate.py`, container attacker terputus dari Docker bridge, dan victim pulih dapat mengakses Server A kembali (HTTP 200).*

*(Atau jalankan seluruh urutan demo otomatis dengan: `python3 scripts/scenario_runner.py all`)*

---

## 5. Cross-Check Bukti I-1 (Credential Exposure)

Untuk membuktikan dampak serangan Adversary-in-the-Middle (MITM) secara objektif tanpa bias pengecekan sirkular, hasil pengujian dapat di-*cross-check* melalui **tiga sumber independen**:

| Sumber Bukti | Apa yang Terlihat di Situ | Cara Akses | Keterbatasan Teknis |
| :--- | :--- | :--- | :--- |
| **1. Panel Flask & PCAP Mentah** *(Bukti Utama Kredensial)* | **Isi Kredensial Plaintext:**<br>&bull; Username: `demo_user`<br>&bull; Password: `DummyPass123!`<br>&bull; Alur Paket: `172.28.0.10` &rarr; `172.28.0.30` (lewat MAC Attacker `02:42:ac:1c:00:14`)<br>&bull; Request: `POST /login HTTP/1.1`<br>&bull; Waktu paket & log audit `gui/panel-actions.log` | **Web UI:** Buka `http://127.0.0.1:5000`, klik tombol **"🔍 Ekstrak PCAP Terbaru"**.<br>**CLI:** `python3 scripts/check_pcap_credentials.py evidence/I-1/<timestamp>/mitm.pcap` | Memerlukan file capture `mitm.pcap` yang dihasilkan saat penyerangan aktif. |
| **2. Suricata Telemetri** *(EveBox / `watch_eve.py`)* | **Telemetri Paket ARP Layer-2:**<br>&bull; Pasangan IP-MAC: `172.28.0.20` (`02:42:ac:1c:00:14`), `172.28.0.10` (`02:42:ac:1c:00:0a`), `172.28.0.30` (`02:42:ac:1c:00:1e`)<br>&bull; Opcode: ARP `request` dan `reply`<br>&bull; Timestamp kemunculan paket spoofing | **Web UI (EveBox):** Buka `http://127.0.0.1:5636/`<br>**CLI Watcher:** `python3 scripts/watch_eve.py` | **TIDAK melihat kredensial atau payload HTTP.** Sensor Suricata pada lab ini dikonfigurasi murni untuk memantau aktivitas ARP sebagai bukti telemetri serangan. |
| **3. Wazuh SIEM** *(Alerts JSON / `watch_wazuh_alerts.py`)* | **Korelasi & Pemicu Mitigasi:**<br>&bull; Rule `100501` (Level 10): *Untrusted victim ARP mapping observed*<br>&bull; Rule `100500` (Level 3): *Suricata ARP telemetry received*<br>&bull; Eksekusi Active Response `arp-isolate.py` | **CLI Alert Viewer:** `python3 scripts/watch_wazuh_alerts.py -n 5`<br>**Log Mentah:** `docker exec single-node-wazuh.manager-1 tail -n 20 /var/ossec/logs/alerts/alerts.json` | **TIDAK mendeteksi atau menyimpan kredensial.** Wazuh mendeteksi **AKTIVITAS** ARP poisoning berdasarkan ketidakcocokan MAC pada CDB list, bukan payload HTTP aplikasi. |

---

## 6. Menjalankan Web Panel Lokal (GUI)

Tersedia dua antarmuka web lokal:
- **UI 1 (Panel Kontrol Simulasi):** `http://127.0.0.1:5000` (`python3 gui/app.py`)
- **UI 2 (Dashboard Pemantauan Read-Only):** `http://127.0.0.1:5001` (`python3 gui/dashboard.py`)

Atau jalankan keduanya bersamaan beserta stack Docker melalui:
```bash
./start_linux.sh
```

Fitur Web Panel:
- **Tombol Orkestrasi:** Eksekusi 1-klik untuk Reset, A, N-1, I-1, dan P-1.
- **Tombol Ekstraksi Kredensial:** Tombol *on-demand* **"🔍 Ekstrak PCAP Terbaru"** untuk membedah `mitm.pcap` terbaru menggunakan Scapy generic parser.
- **Konsol Real-Time:** Menampilkan stdout eksekusi skenario secara interaktif.
- **Status Jaringan Real-Time:** Status Attacker (`Connected` / `ISOLATED`) dan status konektivitas HTTP Victim &rarr; Server A.
- **Tabel ARP Victim:** Memantau isi neighbor cache secara real-time.
- **Tabel Otorisasi Aktif:** Memantau daftar otorisasi MAC sah beserta hitung mundur masa berlakunya.
- **Tail Log Terpadu:** Log Active Response, event monitor Victim, dan audit ekstraksi kredensial.

---

## 7. Lokasi Bukti Pengujian (Evidence)

Setiap pengujian menyimpan seluruh bukti secara otomatis ke dalam direktori berstempel waktu:
- `evidence/A/<timestamp>/` (Hasil HTTP status, ARP cache, status isolasi)
- `evidence/N-1/<timestamp>/` (Registrasi otorisasi, logtest rule 100502/100501, status isolasi)
- `evidence/I-1/<timestamp>/` (File `mitm.pcap`, laporan ekstraksi kredensial plaintext, response login)
- `evidence/P-1/<timestamp>/` (Event `eve.json`, event `victim-arp.json`, log Active Response, status isolasi attacker, hasil HTTP pemulihan)

---

## 8. Troubleshooting

1. **Wazuh Logtest List Warning:**
   Pastikan CDB list `authorized-mac` dan `authorized-mac.cdb` berada pada direktori `config/lists/` dan ter-mount ke `/var/ossec/etc/lists/`. Pustaka `make_cdb.py` mengompilasi biner CDB secara otomatis saat registrasi/cleanup.
2. **Container Conflict saat Redeployment:**
   Jalankan `python3 scripts/scenario_runner.py reset` untuk membersihkan kontainer yatim dan menyelaraskan penamaan kontainer lab.
3. **Suricata ARP Telemetry:**
   Suricata dikonfigurasi dengan `network_mode: "service:victim"` sehingga dapat melihat seluruh paket ARP unicast dan broadcast yang diterima atau dikirimkan oleh interface victim.
