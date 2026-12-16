# ARP-IDS: Deteksi & Mitigasi ARP Spoofing Berbasis Suricata + Wazuh SIEM

Proyek Tugas Besar Keamanan Jaringan (Kelompok 7) — sistem deteksi dan mitigasi otomatis serangan **ARP Spoofing / MITM** menggunakan **korelasi bukti ganda (Suricata + Endpoint Monitor)** dan **daftar otorisasi CDB** pada **Wazuh SIEM** dengan **Active Response** berbasis Docker.

---

## 1. Arsitektur & Topologi Container

Seluruh aktor berjalan sebagai container Docker nyata pada jaringan Layer-2 terisolasi `suricata-net` (`172.28.0.0/24`) yang didefinisikan di `compose.yaml`:

| Peran | Container | IP Address | MAC Address |
| :--- | :--- | :--- | :--- |
| **Host Sah (Victim)** | `arp-ids-victim` | `172.28.0.10` | `02:42:ac:1c:00:0a` |
| **Penyerang (Attacker)** | `arp-ids-attacker` | `172.28.0.20` | `02:42:ac:1c:00:14` |
| **Server A (Baseline)** | `arp-ids-server` | `172.28.0.30` | `02:42:ac:1c:00:1e` |
| **Server A (Redeploy N-1)** | `arp-ids-server` | `172.28.0.30` | `02:42:ac:1c:00:28` |
| **Network Sensor** | `arp-ids-suricata` | *(share `victim`)* | — |
| **Endpoint Sensor** | `arp-ids-victim-monitor` | *(share `victim`)* | — |
| **Active Response Node** | `arp-ids-control-node` | *(network `arpids-siem`)* | — |
| **SIEM Stack** | `single-node-wazuh.*` | `localhost:5601` / `55000` | — |

---

## 2. Cara Menjalankan Lab (`./lab.sh`)

Semua operasional lab dibungkus dalam `./lab.sh`:

```bash
# 1. Menyalakan Wazuh, container lab, bootstrap agent & impor dashboard
./lab.sh up

# 2. Mengecek status seluruh container lab & Wazuh
./lab.sh status

# 3. Menjalankan Panel Kontrol Web di http://127.0.0.1:5000
./lab.sh ui

# 4. Menjalankan seluruh rangkaian skenario demo lewat CLI
#    Urutan: A -> N-1 -> Reset -> I-1 -> Reset -> P-1
./lab.sh run all

# 5. Menjalankan skenario tertentu (selalu reset sebelum berpindah skenario manual)
./lab.sh reset
./lab.sh run a     # Baseline (NORMAL)
./lab.sh run n1    # Perubahan MAC Sah (ENFORCE)
./lab.sh run i1    # Credential Exposure / MITM PCAP (OBSERVE)
./lab.sh run i2    # Kontrol Negatif: Bukti Jaringan Saja (ENFORCE)
./lab.sh run i3    # Kontrol Negatif: Bukti Endpoint Saja (ENFORCE)
./lab.sh run p1    # ARP Poisoning Tidak Sah + Isolasi Otomatis (ENFORCE)

# 6. Membersihkan evidence & index Wazuh (opsional: --dry-run)
./lab.sh bersih --dry-run

# 7. Menghentikan lab (-v untuk menghapus volume)
./lab.sh down
```

### Akses Web
- **Panel Kontrol Simulasi:** `http://127.0.0.1:5000` *(jalankan `./lab.sh ui` terlebih dahulu)*
- **Wazuh Dashboard:** `https://localhost:5601` *(HTTPS self-signed)*

---

## 3. Peta File Penting

| Komponen | Lokasi File | Fungsi |
| :--- | :--- | :--- |
| **CLI Utama** | `lab.sh` | Entry point `up`, `down`, `status`, `reset`, `run`, `ui`, `bersih` |
| **Orkestrator Skenario** | `scripts/scenario_runner.py` | Memicu skenario `A`, `N-1`, `I-1`, `I-2`, `I-3`, `P-1`, dan `reset` |
| **Panel Kontrol Web** | `gui/app.py` | Antarmuka web Flask (`:5000`) untuk menjalankan & memantau skenario |
| **Script Serangan** | `attacker/mitm_attack.py` | Mengirim paket ARP spoofing/poisoning nyata (`scapy`) |
| **Endpoint Detection** | `monitor/victim-arp-monitor.sh` | Memantau `ip neigh` pada Victim tiap 0,5 detik → `logs/victim/victim-arp.json` |
| **Network Detection** | `suricata/suricata.yaml` | Capture `AF_PACKET` pada `eth0` Victim → `logs/suricata/eve.json` |
| **CDB List Otorisasi** | `config/lists/authorized-mac` & `.cdb` | Daftar tunggal MAC yang diizinkan (baseline + perubahan sah `N-1`) |
| **Pengelola Otorisasi** | `scripts/register_authorization.py`, `make_cdb.py`, `wazuh_sync_lists.py` | Mendaftarkan MAC sah, mengompilasi `.cdb`, dan sinkronisasi ke Wazuh Manager |
| **Rule Korelasi SIEM** | `wazuh/rules/arp-ids_rules.xml` | Rule `100501`, `100502`, `100504`, `100530` (korelasi), `100510`–`100512` |
| **Active Response** | `scripts/arp-isolate.py` | Memutus/memulihkan container penyerang dari `suricata-net` via Docker API |
| **Verifikasi PCAP** | `scripts/check_pcap_credentials.py` | Mengecek kebocoran kredensial HTTP plaintext pada `mitm.pcap` |

---

## 4. Snippet Bukti Teknis Utama

### A. Bukti Endpoint Detection (`monitor/victim-arp-monitor.sh`)
Membaca langsung tabel ARP kernel Linux (`ip neigh show`) dan membentuk `auth_key` untuk dicocokkan dengan CDB list Wazuh:

```sh
line="$(ip neigh show "$service_ip" dev "$interface" 2>/dev/null || true)"
observed_mac="$(printf '%s\n' "$line" | awk '{
    for (i = 1; i <= NF; i++) if ($i == "lladdr") { print $(i + 1); exit }
}')"
auth_key="${service_ip}_${observed_clean}"
```

### B. Bukti Rule Korelasi & CDB List (`wazuh/rules/arp-ids_rules.xml`)
- **Rule `100504` (Bukti Jaringan / Suricata):** ARP reply untuk `172.28.0.30` dari MAC selain baseline `:1e`.
- **Rule `100502` vs `100501` (Bukti Endpoint + CDB):** `100502` jika `auth_key` terdaftar di `etc/lists/authorized-mac` (sah), `100501` jika tidak terdaftar (tidak sah).
- **Rule `100530` (Korelasi Dua Bukti Lintas Agen dalam 10 detik):**

```xml
<rule id="100530" level="12" frequency="2" timeframe="10">
  <if_matched_group>arp_evidence</if_matched_group>
  <same_field>arp.src_mac</same_field>
  <different_field>event_type</different_field>
  <global_frequency />
  <description>Korelasi ARP Spoofing terkonfirmasi (bukti jaringan + endpoint) untuk MAC $(arp.src_mac)</description>
</rule>
```

### C. Bukti Perubahan MAC Sah (`scripts/scenario_runner.py`)
Perubahan MAC sah `N-1` (`02:42:ac:1c:00:1e` → `02:42:ac:1c:00:28`) didaftarkan ke CDB sebelum redeploy `arp-ids-server`:

```python
def run_scenario_n1(test_id="", service_ip=SERVICE_IP, old_mac=BASELINE_SERVER_MAC, new_mac="02:42:ac:1c:00:28", duration=30, hooks=None):
    register_authorization(test_id=test_id, service_ip=service_ip, old_mac=old_mac, new_mac=new_mac, duration_minutes=duration)
    sync_res = reload_wazuh_manager_if_running()
    srv_ok = ensure_server_mac(new_mac, service_ip)
```

---

## 5. Perintah Verifikasi Langsung Saat Demo (Level OS / Container)

Untuk membuktikan bahwa serangan dan isolasi benar-benar terjadi di jaringan (bukan sekadar output script):

```bash
# 1. Lihat tabel ARP kernel Linux di Host Sah (Victim)
docker exec arp-ids-victim ip neigh show

# 2. Verifikasi kredensial tertangkap di PCAP asli (setelah skenario I-1)
.venv/bin/python scripts/check_pcap_credentials.py evidence/I-1/<timestamp>/mitm.pcap

# 3. Verifikasi container Penyerang benar-benar terputus dari suricata-net (setelah P-1)
docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' arp-ids-attacker
```

---

> **Catatan Etika Lab:** Kredensial `demo_user / DummyPass123!` dan skrip serangan hanya digunakan pada jaringan Docker lokal terisolasi (`internal: true`) untuk keperluan praktikum/pengujian akademik.
