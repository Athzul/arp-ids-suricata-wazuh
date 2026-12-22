# ARP-IDS: Automated ARP Spoofing Detection & Mitigation (Suricata + Wazuh SIEM)

A containerized Layer-2 network intrusion detection and automated mitigation lab that detects and isolates **ARP Spoofing / Man-in-the-Middle (MITM)** attacks using **dual-evidence correlation** (**Suricata IDS** + **Linux endpoint ARP monitoring**) and **CDB authorization lists** in **Wazuh SIEM**, backed by Docker-based **Active Response**.

---

## 1. Architecture & Container Topology

All actors run as real Docker containers on an isolated Layer-2 bridge network (`suricata-net`, `172.28.0.0/24`) defined in `compose.yaml`:

| Role | Container | IP Address | MAC Address |
| :--- | :--- | :--- | :--- |
| **Legitimate Host (Victim)** | `arp-ids-victim` | `172.28.0.10` | `02:42:ac:1c:00:0a` |
| **Attacker** | `arp-ids-attacker` | `172.28.0.20` | `02:42:ac:1c:00:14` |
| **Server A (Baseline)** | `arp-ids-server` | `172.28.0.30` | `02:42:ac:1c:00:1e` |
| **Server A (Authorized Redeploy N-1)** | `arp-ids-server` | `172.28.0.30` | `02:42:ac:1c:00:28` |
| **Network Sensor** | `arp-ids-suricata` | *(shares `victim` netns)* | — |
| **Endpoint Sensor** | `arp-ids-victim-monitor` | *(shares `victim` netns)* | — |
| **Active Response Node** | `arp-ids-control-node` | *(network `arpids-siem`)* | — |
| **SIEM Stack** | `single-node-wazuh.*` | `localhost:5601` / `55000` | — |

---

## 2. Running the Lab (`./lab.sh`)

All lab lifecycle operations are wrapped in `./lab.sh`:

```bash
# 1. Start Wazuh, lab containers, bootstrap agents, and import dashboards
./lab.sh up

# 2. Check the health/status of all lab and Wazuh containers
./lab.sh status

# 3. Launch the Flask web control panel at http://127.0.0.1:5000
./lab.sh ui

# 4. Run the full demo scenario suite via CLI
#    Sequence: A -> N-1 -> Reset -> I-1 -> Reset -> P-1
./lab.sh run all

# 5. Run individual scenarios (always reset before switching manually)
./lab.sh reset
./lab.sh run a     # Baseline (NORMAL)
./lab.sh run n1    # Authorized MAC change (ENFORCE)
./lab.sh run i1    # Credential exposure / MITM PCAP capture (OBSERVE)
./lab.sh run i2    # Negative control: network evidence only (ENFORCE)
./lab.sh run i3    # Negative control: endpoint evidence only (ENFORCE)
./lab.sh run p1    # Unauthorized ARP poisoning + automated isolation (ENFORCE)

# 6. Clean up evidence and Wazuh indices (optional: --dry-run)
./lab.sh bersih --dry-run

# 7. Stop and tear down the lab (add -v to remove volumes)
./lab.sh down
```

### Web Interfaces
- **Simulation Control Panel:** `http://127.0.0.1:5000` *(start with `./lab.sh ui`)*
- **Wazuh Dashboard:** `https://localhost:5601` *(self-signed HTTPS)*

---

## 3. Repository Structure

| Component | Path | Purpose |
| :--- | :--- | :--- |
| **Main CLI** | `lab.sh` | Entry point for `up`, `down`, `status`, `reset`, `run`, `ui`, and cleanup |
| **Scenario Orchestrator** | `scripts/scenario_runner.py` | Triggers scenarios `A`, `N-1`, `I-1`, `I-2`, `I-3`, `P-1`, and `reset` |
| **Web Control Panel** | `gui/app.py` | Flask web UI (`:5000`) to run and monitor test scenarios |
| **Attack Script** | `attacker/mitm_attack.py` | Sends real ARP spoofing/poisoning packets using `scapy` |
| **Endpoint Detection** | `monitor/victim-arp-monitor.sh` | Polls `ip neigh` on Victim every `0.5 s` -> `logs/victim/victim-arp.json` |
| **Network Detection** | `suricata/suricata.yaml` | `AF_PACKET` capture on Victim `eth0` -> `logs/suricata/eve.json` |
| **CDB Authorization List** | `config/lists/authorized-mac` & `.cdb` | Single source of truth for authorized MACs (baseline + `N-1` change) |
| **Authorization Tooling** | `scripts/register_authorization.py`, `make_cdb.py`, `wazuh_sync_lists.py` | Registers valid MACs, compiles `.cdb`, and syncs to Wazuh Manager |
| **SIEM Correlation Rules** | `wazuh/rules/arp-ids_rules.xml` | Rules `100501`, `100502`, `100504`, `100530` (correlation), `100510`–`100512` |
| **Active Response** | `scripts/arp-isolate.py` | Disconnects/reconnects the attacker container from `suricata-net` via Docker API |
| **PCAP Verification** | `scripts/check_pcap_credentials.py` | Detects plaintext HTTP credential leakage inside `mitm.pcap` |

---

## 4. Key Technical Evidence

### A. Endpoint Detection (`monitor/victim-arp-monitor.sh`)
Reads the Linux kernel neighbor table (`ip neigh show`) directly and builds `auth_key` for lookup against the Wazuh CDB list:

```sh
line="$(ip neigh show "$service_ip" dev "$interface" 2>/dev/null || true)"
observed_mac="$(printf '%s\n' "$line" | awk '{
    for (i = 1; i <= NF; i++) if ($i == "lladdr") { print $(i + 1); exit }
}')"
auth_key="${service_ip}_${observed_clean}"
```

### B. Dual-Evidence Correlation & CDB Rules (`wazuh/rules/arp-ids_rules.xml`)
- **Rule `100504` (Network Evidence / Suricata):** Flags ARP replies claiming `172.28.0.30` from any MAC other than the baseline `:1e`.
- **Rule `100502` vs `100501` (Endpoint Evidence + CDB):** Triggers `100502` if `auth_key` is listed in `etc/lists/authorized-mac` (authorized), or `100501` if unlisted (unauthorized).
- **Rule `100530` (Cross-Agent Correlation within 10 seconds):**

```xml
<rule id="100530" level="12" frequency="2" timeframe="10">
  <if_matched_group>arp_evidence</if_matched_group>
  <same_field>arp.src_mac</same_field>
  <different_field>event_type</different_field>
  <global_frequency />
  <description>Confirmed ARP Spoofing correlation (network + endpoint evidence) for MAC $(arp.src_mac)</description>
</rule>
```

### C. Authorized MAC Change Flow (`scripts/scenario_runner.py`)
In scenario `N-1`, the legitimate MAC change (`02:42:ac:1c:00:1e` -> `02:42:ac:1c:00:28`) is registered into the CDB list before redeploying `arp-ids-server`:

```python
def run_scenario_n1(test_id="", service_ip=SERVICE_IP, old_mac=BASELINE_SERVER_MAC, new_mac="02:42:ac:1c:00:28", duration=30, hooks=None):
    register_authorization(test_id=test_id, service_ip=service_ip, old_mac=old_mac, new_mac=new_mac, duration_minutes=duration)
    sync_res = reload_wazuh_manager_if_running()
    srv_ok = ensure_server_mac(new_mac, service_ip)
```

---

## 5. OS / Container-Level Verification Commands

Verify directly at the container/OS layer that the attack and automated isolation genuinely occurred:

```bash
# 1. Inspect the Linux kernel ARP table on Victim
docker exec arp-ids-victim ip neigh show

# 2. Verify plaintext credentials captured in the PCAP file (after scenario I-1)
.venv/bin/python scripts/check_pcap_credentials.py evidence/I-1/<timestamp>/mitm.pcap

# 3. Confirm the attacker container was disconnected from suricata-net (after P-1)
docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' arp-ids-attacker
```

---

> **Lab Ethics Notice:** The demo credentials (`demo_user / DummyPass123!`) and attack scripts are intended strictly for isolated local Docker lab environments (`internal: true`) for educational and testing purposes.
