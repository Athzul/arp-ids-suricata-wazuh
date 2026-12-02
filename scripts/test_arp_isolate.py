#!/usr/bin/env python3
"""
Unit test untuk scripts/arp-isolate.py menggunakan Docker SDK palsu (FakeDockerClient).
Memverifikasi:
1. MAC tak dikenal -> aborted_no_target (tidak memutus container apa pun).
2. Aset terlindungi (nama/IP/MAC terlindungi atau tanpa label arp-ids.isolatable=true) -> ditolak & dicatat.
3. MAC attacker (dengan label arp-ids.isolatable=true) -> handshake check_keys -> disconnect & state tersimpan.
4. Handshake check_keys balas 'abort' -> tidak memutus container.
5. Command 'delete' -> connect kembali container yang sama dengan IP dan MAC aslinya.
"""

import importlib.util
import io
import json
import os
import tempfile
import unittest

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
AR_SCRIPT = os.path.join(SCRIPTS_DIR, "arp-isolate.py")


def load_ar_module():
    spec = importlib.util.spec_from_file_location("arp_isolate", AR_SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeContainer:
    def __init__(self, cid, name, labels=None):
        self.id = cid
        self.name = name
        self.attrs = {"Config": {"Labels": dict(labels or {})}}


class FakeNetwork:
    def __init__(self, net_id, name, containers_map):
        self.id = net_id
        self.name = name
        self._containers_map = dict(containers_map)
        self.attrs = {"Containers": self._containers_map}
        self.disconnected = []
        self.connected = []

    def reload(self):
        self.attrs = {"Containers": self._containers_map}

    def disconnect(self, container, force=False):
        self.disconnected.append((container, force))
        for cid, info in list(self._containers_map.items()):
            if info.get("Name") == container or cid == container:
                del self._containers_map[cid]

    def connect(self, container, ipv4_address=None, mac_address=None):
        self.connected.append({
            "container": container,
            "ipv4_address": ipv4_address,
            "mac_address": mac_address,
        })
        self._containers_map[f"reconnected-{container}"] = {
            "Name": container,
            "IPv4Address": f"{ipv4_address}/24" if ipv4_address else "",
            "MacAddress": mac_address or "",
        }


class FakeNetworksAPI:
    def __init__(self, nets):
        self._nets = {n.id: n for n in nets}

    def list(self):
        return list(self._nets.values())

    def get(self, net_id):
        return self._nets[net_id]


class FakeContainersAPI:
    def __init__(self, containers):
        self._containers = {c.id: c for c in containers}

    def get(self, cid):
        return self._containers[cid]


class FakeDockerClient:
    def __init__(self, net, containers):
        self.networks = FakeNetworksAPI([net])
        self.containers = FakeContainersAPI(containers)
        self.closed = False

    def close(self):
        self.closed = True


def make_wazuh_payload(command, mac, rule_id="100530", service_ip="172.28.0.30", test_id="unit-test-1"):
    return json.dumps({
        "version": 1,
        "origin": {"name": "node01", "module": "wazuh-execd"},
        "command": command,
        "parameters": {
            "extra_args": [],
            "alert": {
                "rule": {"id": rule_id, "level": 12},
                "data": {
                    "test_id": test_id,
                    "event_type": "arp",
                    "arp": {"src_mac": mac, "src_ip": service_ip},
                },
            },
            "program": "active-response/bin/arp-isolate.py",
        },
    })


class TestArpIsolate(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.mod = load_ar_module()
        self.mod.LOG_FILE = os.path.join(self.tmpdir.name, "arp-ids-response.json")
        self.mod.STATE_FILE = os.path.join(self.tmpdir.name, "arp-isolate-state.json")
        self.mod.CONFIG_DIRS = [self.tmpdir.name]
        with open(os.path.join(self.tmpdir.name, "mode.txt"), "w", encoding="utf-8") as f:
            f.write("ENFORCE\n")

        self.net = FakeNetwork(
            net_id="net-suri-01",
            name="arp-ids-suricata-wazuh-lab_suricata-net",
            containers_map={
                "cid-victim": {
                    "Name": "arp-ids-victim",
                    "IPv4Address": "172.28.0.10/24",
                    "MacAddress": "02:42:ac:1c:00:0a",
                },
                "cid-attacker": {
                    "Name": "arp-ids-attacker",
                    "IPv4Address": "172.28.0.20/24",
                    "MacAddress": "02:42:ac:1c:00:14",
                },
                "cid-unlabeled": {
                    "Name": "arp-ids-helper",
                    "IPv4Address": "172.28.0.50/24",
                    "MacAddress": "02:42:ac:1c:00:32",
                },
            },
        )
        self.docker = FakeDockerClient(
            self.net,
            [
                FakeContainer("cid-victim", "arp-ids-victim", labels={}),
                FakeContainer("cid-attacker", "arp-ids-attacker", labels={"arp-ids.isolatable": "true"}),
                FakeContainer("cid-unlabeled", "arp-ids-helper", labels={}),
            ],
        )

    def tearDown(self):
        self.tmpdir.cleanup()

    def _read_logs(self):
        if not os.path.isfile(self.mod.LOG_FILE):
            return []
        with open(self.mod.LOG_FILE, "r", encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]

    def test_unknown_mac_aborts(self):
        payload = make_wazuh_payload("add", "aa:bb:cc:dd:ee:ff")
        stdin = io.StringIO(json.dumps({"command": "continue"}) + "\n")
        stdout = io.StringIO()
        res = self.mod.handle_wazuh_protocol(payload, stdin_stream=stdin, stdout_stream=stdout, docker_client=self.docker)
        self.assertEqual(res["action"], "aborted_no_target")
        self.assertEqual(self.net.disconnected, [])
        logs = self._read_logs()
        self.assertEqual(logs[-1]["action"], "aborted_no_target")
        self.assertFalse(logs[-1]["success"])

    def test_protected_asset_rejected(self):
        payload = make_wazuh_payload("add", "02:42:ac:1c:00:0a")
        stdin = io.StringIO(json.dumps({"command": "continue"}) + "\n")
        stdout = io.StringIO()
        res = self.mod.handle_wazuh_protocol(payload, stdin_stream=stdin, stdout_stream=stdout, docker_client=self.docker)
        self.assertEqual(res["action"], "rejected_protected")
        self.assertEqual(self.net.disconnected, [])
        logs = self._read_logs()
        self.assertEqual(logs[-1]["action"], "rejected_protected")
        self.assertFalse(logs[-1]["success"])

    def test_unlabeled_container_rejected(self):
        payload = make_wazuh_payload("add", "02:42:ac:1c:00:32")
        stdin = io.StringIO(json.dumps({"command": "continue"}) + "\n")
        stdout = io.StringIO()
        res = self.mod.handle_wazuh_protocol(payload, stdin_stream=stdin, stdout_stream=stdout, docker_client=self.docker)
        self.assertEqual(res["action"], "rejected_protected")
        self.assertEqual(self.net.disconnected, [])

    def test_check_keys_abort_skips_disconnect(self):
        payload = make_wazuh_payload("add", "02:42:ac:1c:00:14")
        stdin = io.StringIO(json.dumps({"command": "abort"}) + "\n")
        stdout = io.StringIO()
        res = self.mod.handle_wazuh_protocol(payload, stdin_stream=stdin, stdout_stream=stdout, docker_client=self.docker)
        self.assertEqual(res["error"], 0)
        self.assertEqual(self.net.disconnected, [])
        chk = json.loads(stdout.getvalue().strip())
        self.assertEqual(chk["command"], "check_keys")
        self.assertEqual(chk["parameters"]["keys"], ["02:42:ac:1c:00:14"])

    def test_attacker_disconnect_and_delete_reconnects_original_ip_mac(self):
        add_payload = make_wazuh_payload("add", "02:42:ac:1c:00:14")
        stdin_add = io.StringIO(json.dumps({"command": "continue"}) + "\n")
        stdout_add = io.StringIO()
        res_add = self.mod.handle_wazuh_protocol(add_payload, stdin_stream=stdin_add, stdout_stream=stdout_add, docker_client=self.docker)
        self.assertEqual(res_add["error"], 0)
        self.assertEqual(res_add["action"], "isolate")
        self.assertEqual(res_add["target"], "arp-ids-attacker")
        self.assertEqual(self.net.disconnected, [("arp-ids-attacker", True)])

        # Verifikasi check_keys terkirim ke stdout
        chk = json.loads(stdout_add.getvalue().strip())
        self.assertEqual(chk["command"], "check_keys")
        self.assertEqual(chk["parameters"]["keys"], ["02:42:ac:1c:00:14"])

        # Verifikasi state tersimpan
        state = self.mod.load_state()
        self.assertIn("02:42:ac:1c:00:14", state)
        self.assertEqual(state["02:42:ac:1c:00:14"]["ipv4_address"], "172.28.0.20")
        self.assertEqual(state["02:42:ac:1c:00:14"]["mac_address"], "02:42:ac:1c:00:14")

        # Command delete -> reconnect dengan IP & MAC asli
        del_payload = make_wazuh_payload("delete", "02:42:ac:1c:00:14")
        res_del = self.mod.handle_wazuh_protocol(del_payload, docker_client=self.docker)
        self.assertEqual(res_del["error"], 0)
        self.assertEqual(res_del["action"], "restore")
        self.assertEqual(len(self.net.connected), 1)
        self.assertEqual(self.net.connected[0], {
            "container": "arp-ids-attacker",
            "ipv4_address": "172.28.0.20",
            "mac_address": "02:42:ac:1c:00:14",
        })
        self.assertEqual(self.mod.load_state(), {})


if __name__ == "__main__":
    unittest.main(verbosity=2)
