#!/usr/bin/env python3
"""
Wazuh Logtest Runner
Executes wazuh-logtest against a JSON log line and extracts rule evaluation results.
"""

import json
import os
import re
import subprocess
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOCAL_RULES = os.path.join(PROJECT_ROOT, "wazuh-docker", "single-node", "config", "wazuh_cluster", "local_rules.xml")
AUTH_LIST = os.path.join(PROJECT_ROOT, "config", "lists", "authorized-mac")


def test_log(log_line, rules_path=None, list_path=None):
    rules = rules_path or LOCAL_RULES
    lists = list_path or AUTH_LIST

    # Check if wazuh manager container is running
    container_name = None
    for cand in ["single-node-wazuh.manager-1", "wazuh.manager"]:
        chk = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", cand], capture_output=True, text=True)
        if chk.returncode == 0 and chk.stdout.strip() == "true":
            container_name = cand
            break

    if container_name:
        cmd = ["docker", "exec", "-i", container_name, "/var/ossec/bin/wazuh-logtest"]
        proc = subprocess.run(cmd, input=log_line.strip() + "\n", capture_output=True, text=True)
        output = proc.stdout + "\n" + proc.stderr
    else:
        # Fallback to run container
        rules_abs = os.path.abspath(rules).replace("\\", "/")
        lists_abs = os.path.abspath(lists).replace("\\", "/")
        setup_cmd = (
            "sed -i '/<list>etc\\/lists\\/audit-keys<\\/list>/i <list>etc/lists/authorized-mac</list>' /var/ossec/etc/ossec.conf && "
            "cp /tmp/local_rules.xml /var/ossec/etc/rules/local_rules.xml && "
            "cp /tmp/authorized-mac /var/ossec/etc/lists/authorized-mac && "
            "cp /var/ossec/data_tmp/exclusion/var/ossec/etc/internal_options.conf /var/ossec/etc/internal_options.conf && "
            "cd /var/ossec && ./bin/wazuh-logtest"
        )
        cmd = [
            "docker", "run", "--rm", "-i",
            "-v", f"{rules_abs}:/tmp/local_rules.xml:ro",
            "-v", f"{lists_abs}:/tmp/authorized-mac:ro",
            "--entrypoint", "bash",
            "wazuh/wazuh-manager:4.14.9",
            "-c", setup_cmd
        ]
        proc = subprocess.run(cmd, input=log_line.strip() + "\n", capture_output=True, text=True)
        output = proc.stdout + "\n" + proc.stderr

    rule_id_match = re.search(r"id:\s*'(\d+)'", output)
    rule_level_match = re.search(r"level:\s*'(\d+)'", output)
    desc_match = re.search(r"description:\s*'([^']+)'", output)
    alert_gen = "**Alert to be generated." in output

    rule_id = rule_id_match.group(1) if rule_id_match else None
    rule_level = int(rule_level_match.group(1)) if rule_level_match else None
    desc = desc_match.group(1) if desc_match else None

    result = {
        "rule_id": rule_id,
        "rule_level": rule_level,
        "description": desc,
        "alert_generated": alert_gen,
        "raw_output": output
    }
    return result


def main():
    log_line = None
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        log_line = sys.argv[1]
    else:
        log_line = sys.stdin.read().strip()

    if not log_line:
        print("Usage: run_wazuh_logtest.py '<json_log_line>' or via stdin")
        sys.exit(1)

    rules_path = sys.argv[2] if len(sys.argv) > 2 else None
    list_path = sys.argv[3] if len(sys.argv) > 3 else None

    result = test_log(log_line, rules_path, list_path)
    if "--raw" in sys.argv:
        print(result["raw_output"])
    else:
        print(result["raw_output"])
        print(json.dumps(result, indent=2))

    if result["rule_id"] == "100502":
        sys.exit(0)
    elif result["rule_id"] == "100501":
        sys.exit(0)
    else:
        sys.exit(2)


if __name__ == "__main__":
    main()
