#!/bin/sh

set -eu
umask 022

interface="${ARP_MONITOR_INTERFACE:-eth0}"
service_ip="${ARP_MONITOR_SERVICE_IP:-172.28.0.30}"
trusted_mac="${ARP_MONITOR_TRUSTED_MAC:-02:42:ac:1c:00:1e}"
test_id="${ARP_MONITOR_TEST_ID:-baseline}"
output="${ARP_MONITOR_OUTPUT:-/var/log/arp-ids-victim/victim-arp.json}"
interval="${ARP_MONITOR_INTERVAL:-0.5}"
registry="${ARP_MONITOR_REGISTRY:-/var/lib/arp-ids/asset-registry.json}"
scenario_file="${ARP_MONITOR_SCENARIO_FILE:-/var/lib/arp-ids/scenario.json}"

previous_mac=""
previous_state=""

read_scenario_test_id() {
    if [ -f "$scenario_file" ]; then
        val="$(sed -n 's/.*"test_id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$scenario_file" 2>/dev/null | head -n 1)"
        if [ -n "$val" ]; then
            printf '%s' "$val"
            return
        fi
    fi
    printf '%s' "$test_id"
}

json_event() {
    old_mac="$1"
    event_type="$2"
    observed="$3"
    neighbor_state="$4"
    change_type="$5"
    suspicious="$6"
    current_test_id="$(read_scenario_test_id)"
    timestamp="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    observed_lower="$(printf '%s' "$observed" | tr '[:upper:]' '[:lower:]')"
    observed_clean="$(printf '%s' "$observed_lower" | tr -d ':')"
    auth_key="${service_ip}_${observed_clean}"
    if [ "$observed_lower" = "unknown" ]; then
        printf '{"timestamp":"%s","test_id":"%s","event_type":"%s","interface":"%s","service_ip":"%s","previous_mac":"%s","observed_mac":"%s","neighbor_state":"%s","source":"victim-arp-monitor","change_type":"%s","trusted_mac":"%s","suspicious":%s,"auth_key":"%s"}\n' \
            "$timestamp" "$current_test_id" "$event_type" "$interface" "$service_ip" "$old_mac" \
            "$observed" "$neighbor_state" "$change_type" "$trusted_mac" "$suspicious" "$auth_key" >> "$output"
    else
        printf '{"timestamp":"%s","test_id":"%s","event_type":"%s","interface":"%s","service_ip":"%s","previous_mac":"%s","observed_mac":"%s","neighbor_state":"%s","source":"victim-arp-monitor","change_type":"%s","trusted_mac":"%s","suspicious":%s,"auth_key":"%s","arp":{"src_mac":"%s","src_ip":"%s"}}\n' \
            "$timestamp" "$current_test_id" "$event_type" "$interface" "$service_ip" "$old_mac" \
            "$observed" "$neighbor_state" "$change_type" "$trusted_mac" "$suspicious" "$auth_key" \
            "$observed_lower" "$service_ip" >> "$output"
    fi
}

while :; do
    configured_mac="$(awk -F'"trusted_mac": "' 'NF>1 {print $2; exit}' "$registry" 2>/dev/null | cut -d'"' -f1)"
    [ -n "$configured_mac" ] && trusted_mac="$configured_mac"
    line="$(ip neigh show "$service_ip" dev "$interface" 2>/dev/null || true)"
    observed_mac="$(printf '%s\n' "$line" | awk '{
        for (i = 1; i <= NF; i++) if ($i == "lladdr") { print $(i + 1); exit }
    }')"
    state="$(printf '%s\n' "$line" | awk '{
        for (i = 1; i <= NF; i++)
            if ($i ~ /^(REACHABLE|STALE|DELAY|PROBE|FAILED|INCOMPLETE|PERMANENT|NOARP|NONE)$/) {
                print $i; exit
            }
    }')"

    if [ -z "$observed_mac" ]; then
        observed_mac="unknown"
    fi
    if [ -z "$state" ]; then
        state="UNKNOWN"
    fi

    if [ -z "$previous_mac" ]; then
        json_event "unknown" "neighbor_observation" "$observed_mac" "$state" "baseline" false
        previous_mac="$observed_mac"
        previous_state="$state"
    elif [ "$observed_mac" != "$previous_mac" ]; then
        change_type="change"
        event_type="neighbor_change"
        suspicious=false
        if [ "$observed_mac" != "$trusted_mac" ] && [ "$observed_mac" != "unknown" ]; then
            suspicious=true
            event_type="untrusted_arp_mapping"
            change_type="suspicious_change"
        elif [ "$observed_mac" = "$trusted_mac" ]; then
            change_type="recovery_or_trusted_change"
        fi
        old_mac="$previous_mac"
        previous_mac="$observed_mac"
        previous_state="$state"
        json_event "$old_mac" "$event_type" "$observed_mac" "$state" "$change_type" "$suspicious"
    fi
    sleep "$interval"
done
