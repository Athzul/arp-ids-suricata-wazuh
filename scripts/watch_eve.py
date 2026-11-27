#!/usr/bin/env python3
"""
CLI Real-Time Tail Viewer for Suricata eve.json
Formats and displays ARP and flow events with clear timestamp, event_type, src/dst IP and MAC.
Author: Kelompok 7 - Keamanan Jaringan
"""

import argparse
import json
import os
import sys
import time

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EVE_PATH = os.path.join(PROJECT_ROOT, "logs", "eve.json")


def format_event(event):
    ts = event.get("timestamp", "")
    event_type = event.get("event_type", "unknown")

    if event_type == "arp":
        arp = event.get("arp", {})
        opcode = arp.get("opcode", "unknown")
        src_mac = arp.get("src_mac", "-")
        src_ip = arp.get("src_ip", "-")
        dest_mac = arp.get("dest_mac", "-")
        dest_ip = arp.get("dest_ip", "-")
        return f"[{ts}] [ARP/{opcode.upper():<7}] {src_ip:<12} ({src_mac}) --> {dest_ip:<12} ({dest_mac})"
    elif event_type == "alert":
        alert = event.get("alert", {})
        sig = alert.get("signature", "unknown alert")
        gid = alert.get("gid", "-")
        sid = alert.get("signature_id", "-")
        src = f"{event.get('src_ip', '-')}:{event.get('src_port', '-')}"
        dst = f"{event.get('dest_ip', '-')}:{event.get('dest_port', '-')}"
        return f"[{ts}] [ALERT {gid}:{sid}] {src} --> {dst} | {sig}"
    else:
        src = f"{event.get('src_ip', '-')}:{event.get('src_port', '-')}"
        dst = f"{event.get('dest_ip', '-')}:{event.get('dest_port', '-')}"
        return f"[{ts}] [{event_type.upper():<11}] {src} --> {dst}"


def follow(file_path, num_tail=15, once=False):
    if not os.path.exists(file_path):
        print(f"[WARN] File not found yet: {file_path}. Waiting...")
        while not os.path.exists(file_path):
            time.sleep(1)

    with open(file_path, "r", encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
        print(f"=== Displaying last {min(len(lines), num_tail)} events from {file_path} ===")
        for line in lines[-num_tail:]:
            line = line.strip()
            if line:
                try:
                    ev = json.loads(line)
                    print(format_event(ev))
                except Exception:
                    print(line)

        if once:
            return

        print("\n=== Watching for new events (Ctrl+C to exit) ===")
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            line = line.strip()
            if line:
                try:
                    ev = json.loads(line)
                    print(format_event(ev))
                except Exception:
                    print(line)


def main():
    parser = argparse.ArgumentParser(description="Watch Suricata eve.json in real time")
    parser.add_argument("--file", default=EVE_PATH, help="Path to eve.json")
    parser.add_argument("-n", "--lines", type=int, default=15, help="Number of initial tail lines")
    parser.add_argument("--once", action="store_true", help="Print tail events once and exit without following")
    args = parser.parse_args()

    try:
        follow(args.file, num_tail=args.lines, once=args.once)
    except KeyboardInterrupt:
        print("\n[INFO] Stopped watching eve.json.")


if __name__ == "__main__":
    main()
