#!/usr/bin/env python3
"""
Simple CDB (Constant DataBase) generator in pure Python.
Formats a Wazuh list file (key:value) into a .cdb file.
"""

import struct
import sys
import os

def cdb_hash(key_bytes: bytes) -> int:
    h = 5381
    for b in key_bytes:
        h = (((h << 5) + h) ^ b) & 0xFFFFFFFF
    return h

def compile_list_to_cdb(txt_path: str, cdb_path: str):
    entries = []
    if os.path.exists(txt_path):
        with open(txt_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(":", 1)
                key = parts[0].encode("utf-8")
                val = parts[1].encode("utf-8") if len(parts) > 1 else b""
                entries.append((key, val))

    # We will build records, then hash tables
    records_data = bytearray()
    # buckets 0..255: list of (hash, offset)
    buckets = [[] for _ in range(256)]

    # Header is 2048 bytes (256 * 8 bytes)
    header_len = 2048

    for key, val in entries:
        h = cdb_hash(key)
        offset = header_len + len(records_data)
        buckets[h & 255].append((h, offset))
        record = struct.pack("<II", len(key), len(val)) + key + val
        records_data.extend(record)

    header = bytearray()
    tables_data = bytearray()
    current_table_offset = header_len + len(records_data)

    for b in range(256):
        n = len(buckets[b])
        num_slots = 2 * n
        header.extend(struct.pack("<II", current_table_offset, num_slots))
        if num_slots == 0:
            continue

        # Linear probing table
        slot_table = [(0, 0)] * num_slots
        for h, offset in buckets[b]:
            slot = (h >> 8) % num_slots
            while slot_table[slot][1] != 0:
                slot = (slot + 1) % num_slots
            slot_table[slot] = (h, offset)

        for h, offset in slot_table:
            tables_data.extend(struct.pack("<II", h, offset))

        current_table_offset += num_slots * 8

    with open(cdb_path, "wb") as f:
        f.write(header)
        f.write(records_data)
        f.write(tables_data)

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: make_cdb.py <input.txt> <output.cdb>")
        sys.exit(1)
    compile_list_to_cdb(sys.argv[1], sys.argv[2])
    print(f"Compiled {sys.argv[1]} -> {sys.argv[2]}")
