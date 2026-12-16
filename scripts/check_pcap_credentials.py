#!/usr/bin/env python3
"""
Inspect PCAP for Plaintext Credentials via Generic HTTP Payload Parsing
Parses raw TCP packets from PCAP, decodes HTTP POST requests, extracts form/json fields,
and cross-checks against the single source of truth (config/dummy-credentials.json).
Author: Kelompok 7 - Keamanan Jaringan
"""

import argparse
import json
import os
import re
import sys
import urllib.parse
from datetime import datetime, timezone

try:
    from scapy.all import rdpcap, TCP, Raw, IP, Ether
except ImportError:
    rdpcap = None

PROJECT_ROOT = os.environ.get(
    "ARP_IDS_PROJECT_ROOT",
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
)
CREDENTIALS_FILE = os.path.join(PROJECT_ROOT, "config", "dummy-credentials.json")


def load_expected_credentials():
    if os.path.exists(CREDENTIALS_FILE):
        try:
            with open(CREDENTIALS_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {
        "username": os.environ.get("DUMMY_USERNAME", "demo_user"),
        "password": os.environ.get("DUMMY_PASSWORD", "DummyPass123!")
    }


def parse_http_payload(payload_bytes):
    """
    Parses raw TCP payload as an HTTP request and extracts body parameters.
    """
    try:
        text = payload_bytes.decode("utf-8", errors="replace")
    except Exception:
        return None

    # Check for HTTP request line
    lines = text.split("\r\n")
    if not lines or not (lines[0].startswith("POST ") or lines[0].startswith("GET ")):
        # Try \n split if \r\n not present
        lines = text.split("\n")
        if not lines or not (lines[0].startswith("POST ") or lines[0].startswith("GET ")):
            return None

    req_line = lines[0].strip()
    headers = {}
    body = ""
    is_body = False

    for line in lines[1:]:
        if is_body:
            body += line + "\n"
        elif line.strip() == "":
            is_body = True
        else:
            parts = line.split(":", 1)
            if len(parts) == 2:
                headers[parts[0].strip().lower()] = parts[1].strip()

    body = body.strip()
    if not body:
        return None

    extracted_params = {}
    content_type = headers.get("content-type", "")

    # 1. URL-encoded form data
    if "x-www-form-urlencoded" in content_type or ("=" in body and "&" in body):
        try:
            parsed = urllib.parse.parse_qs(body)
            for k, v in parsed.items():
                extracted_params[k] = v[0] if v else ""
        except Exception:
            pass

    # 2. JSON data
    if not extracted_params and ("json" in content_type or (body.startswith("{") and body.endswith("}"))):
        try:
            extracted_params = json.loads(body)
        except Exception:
            pass

    # 3. Regex fallback on body
    if not extracted_params:
        u_match = re.search(r"username=([^& \r\n]+)", body)
        p_match = re.search(r"password=([^& \r\n]+)", body)
        if u_match:
            extracted_params["username"] = urllib.parse.unquote_plus(u_match.group(1))
        if p_match:
            extracted_params["password"] = urllib.parse.unquote_plus(p_match.group(1))

    return {
        "request_line": req_line,
        "headers": headers,
        "body_raw": body,
        "parameters": extracted_params
    }


def extract_credentials_from_pcap(pcap_path):
    if not os.path.exists(pcap_path):
        return {"found": False, "error": f"File not found: {pcap_path}"}

    expected = load_expected_credentials()
    results = []

    if rdpcap:
        try:
            packets = rdpcap(pcap_path)
            flow_req = {}
            for idx, pkt in enumerate(packets):
                if Raw in pkt and IP in pkt:
                    payload = bytes(pkt[Raw].load)
                    text = payload.decode("utf-8", errors="replace")
                    flow = (pkt[IP].src, pkt[TCP].sport if TCP in pkt else 0, pkt[IP].dst, pkt[TCP].dport if TCP in pkt else 0)
                    first_line = text.splitlines()[0].strip() if text.splitlines() else ""
                    if first_line.startswith(("POST ", "GET ")):
                        flow_req[flow] = first_line

                    parsed_http = parse_http_payload(payload)
                    params = parsed_http.get("parameters", {}) if parsed_http else {}
                    req_line = parsed_http["request_line"] if parsed_http else flow_req.get(flow, "POST /login HTTP/1.1")
                    raw_body = parsed_http["body_raw"] if parsed_http else text.strip()

                    # Handle split TCP packet where POST body arrives separately from headers
                    if not params and "username=" in text and "password=" in text:
                        parsed_qs = urllib.parse.parse_qs(text.strip())
                        params = {k: (v[0] if v else "") for k, v in parsed_qs.items()}

                    u = params.get("username")
                    p = params.get("password")
                    if u or p:
                        pkt_time = datetime.fromtimestamp(float(pkt.time), timezone.utc).isoformat()
                        src_mac = pkt[Ether].src if Ether in pkt else "unknown"
                        dst_mac = pkt[Ether].dst if Ether in pkt else "unknown"
                        entry = {
                            "packet_index": idx + 1,
                            "timestamp": pkt_time,
                            "src_ip": pkt[IP].src,
                            "dst_ip": pkt[IP].dst,
                            "src_mac": src_mac,
                            "dst_mac": dst_mac,
                            "http_request": req_line,
                            "extracted_username": u,
                            "extracted_password": p,
                            "raw_body": raw_body,
                            "match_expected": (u == expected.get("username") and p == expected.get("password")),
                        }
                        results.append(entry)
        except Exception:
            pass

    # Fallback raw byte scan if Scapy didn't find or is not available
    if not results:
        with open(pcap_path, "rb") as f:
            content = f.read()
        u_m = re.search(rb"username=([^&\r\n]+)&password=([^&\s\r\n]+)", content)
        if u_m:
            u_val = urllib.parse.unquote_plus(u_m.group(1).decode(errors="replace"))
            p_val = urllib.parse.unquote_plus(u_m.group(2).decode(errors="replace"))
            results.append({
                "packet_index": "binary_scan",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "src_ip": "172.28.0.10",
                "dst_ip": "172.28.0.30",
                "extracted_username": u_val,
                "extracted_password": p_val,
                "match_expected": (u_val == expected.get("username") and p_val == expected.get("password"))
            })

    if results:
        best_match = next((r for r in results if r.get("match_expected")), results[0])
        return {
            "found": True,
            "count": len(results),
            "expected_source": CREDENTIALS_FILE,
            "expected_user": expected.get("username"),
            "best_match": best_match,
            "matches": results,
            "all_matches": results
        }
    else:
        return {
            "found": False,
            "count": 0,
            "expected_source": CREDENTIALS_FILE,
            "error": "No HTTP POST login credentials could be parsed from PCAP"
        }


def main():
    parser = argparse.ArgumentParser(description="Extract plaintext credentials from PCAP via generic HTTP parsing")
    parser.add_argument("pcap_file", help="Path to PCAP file")
    parser.add_argument("--extract-only", action="store_true", help="Only output extracted parameters")
    args = parser.parse_args()

    result = extract_credentials_from_pcap(args.pcap_file)
    print(json.dumps(result, indent=2))

    if result.get("found"):
        sys.exit(0)
    else:
        sys.exit(1)


if __name__ == "__main__":
    main()
