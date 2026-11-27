#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "======================================================================"
echo "  ARP IDS Suricata & Wazuh Lab — Linux Host Launcher"
echo "======================================================================"

if ! command -v docker >/dev/null 2>&1; then
  echo "[ERROR] Docker belum terpasang. Install Docker Engine & docker compose plugin terlebih dahulu."
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo "[ERROR] Docker daemon belum berjalan atau user belum masuk grup 'docker'."
  echo "        Jalankan: sudo systemctl start docker"
  echo "        Atau tambahkan user ke grup docker: sudo usermod -aG docker \$USER && newgrp docker"
  exit 1
fi

# Pilih python3 (atau venv lokal jika ada)
PY_BIN="python3"
if [ -x "$SCRIPT_DIR/.venv/bin/python" ]; then
  PY_BIN="$SCRIPT_DIR/.venv/bin/python"
fi

if ! "$PY_BIN" -c "import flask, docker, scapy" >/dev/null 2>&1; then
  echo "[*] Menyiapkan virtual environment Python (.venv) dan memasang flask, docker, scapy..."
  python3 -m venv "$SCRIPT_DIR/.venv"
  PY_BIN="$SCRIPT_DIR/.venv/bin/python"
  "$PY_BIN" -m pip install --upgrade pip
  "$PY_BIN" -m pip install flask docker scapy
fi

echo "[*] Menjalankan launcher (Wazuh + Lab + UI 1 :5000 + UI 2 :5001)..."
exec "$PY_BIN" "$SCRIPT_DIR/launcher.py"
