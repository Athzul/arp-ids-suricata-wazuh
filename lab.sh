#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

WAZUH_DIR="$SCRIPT_DIR/wazuh-docker/single-node"
WAZUH_ENV="$WAZUH_DIR/.env"
SIEM_NET="arpids-siem"

die() {
  echo "[ERROR] $*" >&2
  exit 1
}

ensure_docker() {
  command -v docker >/dev/null 2>&1 || die "Docker belum terpasang."
  docker info >/dev/null 2>&1 || die "Docker daemon tidak dapat diakses. Pastikan Docker berjalan dan user tergabung di grup 'docker'."
}

ensure_python() {
  PY_BIN="python3"
  if [ -x "$SCRIPT_DIR/.venv/bin/python" ]; then
    PY_BIN="$SCRIPT_DIR/.venv/bin/python"
  fi
  if ! "$PY_BIN" -c "import flask, docker, scapy, requests" >/dev/null 2>&1; then
    echo "[*] Menyiapkan virtual environment Python (.venv)..."
    python3 -m venv "$SCRIPT_DIR/.venv"
    PY_BIN="$SCRIPT_DIR/.venv/bin/python"
    "$PY_BIN" -m pip install -q --upgrade pip
    "$PY_BIN" -m pip install -q flask docker scapy requests
  fi
}

ensure_dirs() {
  mkdir -p \
    "$SCRIPT_DIR/logs/suricata" \
    "$SCRIPT_DIR/logs/victim" \
    "$SCRIPT_DIR/logs/response" \
    "$SCRIPT_DIR/evidence"
  touch \
    "$SCRIPT_DIR/logs/suricata/eve.json" \
    "$SCRIPT_DIR/logs/victim/victim-arp.json" \
    "$SCRIPT_DIR/logs/victim/victim-app.json" \
    "$SCRIPT_DIR/logs/response/arp-ids-response.json"
  chmod 644 \
    "$SCRIPT_DIR/logs/suricata/eve.json" \
    "$SCRIPT_DIR/logs/victim/victim-arp.json" \
    "$SCRIPT_DIR/logs/victim/victim-app.json" \
    "$SCRIPT_DIR/logs/response/arp-ids-response.json" 2>/dev/null || true
}

ensure_wazuh_env() {
  if [ ! -f "$WAZUH_ENV" ]; then
    echo "[*] Membuat $WAZUH_ENV dengan kredensial acak lokal..."
    umask 077
    python3 - "$WAZUH_ENV" <<'PY'
import secrets, string, sys
def gen_pw():
    alphabet = string.ascii_letters + string.digits + "+?.*@#"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(20))
        if (any(c.islower() for c in pw) and any(c.isupper() for c in pw)
                and any(c.isdigit() for c in pw) and any(c in "+?.*@#" for c in pw)):
            return pw
with open(sys.argv[1], "w", encoding="utf-8", newline="\n") as f:
    f.write(f"WAZUH_INDEXER_PASSWORD={gen_pw()}\n")
    f.write(f"WAZUH_DASHBOARD_PASSWORD={gen_pw()}\n")
    f.write(f"WAZUH_API_PASSWORD={gen_pw()}\n")
PY
  fi
}

ensure_network() {
  if ! docker network inspect "$SIEM_NET" >/dev/null 2>&1; then
    docker network create "$SIEM_NET" >/dev/null
  fi
}

cmd_up() {
  ensure_docker
  ensure_python
  ensure_dirs
  ensure_wazuh_env
  ensure_network

  echo "[*] Menyalakan stack Wazuh Single-Node..."
  (cd "$WAZUH_DIR" && docker compose up -d --remove-orphans)

  echo "[*] Menyalakan container lab ARP-IDS..."
  docker compose up -d --build --remove-orphans

  if [ -f "$SCRIPT_DIR/scripts/wazuh_bootstrap.py" ]; then
    echo "[*] Menjalankan bootstrap Wazuh (sinkronisasi CDB & Active Response)..."
    "$PY_BIN" "$SCRIPT_DIR/scripts/wazuh_bootstrap.py"
  fi

  if [ -f "$SCRIPT_DIR/wazuh/dashboards/import_dashboard.py" ]; then
    echo "[*] Mengimpor dashboard Wazuh ARP-IDS..."
    "$PY_BIN" "$SCRIPT_DIR/wazuh/dashboards/import_dashboard.py" || echo "[WARN] Impor dashboard belum siap; dapat diulang dengan: $PY_BIN wazuh/dashboards/import_dashboard.py"
  fi

  echo "[OK] Lab ARP-IDS dan Wazuh siap."
  echo "     Panel Kontrol   : jalankan './lab.sh ui' -> http://127.0.0.1:5000"
  echo "     Wazuh Dashboard : https://localhost:5601"
}

cmd_down() {
  ensure_docker
  local flags=()
  if [ "${1:-}" = "-v" ] || [ "${1:-}" = "--volumes" ]; then
    flags+=("-v")
  fi
  echo "[*] Menghentikan container lab..."
  docker compose down "${flags[@]}"
  echo "[*] Menghentikan stack Wazuh..."
  (cd "$WAZUH_DIR" && docker compose down "${flags[@]}")
  echo "[OK] Seluruh container dihentikan."
}

cmd_status() {
  ensure_docker
  docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Networks}}' \
    --filter 'name=arp-ids-' --filter 'name=single-node-wazuh'
}

cmd_reset() {
  ensure_docker
  ensure_python
  ensure_dirs
  exec "$PY_BIN" "$SCRIPT_DIR/scripts/scenario_runner.py" reset
}

cmd_run() {
  ensure_docker
  ensure_python
  ensure_dirs
  local target="${1:-}"
  case "$target" in
    a|n1|i1|i2|i3|p1|all)
      shift
      exec "$PY_BIN" "$SCRIPT_DIR/scripts/scenario_runner.py" "$target" "$@"
      ;;
    *)
      die "Gunakan: ./lab.sh run <a|n1|i1|i2|i3|p1|all>"
      ;;
  esac
}

cmd_ui() {
  ensure_docker
  ensure_python
  ensure_dirs
  echo "[*] Menjalankan Panel Kontrol di http://127.0.0.1:5000 (Ctrl+C untuk berhenti)..."
  exec "$PY_BIN" "$SCRIPT_DIR/gui/app.py"
}

cmd_bersih() {
  ensure_docker
  ensure_python
  ensure_dirs
  exec "$PY_BIN" "$SCRIPT_DIR/scripts/lab_cleanup.py" "$@"
}

usage() {
  cat <<EOF
Penggunaan: ./lab.sh <perintah>

Perintah:
  up                             Menyalakan Wazuh & container lab, bootstrap agent & dashboard
  down [-v]                      Menghentikan container lab & Wazuh (-v menghapus volume)
  status                         Menampilkan status container lab & Wazuh
  reset                          Mengembalikan kondisi lab ke baseline bersih
  run <a|n1|i1|i2|i3|p1|all>     Menjalankan skenario pengujian
  bersih [--sedang|--total] [--dry-run]
                                 Mengarsipkan evidence/, menghapus wazuh-alerts-*, dan reset_state
  ui                             Menjalankan Panel Kontrol web di http://127.0.0.1:5000
EOF
}

case "${1:-}" in
  up)     shift; cmd_up "$@" ;;
  down)   shift; cmd_down "$@" ;;
  status) shift; cmd_status "$@" ;;
  reset)  shift; cmd_reset "$@" ;;
  run)    shift; cmd_run "$@" ;;
  bersih) shift; cmd_bersih "$@" ;;
  ui)     shift; cmd_ui "$@" ;;
  *)      usage; exit 1 ;;
esac
