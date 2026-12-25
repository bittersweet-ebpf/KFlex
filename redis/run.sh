#!/usr/bin/env bash
# Start/stop single-core Redis with TLS 1.2 + kernel TLS (kTLS).
# Usage: ./run.sh start|stop|status
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
CONFIG="${ROOT}/config.yaml"
PID_FILE="/tmp/kflex_redis_ktls.pid"
LOG_FILE="/tmp/kflex_redis_ktls.log"
PORT=6379
OPENSSL_CONF_FILE="${SCRIPT_DIR}/openssl-ktls.cnf"
REDIS_CONF="${SCRIPT_DIR}/redis.conf"
TLS_DIR="${SCRIPT_DIR}/tls"

die() {
  printf 'redis/run.sh: %s\n' "$*" >&2
  exit 1
}

need_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    exec sudo "$0" "$@"
  fi
}

read_config() {
  python3 - "${CONFIG}" "$1" <<'PY'
import sys, yaml
cfg = yaml.safe_load(open(sys.argv[1])) or {}
val = cfg.get(sys.argv[2])
if val is None or str(val).strip() == "":
    sys.exit(1)
print(val)
PY
}

SERVER_IP="$(read_config server_ip)" || die "config.yaml missing server_ip"
ACTION="${1:-}"

pick_cpu() {
  python3 - <<'PY'
import os
cpus = sorted(os.sched_getaffinity(0))
print(cpus[2] if len(cpus) > 2 else cpus[0])
PY
}

is_running() {
  local pid
  [[ -f "${PID_FILE}" ]] || return 1
  pid="$(cat "${PID_FILE}")"
  [[ -n "${pid}" && -d "/proc/${pid}" ]]
}

ensure_certs() {
  mkdir -p "${TLS_DIR}"
  if [[ -f "${TLS_DIR}/redis.crt" && -f "${TLS_DIR}/redis.key" && -f "${TLS_DIR}/ca.crt" ]]; then
    return
  fi
  echo "[redis-ktls] generating TLS certificates in ${TLS_DIR}"
  openssl req -x509 -newkey rsa:2048 -keyout "${TLS_DIR}/ca.key" -out "${TLS_DIR}/ca.crt" \
    -days 3650 -nodes -subj "/CN=kflex-redis-ca" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -keyout "${TLS_DIR}/redis.key" -out "${TLS_DIR}/redis.csr" \
    -nodes -subj "/CN=${SERVER_IP}" >/dev/null 2>&1
  cat > "${TLS_DIR}/san.cnf" <<EOF
subjectAltName = IP:${SERVER_IP},IP:127.0.0.1,DNS:localhost
EOF
  openssl x509 -req -in "${TLS_DIR}/redis.csr" -CA "${TLS_DIR}/ca.crt" -CAkey "${TLS_DIR}/ca.key" \
    -CAcreateserial -out "${TLS_DIR}/redis.crt" -days 3650 -extfile "${TLS_DIR}/san.cnf" >/dev/null 2>&1
  rm -f "${TLS_DIR}/redis.csr" "${TLS_DIR}/san.cnf"
  chmod 600 "${TLS_DIR}/ca.key" "${TLS_DIR}/redis.key"
}

ensure_ktls() {
  if [[ ! -d /sys/module/tls ]]; then
    modprobe tls || die "failed to load kernel module tls"
  fi
  grep -qw tls /proc/sys/net/ipv4/tcp_available_ulp || die "tcp ULP tls unavailable"
}

stop_plain_redis() {
  if [[ -x "${SCRIPT_DIR}/../run_redis.sh" ]]; then
    "${SCRIPT_DIR}/../run_redis.sh" stop >/dev/null 2>&1 || true
  fi
}

redis_cli() {
  OPENSSL_CONF="${OPENSSL_CONF_FILE}" redis-cli --tls --insecure \
    -h "${SERVER_IP}" -p "${PORT}" --tls-ciphers AES128-GCM-SHA256 "$@"
}

cmd_start() {
  need_root "$@"
  command -v redis-server >/dev/null 2>&1 || die "redis-server missing; run sudo ./scripts/setup.sh"
  command -v openssl >/dev/null 2>&1 || die "openssl missing"
  if is_running; then
    echo "[redis-ktls] already running (pid=$(cat "${PID_FILE}"))"
    return
  fi
  stop_plain_redis
  ensure_ktls
  ensure_certs
  cpu="$(pick_cpu)"
  echo "[redis-ktls] starting Redis TLS 1.2 + kTLS on ${SERVER_IP}:${PORT} cpu=${cpu}"
  (
    cd "${SCRIPT_DIR}"
    export OPENSSL_CONF="${OPENSSL_CONF_FILE}"
    taskset -c "${cpu}" redis-server "${REDIS_CONF}" \
      --bind "${SERVER_IP}" \
      --pidfile "${PID_FILE}" \
      --logfile "${LOG_FILE}"
  )
  sleep 0.3
  is_running || die "redis-server failed to start; see ${LOG_FILE}"
  redis_cli ping | grep -q PONG
  echo "[redis-ktls] running (pid=$(cat "${PID_FILE}"), ${SERVER_IP}:${PORT}, cpu=${cpu})"
}

cmd_stop() {
  need_root "$@"
  if is_running; then
    echo "[redis-ktls] stopping pid=$(cat "${PID_FILE}")"
    redis_cli shutdown nosave >/dev/null 2>&1 || \
      kill "$(cat "${PID_FILE}")" 2>/dev/null || true
    sleep 0.2
  fi
  rm -f "${PID_FILE}"
  echo "[redis-ktls] stopped."
}

cmd_status() {
  if is_running; then
    echo "[redis-ktls] running (pid=$(cat "${PID_FILE}"))"
    redis_cli ping
  else
    echo "[redis-ktls] stopped"
    return 1
  fi
}

case "${ACTION}" in
  start) cmd_start "$@" ;;
  stop) cmd_stop "$@" ;;
  status) cmd_status ;;
  *) die "usage: $0 start|stop|status" ;;
esac
