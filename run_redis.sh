#!/usr/bin/env bash
# Start/stop a single-core Vanilla Redis for memtier_benchmark.
# Usage: ./run_redis.sh start|stop|status
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CONFIG="${ROOT}/config.yaml"
PID_FILE="/tmp/kflex_redis.pid"
LOG_FILE="/tmp/kflex_redis.log"
PORT=6379

die() {
  printf 'run_redis: %s\n' "$*" >&2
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
  [[ -f "${PID_FILE}" ]] && kill -0 "$(cat "${PID_FILE}")" 2>/dev/null
}

cmd_start() {
  need_root "$@"
  command -v redis-server >/dev/null 2>&1 || die "redis-server missing; run sudo ./scripts/setup.sh"
  if is_running; then
    echo "[redis] already running (pid=$(cat "${PID_FILE}"))"
    return
  fi
  cpu="$(pick_cpu)"
  echo "[redis] Starting redis-server on ${SERVER_IP}:${PORT} cpu=${cpu}"
  taskset -c "${cpu}" redis-server \
    --bind "${SERVER_IP}" \
    --port "${PORT}" \
    --protected-mode no \
    --daemonize yes \
    --pidfile "${PID_FILE}" \
    --logfile "${LOG_FILE}" \
    --save "" \
    --appendonly no \
    --tcp-backlog 4096
  sleep 0.2
  is_running || die "redis-server failed to start; see ${LOG_FILE}"
  redis-cli -h "${SERVER_IP}" -p "${PORT}" ping | grep -q PONG
  echo "[redis] running (pid=$(cat "${PID_FILE}"), ${SERVER_IP}:${PORT}, cpu=${cpu})"
}

cmd_stop() {
  need_root "$@"
  if is_running; then
    echo "[redis] Stopping pid=$(cat "${PID_FILE}")"
    redis-cli -h "${SERVER_IP}" -p "${PORT}" shutdown nosave >/dev/null 2>&1 || \
      kill "$(cat "${PID_FILE}")" 2>/dev/null || true
    sleep 0.2
  fi
  rm -f "${PID_FILE}"
  echo "[redis] Stopped."
}

cmd_status() {
  if is_running; then
    echo "[redis] running (pid=$(cat "${PID_FILE}"))"
    redis-cli -h "${SERVER_IP}" -p "${PORT}" ping
  else
    echo "[redis] stopped"
    return 1
  fi
}

case "${ACTION}" in
  start) cmd_start "$@" ;;
  stop) cmd_stop "$@" ;;
  status) cmd_status ;;
  *) die "usage: $0 start|stop|status" ;;
esac
