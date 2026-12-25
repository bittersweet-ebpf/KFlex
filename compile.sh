#!/usr/bin/env bash
# Build the Redis TCP GET-cache eBPF baseline.
# Usage (from project/kflex):
#   ./compile.sh
#   ./compile.sh clean
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
target="${1:-all}"

if [[ "${target}" == "clean" ]]; then
  make -C "${SCRIPT_DIR}/ebpf" clean
  exit 0
fi

if ! pkg-config --exists libbpf; then
  echo "[compile] Missing libbpf. Run sudo ../../scripts/setup.sh first." >&2
  exit 1
fi

echo "[compile] Building Redis TCP GET cache in ${SCRIPT_DIR}/ebpf ..."
make -C "${SCRIPT_DIR}/ebpf" all
echo "[compile] Built: ${SCRIPT_DIR}/ebpf/redis_cache and ${SCRIPT_DIR}/ebpf/redis_kern.o"
