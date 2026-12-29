#!/usr/bin/env bash
# Build the Redis TCP GET-cache implementations.
# Usage (from project/kflex):
#   ./compile.sh
#   ./compile.sh ebpf
#   ./compile.sh aegean
#   ./compile.sh clean
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
target="${1:-all}"

build_ebpf() {
  if ! pkg-config --exists libbpf; then
    echo "[compile] Missing libbpf. Run sudo ../../scripts/setup.sh first." >&2
    exit 1
  fi
  echo "[compile] Building Redis TCP GET cache in ${SCRIPT_DIR}/ebpf ..."
  make -C "${SCRIPT_DIR}/ebpf" all
  echo "[compile] Built: ${SCRIPT_DIR}/ebpf/redis_cache, redis_kern.o, and ${SCRIPT_DIR}/ebpf/build/redis_ktls.ko"
}

build_aegean() {
  echo "[compile] Building Redis TCP GET cache in ${SCRIPT_DIR}/aegean ..."
  make -C "${SCRIPT_DIR}/aegean" all
  echo "[compile] Built: ${SCRIPT_DIR}/aegean/hook/build/kflex_stream_hook.ko and ${SCRIPT_DIR}/aegean/build/redis_aegean.ko"
}

if [[ "${target}" == "clean" ]]; then
  make -C "${SCRIPT_DIR}/ebpf" clean
  make -C "${SCRIPT_DIR}/aegean" clean
  exit 0
fi

if [[ "${target}" == "ebpf" ]]; then
  build_ebpf
  exit 0
fi

if [[ "${target}" == "aegean" ]]; then
  build_aegean
  exit 0
fi

if [[ "${target}" != "all" ]]; then
  echo "usage: $0 [all|ebpf|aegean|clean]" >&2
  exit 1
fi

build_ebpf
build_aegean
