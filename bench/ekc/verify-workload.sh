#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BENCH_ROOT="$(cd "$here/.." && pwd)"
contract="$here/canonical-workload.env"
fio_runner="$BENCH_ROOT/module/run.sh"
memcached_runner="$BENCH_ROOT/module/run-memcached.sh"
micro_runner="$BENCH_ROOT/ebpf-micro/run.sh"
macro_runner="$BENCH_ROOT/ebpf-macro/run.sh"
primitive_runner="$here/run-primitive.sh"
macb_runner="$BENCH_ROOT/module/macb/run-server.sh"

fail() {
  printf 'EKC workload check: FAIL: %s\n' "$*" >&2
  exit 1
}

[ "$#" -eq 0 ] || fail "usage: $0"
[ -r "$contract" ] || fail "workload 설정이 없습니다: $contract"
# shellcheck source=canonical-workload.env
source "$contract"

for script in \
  "$here/run.sh" "$fio_runner" "$memcached_runner" \
  "$micro_runner" "$macro_runner" "$primitive_runner" "$macb_runner"; do
  [ -f "$script" ] || fail "runner가 없습니다: $script"
  [ -x "$script" ] || fail "runner가 실행 가능하지 않습니다: $script"
  bash -n "$script" || fail "shell 문법 오류: $script"
done

fio_bin="$(command -v fio || true)"
memcached_bin="$(command -v memcached || true)"
[ -x "$fio_bin" ] || fail "fio 실행 파일이 없습니다."
[ -x "$memcached_bin" ] || fail "memcached 실행 파일이 없습니다."
[ -x "$EKC_CANONICAL_MEMTIER_BIN" ] ||
  fail "memtier 실행 파일이 없습니다: $EKC_CANONICAL_MEMTIER_BIN"

for value_name in \
  EKC_CANONICAL_RUNS EKC_CANONICAL_CPU_FREQ_MHZ \
  EKC_CANONICAL_FIO_RUNTIME EKC_CANONICAL_MEMCACHED_PORT \
  EKC_CANONICAL_MEMCACHED_MEMORY_MB EKC_CANONICAL_MEMTIER_THREADS \
  EKC_CANONICAL_MEMTIER_CLIENTS EKC_CANONICAL_MEMTIER_REQUESTS \
  EKC_CANONICAL_MEMTIER_DATA_SIZE EKC_CANONICAL_TRAFFIC_SECONDS \
  EKC_CANONICAL_VFS_READ_COUNT EKC_CANONICAL_PTS_RUNS \
  EKC_CANONICAL_MACRO_COOLDOWN_SECONDS; do
  value="${!value_name:-}"
  [[ "$value" =~ ^[1-9][0-9]*$ ]] ||
    fail "$value_name 값이 양의 정수가 아닙니다: ${value:-missing}"
done
[[ "$EKC_CANONICAL_MEMTIER_RATIO" =~ ^[0-9]+:[0-9]+$ ]] ||
  fail "memtier ratio 형식이 잘못됐습니다: $EKC_CANONICAL_MEMTIER_RATIO"
[ -n "$EKC_CANONICAL_FIO_BS" ] || fail "fio block-size 목록이 비었습니다."
[ "$EKC_CANONICAL_NET_IFACE" = lo ] &&
  [ "$EKC_CANONICAL_NET_PEER" = 127.0.0.1 ] &&
  [ "$EKC_CANONICAL_FORWARD_IFACES" = lo ] &&
  [ "$EKC_CANONICAL_XDP_MODE" = skb ] ||
  fail "eBPF loopback 설정 형식이 잘못됐습니다."
[ "$EKC_CANONICAL_PTS_PROFILE" = pts/nginx-3.0.1 ] &&
  [ "$EKC_CANONICAL_PTS_COMMAND" = deterministic ] &&
  [ "$EKC_CANONICAL_PTS_NGINX_CONNECTIONS" = "100 200 500 1000" ] ||
  fail "eBPF macro 설정 형식이 잘못됐습니다."
[ "$EKC_CANONICAL_PRIMITIVE_INPUT" = "10 10000 1000 1" ] ||
  fail "EKC primitive 입력이 잘못됐습니다: $EKC_CANONICAL_PRIMITIVE_INPUT"

printf 'EKC workload check: PASS\n'
printf '  fio runner: %s\n' "$fio_runner"
printf '  fio: runs=%s runtime=%ss block_sizes=%s\n' \
  "$EKC_CANONICAL_RUNS" "$EKC_CANONICAL_FIO_RUNTIME" \
  "$EKC_CANONICAL_FIO_BS"
printf '  veth runner: %s\n' "$memcached_runner"
printf '  veth: runs=%s threads=%s clients=%s requests=%s data=%sB ratio=%s\n' \
  "$EKC_CANONICAL_RUNS" "$EKC_CANONICAL_MEMTIER_THREADS" \
  "$EKC_CANONICAL_MEMTIER_CLIENTS" "$EKC_CANONICAL_MEMTIER_REQUESTS" \
  "$EKC_CANONICAL_MEMTIER_DATA_SIZE" "$EKC_CANONICAL_MEMTIER_RATIO"
printf '  eBPF micro: xdp-filter | xdp-forward | sockfilter | vfs\n'
printf '    runner: %s\n' "$micro_runner"
printf '    traffic=%ss vfs_reads=%s, runs=%s\n' \
  "$EKC_CANONICAL_TRAFFIC_SECONDS" "$EKC_CANONICAL_VFS_READ_COUNT" \
  "$EKC_CANONICAL_RUNS"
printf '  eBPF macro: nginx xdp-filter | xdp-forward | sockfilter\n'
printf '    runner: %s\n' "$macro_runner"
printf '    connections=%s runs=%s cooldown=%ss\n' \
  "$EKC_CANONICAL_PTS_NGINX_CONNECTIONS" "$EKC_CANONICAL_PTS_RUNS" \
  "$EKC_CANONICAL_MACRO_COOLDOWN_SECONDS"
printf '  EKC primitive: %s\n' "$EKC_CANONICAL_PRIMITIVE_INPUT"
printf '    runner: %s\n' "$primitive_runner"
printf '  EKC MACB only mode: board server=%s\n' "$macb_runner"
printf '    external client: ./run.sh BOARD_IP from its copy of bench_memclient\n'
printf '  binaries: %s | %s | %s\n' \
  "$fio_bin" "$memcached_bin" \
  "$EKC_CANONICAL_MEMTIER_BIN"
