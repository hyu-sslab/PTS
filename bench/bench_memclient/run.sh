#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib/common.sh
source "$root/lib/common.sh"
# shellcheck source=lib/memtier.sh
source "$root/lib/memtier.sh"

usage="Usage: $0 [board-ip] (or set MACB_SERVER_IP in config.local.env or the environment)"
if [ "${1:-}" = --help ] || [ "${1:-}" = -h ]; then
  printf '%s\n' "$usage"
  exit 0
fi
[ "$#" -le 1 ] || die "$usage"
server="${1:-$MACB_SERVER_IP}"
[ -n "$server" ] || die "$usage"

memtier_check_config
acquire_result_writer_lock

stamp="$(date +%Y%m%d-%H%M%S-%N)"
parent="$RESULT_ROOT/macb-client"
out="$parent/$stamp"
git_memtier="$(
  git_repo "$(dirname "$MEMTIER_BIN")" rev-parse HEAD 2>/dev/null || true
)"
mkdir -p "$parent"
require_local_path "$parent"
mkdir "$out" || die "client result directory 생성 실패: $out"
mark_result_started "$out"

{
  printf 'timestamp=%s\n' "$(date --iso-8601=seconds)"
  printf 'board_target=%s:%s\n' "$server" "$MEMCACHED_PORT"
  printf 'client_hostname=%s\n' "$(hostname)"
  printf 'client_uname=%s\n' "$(uname -a)"
  printf 'memtier=%s\n' "$("$MEMTIER_BIN" --version 2>&1 | head -n 1)"
  printf 'git_memtier=%s\n' "$git_memtier"
  printf 'memtier_elapsed_clock=CLOCK_MONOTONIC\n'
  printf 'memtier_clock_patch_sha256=%s\n' \
    "$(sha256sum "$root/patches/memtier-clock-monotonic.patch" | awk '{print $1}')"
  printf 'runs=%s\n' "$RUNS"
  printf 'threads=%s\n' "$MEMTIER_THREADS"
  printf 'clients_per_thread=%s\n' "$MEMTIER_CLIENTS"
  printf 'requests_per_client=%s\n' "$MEMTIER_REQUESTS"
  printf 'ratio=%s\n' "$MEMTIER_RATIO"
  printf 'data_size=%s\n' "$MEMTIER_DATA_SIZE"
} >"$out/metadata.txt"
cp "$root/config.env" "$out/config.env"

printf '[memclient] MACB memtier 시작: %s:%s, %s회\n' \
  "$server" "$MEMCACHED_PORT" "$RUNS"
run_memtier_suite "$server" "$MEMCACHED_PORT" "$out"
mark_result_complete "$out"

printf '\n'
cat "$out/summary.txt"
printf '\n[memclient] 결과 저장: %s\n' "$out"
printf '[memclient] 보드에서 Enter를 눌러 server 검증을 계속하세요.\n'
