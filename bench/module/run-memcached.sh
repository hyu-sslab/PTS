#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/../lib/common.sh"
# shellcheck source=../lib/provenance.sh
source "$(dirname "$0")/../lib/provenance.sh"
# shellcheck source=../lib/memtier.sh
source "$(dirname "$0")/../lib/memtier.sh"
need_root; need ip; need memcached; need modprobe
memtier_check_config
case "$(variant)" in
  org|pts_mod|ekc) ;;
  *) die "Module workload는 org/pts_mod/ekc에서 실행합니다." ;;
esac
require_kernel_variant_contract
require_local_module_file veth
acquire_result_writer_lock
out="$(new_result_dir module-memcached veth)"; capture_metadata "$out"
append_executable_checksum \
  "$out" memcached-server "$(resolve_command_executable memcached)"
append_executable_checksum "$out" memtier_benchmark "$MEMTIER_BIN"
capture_module_metadata "$out" veth
ns_created=0
veth_created=0
restore_veth_unloaded=0
[ -e /sys/module/veth ] || restore_veth_unloaded=1
cleanup() {
  if [ -n "${server_pid:-}" ]; then
    kill "$server_pid" >/dev/null 2>&1 || true
    wait "$server_pid" >/dev/null 2>&1 || true
  fi
  [ "$ns_created" -eq 0 ] || ip netns del memcached_ns >/dev/null 2>&1 || true
  [ "$veth_created" -eq 0 ] || ip link del veth_client >/dev/null 2>&1 || true
  if [ "$restore_veth_unloaded" -eq 1 ] && [ -e /sys/module/veth ]; then
    modprobe -r veth >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
ip netns list | awk '{print $1}' | grep -Fxq memcached_ns &&
  die "기존 memcached_ns namespace를 삭제하지 않습니다." || true
ip link show dev veth_client >/dev/null 2>&1 &&
  die "기존 veth_client interface를 삭제하지 않습니다." || true
ip link show dev veth_server >/dev/null 2>&1 &&
  die "기존 veth_server interface를 삭제하지 않습니다." || true
ip netns add memcached_ns
ns_created=1
ip link add veth_client type veth peer name veth_server
veth_created=1
ip link set veth_server netns memcached_ns
client_cidr=192.0.2.1/24
server_ip=192.0.2.2
ip addr add "$client_cidr" dev veth_client
ip link set veth_client up
ip netns exec memcached_ns ip addr add "$server_ip/24" dev veth_server
ip netns exec memcached_ns ip link set veth_server up
ip netns exec memcached_ns ip link set lo up
printf '%q ' ip netns exec memcached_ns memcached -u root -l "$server_ip" \
  -p "$MEMCACHED_PORT" -U 0 -m "$MEMCACHED_MEMORY_MB" -c 1024 -t 4 \
  >"$out/server.command"
printf '\n' >>"$out/server.command"
ip netns exec memcached_ns memcached -u root -l "$server_ip" -p "$MEMCACHED_PORT" \
  -U 0 -m "$MEMCACHED_MEMORY_MB" -c 1024 -t 4 >"$out/server.log" 2>&1 &
server_pid=$!
run_memtier_suite "$server_ip" "$MEMCACHED_PORT" "$out"

finish_cleanup() {
  local server_wait_status=0
  [ -n "${server_pid:-}" ] || die "소유한 memcached PID가 없습니다."
  kill -0 "$server_pid" 2>/dev/null ||
    die "workload 종료 전에 memcached가 종료됐습니다: $out/server.log"
  kill "$server_pid"
  wait "$server_pid" >/dev/null 2>&1 || server_wait_status=$?
  printf 'memcached_wait_status=%s\n' "$server_wait_status" >"$out/cleanup.env"
  server_pid=""

  if [ "$ns_created" -eq 1 ]; then
    ip netns del memcached_ns
    ns_created=0
  fi
  if [ "$veth_created" -eq 1 ] &&
     ip link show dev veth_client >/dev/null 2>&1; then
    ip link del veth_client
  fi
  veth_created=0

  ! ip netns list | awk '{print $1}' | grep -Fxq memcached_ns ||
    die "cleanup 후 memcached_ns가 남았습니다."
  ! ip link show dev veth_client >/dev/null 2>&1 ||
    die "cleanup 후 veth_client가 남았습니다."
  ! ip link show dev veth_server >/dev/null 2>&1 ||
    die "cleanup 후 veth_server가 남았습니다."

  if [ "$restore_veth_unloaded" -eq 1 ] && [ -e /sys/module/veth ]; then
    modprobe -r veth
  fi
  if [ "$restore_veth_unloaded" -eq 1 ]; then
    [ ! -e /sys/module/veth ] ||
      die "초기 unloaded veth module 상태 복원에 실패했습니다."
  fi
  lsmod >"$out/lsmod-after-cleanup.txt"
}

finish_cleanup
trap - EXIT
mark_result_complete "$out"
printf '\n'
cat "$out/summary.txt"
note "완료: $out"
