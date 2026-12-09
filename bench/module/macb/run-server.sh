#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/../../lib/common.sh"
# shellcheck source=../../lib/provenance.sh
source "$(dirname "$0")/../../lib/provenance.sh"
# shellcheck source=../../lib/memtier.sh
source "$(dirname "$0")/../../lib/memtier.sh"
need_root
for cmd in ip memcached nc ethtool flock modprobe modinfo findmnt; do need "$cmd"; done
case "$(variant)" in
  org|pts_mod|ekc) ;;
  *) die "MACB module 벤치는 org, pts_mod 또는 ekc에서 실행합니다." ;;
esac
require_kernel_variant_contract
require_local_module_file macb
memtier_check_workload_config

iface="$MACB_IFACE"
port="$MEMCACHED_PORT"
run_id="${MACB_RUN_ID:-$(date +%Y%m%d-%H%M%S-%N)}"
case "$run_id" in
  *[!A-Za-z0-9_.-]*|''|.|..|*..*)
    die "MACB_RUN_ID에는 영문, 숫자, _, ., -만 사용할 수 있고 . 또는 ..를 포함할 수 없습니다."
    ;;
esac
acquire_result_writer_lock
[[ "$MACB_SERVER_SECONDS" =~ ^[0-9]+$ ]] &&
  ((10#$MACB_SERVER_SECONDS > 0)) ||
  die "MACB_SERVER_SECONDS는 양의 정수여야 합니다."
case "$MACB_WAIT_MODE" in
  interactive|timeout) ;;
  *) die "MACB_WAIT_MODE는 interactive 또는 timeout이어야 합니다." ;;
esac

modprobe macb
ip link show dev "$iface" >/dev/null 2>&1 || die "MACB interface 없음: $iface"
[ "$(cat "/sys/class/net/$iface/operstate" 2>/dev/null)" = up ] || die "$iface link가 UP이 아닙니다."
link_carrier="$(cat "/sys/class/net/$iface/carrier" 2>/dev/null || true)"
[ "$link_carrier" = 1 ] || die "$iface carrier가 없습니다. cable/switch를 확인하세요."
driver="$(ethtool -i "$iface" 2>/dev/null | awk '$1=="driver:" {print $2}')"
[ "$driver" = macb ] || die "$iface driver가 macb가 아닙니다: ${driver:-unknown}"
link_speed_mbps="$(cat "/sys/class/net/$iface/speed" 2>/dev/null || true)"
link_duplex="$(tr '[:upper:]' '[:lower:]' <"/sys/class/net/$iface/duplex" 2>/dev/null || true)"
link_mtu="$(cat "/sys/class/net/$iface/mtu" 2>/dev/null || true)"
[ -n "$link_speed_mbps" ] || link_speed_mbps=unknown
[ -n "$link_duplex" ] || link_duplex=unknown
[ -n "$link_mtu" ] || link_mtu=unknown
bind_ip="$MACB_BIND_IP"
if [ -z "$bind_ip" ]; then
  bind_ip="$(ip -4 -o address show dev "$iface" scope global | awk 'NR==1 {split($4,a,"/"); print a[1]}')"
fi
[ -n "$bind_ip" ] || die "$iface 의 global IPv4 주소를 찾지 못했습니다."
ip -4 address show dev "$iface" | grep -Fq "$bind_ip/" || die "$bind_ip 는 $iface 주소가 아닙니다."

exec 9>/run/lock/pts-bench-macb.lock
flock -n 9 || die "다른 MACB server run이 실행 중입니다."

parent="$RESULT_ROOT/module-memcached/$(variant)/macb/$run_id"
out="$parent/server"
mkdir -p "$parent"
mkdir "$out" 2>/dev/null || die "이미 존재하는 MACB server result: $out"
mark_result_started "$out"
require_local_path "$out"
capture_metadata "$out"
server_memcached_path="$(resolve_command_executable memcached)"
append_executable_checksum \
  "$out" macb-server-memcached "$server_memcached_path"
capture_module_metadata "$out" macb
{
  printf 'run_id=%s\n' "$run_id"
  printf 'board_variant=%s\n' "$(variant)"
  printf 'interface=%s\n' "$iface"
  printf 'driver=%s\n' "$driver"
  printf 'carrier=%s\n' "$link_carrier"
  printf 'link_speed_mbps=%s\n' "$link_speed_mbps"
  printf 'link_duplex=%s\n' "$link_duplex"
  printf 'link_mtu=%s\n' "$link_mtu"
  printf 'bind_ip=%s\n' "$bind_ip"
  printf 'port=%s\n' "$port"
  printf 'memory_mb=%s\n' "$MEMCACHED_MEMORY_MB"
  printf 'wait_mode=%s\n' "$MACB_WAIT_MODE"
  printf 'server_seconds=%s\n' "$MACB_SERVER_SECONDS"
  printf 'runs=%s\n' "$RUNS"
  printf 'memtier_threads=%s\n' "$MEMTIER_THREADS"
  printf 'memtier_clients_per_thread=%s\n' "$MEMTIER_CLIENTS"
  printf 'memtier_requests_per_client=%s\n' "$MEMTIER_REQUESTS"
  printf 'memtier_ratio=%s\n' "$MEMTIER_RATIO"
  printf 'memtier_data_size=%s\n' "$MEMTIER_DATA_SIZE"
} >"$out/session.env"

server_pid=""
finished=0

capture_net() {
  local tag="$1" counter
  ip -s link show dev "$iface" >"$out/ip-link-$tag.txt" 2>&1 || true
  ethtool "$iface" >"$out/ethtool-$tag.txt" 2>&1 || true
  ethtool -S "$iface" >"$out/ethtool-stats-$tag.txt" 2>&1 || true
  : >"$out/sysfs-net-$tag.txt"
  for counter in "/sys/class/net/$iface/statistics/"*; do
    [ -r "$counter" ] && printf '%s=%s\n' "$(basename "$counter")" "$(cat "$counter")" >>"$out/sysfs-net-$tag.txt"
  done
}

capture_stats() {
  local tag="$1"
  printf 'stats\r\nquit\r\n' |
    nc -w 2 "$bind_ip" "$port" >"$out/memcached-stats-$tag.txt" 2>/dev/null || true
}

memcached_stat_value() {
  local file="$1" key="$2" value
  value="$(awk -v key="$key" '
    $1 == "STAT" && $2 == key {
      gsub(/\r/, "", $3)
      print $3
      exit
    }
  ' "$file")"
  [[ "$value" =~ ^[0-9]+$ ]] ||
    die "memcached stat이 없거나 숫자가 아닙니다: file=$file key=$key"
  printf '%s\n' "$value"
}

validate_client_workload() {
  local before_get before_set after_get after_set delta_get delta_set
  local expected_per_run expected_total actual_total set_ratio get_ratio
  local total_clients ratio_delta ratio_abs ratio_limit
  before_get="$(memcached_stat_value "$out/memcached-stats-before.txt" cmd_get)"
  before_set="$(memcached_stat_value "$out/memcached-stats-before.txt" cmd_set)"
  after_get="$(memcached_stat_value "$out/memcached-stats-after.txt" cmd_get)"
  after_set="$(memcached_stat_value "$out/memcached-stats-after.txt" cmd_set)"
  delta_get=$((after_get - before_get))
  delta_set=$((after_set - before_set))
  [ "$delta_get" -ge 0 ] && [ "$delta_set" -ge 0 ] ||
    die "memcached command counter가 감소했습니다."
  expected_per_run="$(memtier_expected_ops_per_run)"
  expected_total=$((10#$RUNS * expected_per_run))
  actual_total=$((delta_get + delta_set))
  IFS=: read -r set_ratio get_ratio <<<"$MEMTIER_RATIO"
  total_clients=$((10#$MEMTIER_THREADS * 10#$MEMTIER_CLIENTS))
  ratio_delta=$((delta_set * 10#$get_ratio - delta_get * 10#$set_ratio))
  ratio_abs=$((ratio_delta < 0 ? -ratio_delta : ratio_delta))
  ratio_limit=$((10#$RUNS * total_clients * (10#$set_ratio + 10#$get_ratio)))
  {
    printf 'before_cmd_get=%s\nbefore_cmd_set=%s\n' "$before_get" "$before_set"
    printf 'after_cmd_get=%s\nafter_cmd_set=%s\n' "$after_get" "$after_set"
    printf 'delta_cmd_get=%s\ndelta_cmd_set=%s\n' "$delta_get" "$delta_set"
    printf 'actual_total_ops=%s\nexpected_total_ops=%s\n' "$actual_total" "$expected_total"
    printf 'ratio=%s\nratio_cross_delta=%s\nratio_tolerance=%s\n' \
      "$MEMTIER_RATIO" "$ratio_abs" "$ratio_limit"
  } >"$out/workload-validation.env"
  [ "$actual_total" -eq "$expected_total" ] ||
    die "외부 workload가 완료되지 않았거나 다른 traffic이 섞였습니다: actual_ops=$actual_total expected_ops=$expected_total"
  [ "$ratio_abs" -le "$ratio_limit" ] ||
    die "외부 workload의 SET:GET 분포가 설정과 다릅니다: ratio=$MEMTIER_RATIO delta_set=$delta_set delta_get=$delta_get"
}

cleanup() {
  [ "$finished" -eq 1 ] && return
  finished=1
  if [ -n "$server_pid" ] && kill -0 "$server_pid" 2>/dev/null; then
    capture_stats after
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  capture_net after
  dmesg | tail -n 100 >"$out/dmesg-tail.log" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

capture_net before
printf '%q ' memcached -u nobody -l "$bind_ip" -p "$port" -U 0 \
  -m "$MEMCACHED_MEMORY_MB" -c 1024 -t 4 >"$out/memcached.command"
printf '\n' >>"$out/memcached.command"
memcached -u nobody -l "$bind_ip" -p "$port" -U 0 \
  -m "$MEMCACHED_MEMORY_MB" -c 1024 -t 4 >"$out/memcached.log" 2>&1 &
server_pid=$!
sleep 1
kill -0 "$server_pid" 2>/dev/null || die "memcached 시작 실패: $out/memcached.log"
nc -z -w 2 "$bind_ip" "$port" || die "memcached port가 열리지 않았습니다: $bind_ip:$port"
capture_stats before

printf '\nMACB server READY\n'
printf '  board  : %s\n  target : %s:%s (%s)\n\n' "$(variant)" "$bind_ip" "$port" "$iface"
printf 'In the external client copy of bench_memclient, run:\n'
printf '  ./run.sh %q\n\n' "$bind_ip"

case "$MACB_WAIT_MODE" in
  interactive)
    [ -t 0 ] || die "interactive mode에는 terminal이 필요합니다. MACB_WAIT_MODE=timeout을 사용하세요."
    read -r -p "외부 client가 끝나면 Enter를 누르세요: " _
    ;;
  timeout)
    note "외부 client를 기다립니다: ${MACB_SERVER_SECONDS}s"
    sleep "$MACB_SERVER_SECONDS"
    ;;
esac

if ! kill -0 "$server_pid" 2>/dev/null; then
  server_status=0
  wait "$server_pid" 2>/dev/null || server_status=$?
  server_pid=""
  die "외부 client 대기 중 memcached가 종료됐습니다(status=$server_status): $out/memcached.log"
fi
nc -z -w 2 "$bind_ip" "$port" ||
  die "외부 client 대기 후 memcached가 응답하지 않습니다: $bind_ip:$port"
capture_stats after
validate_client_workload

finish_cleanup() {
  local server_wait_status=0
  [ -n "$server_pid" ] || die "소유한 memcached PID가 없습니다."
  kill -0 "$server_pid" 2>/dev/null ||
    die "검증 직후 memcached가 종료됐습니다: $out/memcached.log"
  kill "$server_pid"
  wait "$server_pid" >/dev/null 2>&1 || server_wait_status=$?
  server_pid=""
  nc -z -w 1 "$bind_ip" "$port" >/dev/null 2>&1 &&
    die "cleanup 후 memcached port가 아직 열려 있습니다: $bind_ip:$port"
  printf 'memcached_wait_status=%s\n' "$server_wait_status" >"$out/cleanup.env"
  capture_net after
  dmesg | tail -n 100 >"$out/dmesg-tail.log" 2>/dev/null || true
  finished=1
}

finish_cleanup
printf 'status=completed\ncompleted_at=%s\n' "$(date --iso-8601=ns)" \
  >"$out/session.status"
trap - EXIT INT TERM
append_executable_checksum \
  "$out" macb-server-memcached "$server_memcached_path"
{
  printf 'MACB external memcached server validation\n'
  printf 'board_variant=%s\n' "$(variant)"
  printf 'target=%s:%s interface=%s\n' "$bind_ip" "$port" "$iface"
  printf 'link_speed_mbps=%s link_duplex=%s link_mtu=%s\n' \
    "$link_speed_mbps" "$link_duplex" "$link_mtu"
  printf 'actual_total_ops=%s expected_total_ops=%s\n' \
    "$(awk -F= '$1 == "actual_total_ops" {print $2}' \
      "$out/workload-validation.env")" \
    "$(awk -F= '$1 == "expected_total_ops" {print $2}' \
      "$out/workload-validation.env")"
  printf 'latency_result=results/macb-client/ in the external client checkout\n'
} >"$out/summary.txt"
mark_result_complete "$out"
printf '\n'
cat "$out/summary.txt"
note "MACB server 결과: $out"
