#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/../../lib/common.sh"
# shellcheck source=../../lib/provenance.sh
source "$(dirname "$0")/../../lib/provenance.sh"
# shellcheck source=../../lib/memtier.sh
source "$(dirname "$0")/../../lib/memtier.sh"

server="${1:-}"
board_variant="${2:-}"
run_id="${MACB_RUN_ID:-}"
port="$MEMCACHED_PORT"
[ -n "$server" ] || die "Usage: $0 <board-ip> <org|pts_mod> (MACB_RUN_ID 필수)"
case "$board_variant" in org|pts_mod) ;; *) die "board variant는 org 또는 pts_mod여야 합니다." ;; esac
case "$run_id" in
  *[!A-Za-z0-9_.-]*|''|.|..|*..*)
    die "server가 출력한 안전한 MACB_RUN_ID를 설정하세요(. 또는 .. 포함 불가)."
    ;;
esac
memtier_check_config
need ip
need tar
need xz
need sha256sum
route="$(ip -4 route get "$server" 2>/dev/null | head -n 1)" ||
  die "board IPv4 route를 찾지 못했습니다: $server"
case " $route " in
  *" via "*) note "gateway를 경유하는 경로를 사용합니다(기록 전용): $route" ;;
esac
client_iface="$(awk '{for (i=1; i<=NF; i++) if ($i=="dev") {print $(i+1); exit}}' <<<"$route")"
[ -n "$client_iface" ] || die "board로 가는 IPv4 interface를 찾지 못했습니다: $server"
[ "$client_iface" != lo ] || die "MACB 측정은 외부 유선 host에서 실행해야 합니다."
if [ -d "/sys/class/net/$client_iface/wireless" ]; then
  note "wireless client 경로를 사용합니다(기록 전용): $client_iface"
fi
client_carrier="$(cat "/sys/class/net/$client_iface/carrier" 2>/dev/null || true)"
client_driver="$(
  if command -v ethtool >/dev/null 2>&1; then
    ethtool -i "$client_iface" 2>/dev/null |
      awk '$1=="driver:" {print $2}' || true
  fi
)"
client_speed_mbps="$(cat "/sys/class/net/$client_iface/speed" 2>/dev/null || true)"
client_duplex="$(tr '[:upper:]' '[:lower:]' <"/sys/class/net/$client_iface/duplex" 2>/dev/null || true)"
client_mtu="$(cat "/sys/class/net/$client_iface/mtu" 2>/dev/null || true)"
[ -n "$client_carrier" ] || client_carrier=unknown
[ -n "$client_driver" ] || client_driver=unknown
[ -n "$client_speed_mbps" ] || client_speed_mbps=unknown
[ -n "$client_duplex" ] || client_duplex=unknown
[ -n "$client_mtu" ] || client_mtu=unknown
[ -z "$MACB_CLIENT_IFACE" ] || [ "$client_iface" = "$MACB_CLIENT_IFACE" ] ||
  die "board route가 예상 interface와 다릅니다: actual=$client_iface expected=$MACB_CLIENT_IFACE"

acquire_result_writer_lock
parent="$RESULT_ROOT/module-memcached/$board_variant/macb/$run_id"
out="$parent/client"
mkdir -p "$parent"
mkdir "$out" 2>/dev/null || die "이미 존재하는 MACB client result: $out"
mark_result_started "$out"
require_local_path "$out"
client_memtier_path="$(canonical_executable_file "$MEMTIER_BIN")"
append_executable_checksum "$out" macb-client-memtier "$client_memtier_path"
client_memtier_sha="$(
  awk '$2 == "macb-client-memtier" {print $1}' \
    "$out/dependency-binaries.sha256"
)"
[[ "$client_memtier_sha" =~ ^[0-9a-f]{64}$ ]] ||
  die "client memtier provenance hash를 읽지 못했습니다."
tr '\0' ' ' <"/proc/$$/cmdline" >"$out/invocation.txt" 2>/dev/null || true
printf '\n' >>"$out/invocation.txt"
{
  printf 'timestamp=%s\n' "$(date --iso-8601=seconds)"
  printf 'run_id=%s\n' "$run_id"
  printf 'board_variant=%s\n' "$board_variant"
  printf 'board_target=%s:%s\n' "$server" "$port"
  printf 'client_uname=%s\n' "$(uname -a)"
  printf 'client_hostname=%s\n' "$(hostname)"
  printf 'client_interface=%s\n' "$client_iface"
  printf 'client_driver=%s\n' "$client_driver"
  printf 'memtier=%s\n' "$("$client_memtier_path" --version 2>&1 | head -n 1)"
  printf 'git_memtier=%s\n' "$(git_repo "$(dirname "$MEMTIER_BIN")" rev-parse HEAD 2>/dev/null || true)"
  printf 'memtier_sha256=%s\n' "$client_memtier_sha"
  printf 'runs=%s\nthreads=%s\nclients_per_thread=%s\nrequests_per_client=%s\n' \
    "$RUNS" "$MEMTIER_THREADS" "$MEMTIER_CLIENTS" "$MEMTIER_REQUESTS"
  printf 'ratio=%s\ndata_size=%s\n' "$MEMTIER_RATIO" "$MEMTIER_DATA_SIZE"
} >"$out/metadata.txt"
cp "$BENCH_ROOT/config.env" "$out/config.env"
if [ -f "$BENCH_ROOT/config.local.env" ]; then
  cp "$BENCH_ROOT/config.local.env" "$out/config.local.env"
fi
{
  printf 'RUNS=%q\n' "$RUNS"
  printf 'MEMCACHED_PORT=%q\n' "$MEMCACHED_PORT"
  printf 'MEMTIER_THREADS=%q\n' "$MEMTIER_THREADS"
  printf 'MEMTIER_CLIENTS=%q\n' "$MEMTIER_CLIENTS"
  printf 'MEMTIER_REQUESTS=%q\n' "$MEMTIER_REQUESTS"
  printf 'MEMTIER_RATIO=%q\n' "$MEMTIER_RATIO"
  printf 'MEMTIER_DATA_SIZE=%q\n' "$MEMTIER_DATA_SIZE"
  printf 'MACB_CLIENT_IFACE=%q\n' "$client_iface"
} >"$out/resolved-config.env"
capture_bench_checksums "$out"
cpu_online="$(cat /sys/devices/system/cpu/online 2>/dev/null || true)"
[ -n "$cpu_online" ] || cpu_online=unknown
mapfile -t cpufreq_policies < <(
  for policy in /sys/devices/system/cpu/cpufreq/policy[0-9]*; do
    [ -d "$policy" ] && printf '%s\n' "$policy"
  done | sort -V
)
{
  printf 'cpu_online=%s\n' "$cpu_online"
  printf 'cpufreq_policy_count=%s\n' "${#cpufreq_policies[@]}"
  policy_index=0
  for policy in "${cpufreq_policies[@]}"; do
    policy_name="$(basename "$policy")"
    scaling_driver="$(cat "$policy/scaling_driver" 2>/dev/null || true)"
    scaling_governor="$(cat "$policy/scaling_governor" 2>/dev/null || true)"
    scaling_min="$(cat "$policy/scaling_min_freq" 2>/dev/null || true)"
    scaling_max="$(cat "$policy/scaling_max_freq" 2>/dev/null || true)"
    [ -n "$scaling_driver" ] || scaling_driver=unknown
    [ -n "$scaling_governor" ] || scaling_governor=unknown
    [ -n "$scaling_min" ] || scaling_min=unknown
    [ -n "$scaling_max" ] || scaling_max=unknown
    printf 'cpufreq_policy%s_name=%s\n' "$policy_index" "$policy_name"
    printf 'cpufreq_policy%s_scaling_driver=%s\n' \
      "$policy_index" "$scaling_driver"
    printf 'cpufreq_policy%s_scaling_governor=%s\n' \
      "$policy_index" "$scaling_governor"
    printf 'cpufreq_policy%s_scaling_min_freq=%s\n' \
      "$policy_index" "$scaling_min"
    printf 'cpufreq_policy%s_scaling_max_freq=%s\n' \
      "$policy_index" "$scaling_max"
    policy_index=$((policy_index + 1))
  done
  printf 'nic_interface=%s\nnic_driver=%s\nnic_carrier=%s\n' \
    "$client_iface" "$client_driver" "$client_carrier"
  printf 'nic_speed_mbps=%s\nnic_duplex=%s\nnic_mtu=%s\n' \
    "$client_speed_mbps" "$client_duplex" "$client_mtu"
} >"$out/client-platform.env"
printf '%s\n' "$route" >"$out/route.txt"
lscpu >"$out/lscpu.txt" 2>&1 || true
if command -v ethtool >/dev/null 2>&1; then
  ethtool -i "$client_iface" >"$out/ethtool-driver.txt" 2>&1 || true
fi
ip -s link >"$out/ip-link-before.txt" 2>&1 || true
if command -v ethtool >/dev/null 2>&1; then
  ethtool -S "$client_iface" >"$out/ethtool-stats-before.txt" 2>&1 || true
fi

run_memtier_suite "$server" "$port" "$out"

ip -s link >"$out/ip-link-after.txt" 2>&1 || true
if command -v ethtool >/dev/null 2>&1; then
  ethtool -S "$client_iface" >"$out/ethtool-stats-after.txt" 2>&1 || true
fi
append_executable_checksum "$out" macb-client-memtier "$client_memtier_path"
mark_result_complete "$out"
archive="$parent/client-$run_id.tar.xz"
archive_tmp="$archive.partial"
transfer_status="$parent/client-transfer.status"
[ ! -e "$archive" ] && [ ! -e "$archive_tmp" ] &&
  [ ! -e "$archive.sha256" ] && [ ! -e "$transfer_status" ] ||
  die "기존 client archive를 덮어쓰지 않습니다: $archive"
tar -C "$parent" -cJf "$archive_tmp" client
xz --format=xz -t "$archive_tmp"
mv "$archive_tmp" "$archive"
(cd "$parent"; sha256sum "$(basename "$archive")" >"$(basename "$archive").sha256")
(cd "$parent"; sha256sum -c "$(basename "$archive").sha256")
{
  printf 'status=completed\n'
  printf 'archive=%s\n' "$(basename "$archive")"
  printf 'sha256=%s\n' "$(sha256sum "$archive" | awk '{print $1}')"
  printf 'completed_at=%s\n' "$(date --iso-8601=ns)"
} >"$transfer_status"
printf '\n'
cat "$out/summary.txt"
note "MACB client 결과: $out"
printf '\n보드의 임시 staging directory로 복사할 파일 3개:\n  %s\n  %s\n  %s\n' \
  "$archive" "$archive.sha256" "$transfer_status"
