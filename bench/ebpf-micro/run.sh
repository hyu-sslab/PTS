#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=../lib/x86.sh
source "$(dirname "$0")/../lib/x86.sh"
_bench_x86_legacy=0
if [ "${1:-}" != --x86 ] && [ "$(uname -m)" = x86_64 ]; then
  _bench_x86_legacy=1
fi
source "$(dirname "$0")/../lib/common.sh"
# shellcheck source=../lib/provenance.sh
source "$(dirname "$0")/../lib/provenance.sh"
# shellcheck source=stat-parser.sh
source "$(dirname "$0")/stat-parser.sh"
usage="Usage: $0 [--x86] {xdp-filter|xdp-forward|sockfilter|vfs}"
if [ "${1:-}" = --help ] || [ "${1:-}" = -h ]; then
  printf '%s\n' "$usage"
  exit 0
fi
if [ "${1:-}" = --x86 ]; then
  enable_x86_benchmark_profile
  shift
elif [ "$_bench_x86_legacy" -eq 1 ]; then
  enable_x86_benchmark_profile
  _bench_x86_frequency_control=fixed
fi
need_root; need jq; need flock
condition="${1:-}"
case "$condition" in
  xdp-filter|xdp-forward|sockfilter|vfs) ;;
  *) die "$usage" ;;
esac
case "$(variant)" in org|pts_bpf|ekc) ;; *) die "eBPF Micro는 org, pts_bpf 또는 ekc에서 실행합니다." ;; esac
kernel_config=/proc/config.gz
if [ "$_bench_x86_profile" -eq 1 ]; then
  case "$(variant)" in
    org|pts_bpf) ;;
    *) die "Boot an x86 native or pts_bpf kernel for the x86 eBPF profile." ;;
  esac
  kernel_config="$(running_x86_kernel_config)"
  if [ "$_bench_x86_legacy" -eq 1 ]; then
    [[ "$CPU_FREQ_MHZ" =~ ^[1-9][0-9]{0,4}$ ]] ||
      die "Set CPU_FREQ_MHZ to the requested x86 frequency in MHz."
  fi
else
  need bpftool
fi
netperf=netperf
if [ "$_bench_x86_profile" -eq 1 ]; then
  netperf="${NETPERF:-netperf}"
fi
if [ "$_bench_x86_profile" -eq 0 ] || [ "$condition" != vfs ]; then
  need "$netperf"; need nc
fi
case "$RUNS" in
  1|3|100|1000) ;;
  *) die "eBPF micro 반복 수는 RUNS=1, 3, 100, 1000 중 하나여야 합니다: $RUNS" ;;
esac
[ "$NET_IFACE" = lo ] && [ "$NET_PEER" = 127.0.0.1 ] &&
  [ "$FORWARD_IFACES" = lo ] && [ "$XDP_MODE" = skb ] ||
  die "논문 eBPF micro 설정 불일치: iface=$NET_IFACE peer=$NET_PEER forward=$FORWARD_IFACES mode=$XDP_MODE vfs_reads=$VFS_READ_COUNT"
if [ "$_bench_x86_profile" -eq 0 ] && [ "$VFS_READ_COUNT" != 100000 ]; then
  die "The board profile requires VFS_READ_COUNT=100000."
fi
require_micro_traffic_seconds "$TRAFFIC_SECONDS"
require_kernel_variant_contract "$kernel_config"
load_xdp=(env LIBXDP_SKIP_DISPATCHER=1)
vfs_probe_args=()
if [ "$_bench_x86_profile" -eq 1 ]; then
  load_xdp=(env -u LIBXDP_SKIP_DISPATCHER)
  case "$condition" in
    xdp-filter|xdp-forward)
      [ -r /sys/kernel/btf/vmlinux ] ||
        die "The x86 XDP dispatcher requires kernel BTF."
      ;;
    vfs)
      need python3; need dd
      if [ "$_bench_x86_legacy" -eq 1 ] && [ "${VFS_READ_REPEATS:-1500}" != 1500 ]; then
        die "The x86 VFS workload requires VFS_READ_REPEATS=1500."
      fi
      if [ -z "${VFS_FUNCLATENCY:-}" ]; then
        if [ -r "$DEPS_SRC/bcc/tools/funclatency.py" ]; then
          VFS_FUNCLATENCY="$DEPS_SRC/bcc/tools/funclatency.py"
        else
          VFS_FUNCLATENCY="$(type -P funclatency-bpfcc || type -P funclatency || true)"
        fi
      fi
      [ -n "${VFS_FUNCLATENCY:-}" ] && [ -r "$VFS_FUNCLATENCY" ] ||
        die "Set VFS_FUNCLATENCY to the installed BCC funclatency Python tool."
      python3 -c 'from bcc import BPF' || die "The x86 VFS probes require the Python BCC module."
      [ -d "/lib/modules/$(uname -r)/build" ] ||
        [ -r /sys/kernel/kheaders.tar.xz ] ||
        die "The x86 VFS probes require matching running kernel headers."
      VFS_READ_COUNT=1500
      ;;
  esac
fi
if [ "$condition" = vfs ] && [ "$(variant)" != ekc ]; then
  require_kernel_config_y "$kernel_config" \
    CONFIG_KPROBES CONFIG_KRETPROBES CONFIG_PERF_EVENTS \
    CONFIG_FTRACE CONFIG_KPROBE_EVENTS CONFIG_BPF_EVENTS
  if [ "$_bench_x86_profile" -eq 0 ]; then
    require_kernel_config_y "$kernel_config" CONFIG_IKHEADERS
  fi
fi
acquire_result_writer_lock
exec 8>/run/lock/pts-bench-ebpf.lock
flock -n 8 || die "다른 eBPF micro/macro run이 실행 중입니다."
bpftool_path=""
if [ "$_bench_x86_profile" -eq 1 ]; then
  select_x86_bpftool
  bpftool_path="$BPFT"
  if [ "$_bench_x86_legacy" -eq 1 ] && [ "$(x86_cpu_vendor)" = AuthenticAMD ]; then
    bpftool -j version |
      jq -e '.features.skeletons == false and .features.bootstrap == false' >/dev/null ||
      die "The AMD microbenchmark requires bpftool without skeleton or bootstrap support. Set BPFT to that executable."
  fi
  bpftool -j prog show | jq -e 'type == "array"' >/dev/null ||
    die "The selected bpftool cannot list BPF programs: $BPFT"
else
  bpftool_path="$(resolve_command_executable bpftool)"
fi
out="$(new_result_dir ebpf-micro "$condition")"

x86_frequency_policy() {
  local receipt="$1"
  shift
  env -u CPUFREQ_PATH bash "$BENCH_ROOT/setfreq.sh" "$CPU_FREQ_MHZ" "$@" \
    >"$out/$receipt" 2>&1 || {
    cat "$out/$receipt" >&2
    die "The x86 frequency policy did not pass: $out/$receipt"
  }
}

if [ "$_bench_x86_legacy" -eq 1 ]; then
  capture_cpufreq_snapshot "$out/cpufreq-before.txt"
  x86_frequency_policy frequency-setup.txt
fi
capture_metadata "$out" "$kernel_config"
append_executable_checksum "$out" bpftool "$bpftool_path"
if [ "$_bench_x86_profile" -eq 1 ]; then
  bpftool version >"$out/bpftool-version.txt"
  if [ "$_bench_x86_legacy" -eq 1 ] && [ "$(x86_cpu_vendor)" = AuthenticAMD ]; then
    bpftool -j version >"$out/bpftool-version.json"
  fi
fi
if [ "$_bench_x86_legacy" -eq 1 ]; then
  append_executable_checksum "$out" setfreq "$BENCH_ROOT/setfreq.sh"
fi

owned_netserver_pid=""
stop_owned_netserver() {
  if [ -n "$owned_netserver_pid" ]; then
    kill "$owned_netserver_pid" >/dev/null 2>&1 || true
    wait "$owned_netserver_pid" >/dev/null 2>&1 || true
    owned_netserver_pid=""
  fi
}
trap stop_owned_netserver EXIT

case "$condition" in
  xdp-filter|xdp-forward|sockfilter)
    if ! nc -z -w 1 "$NET_PEER" 12865; then
      [ "$NET_PEER" = 127.0.0.1 ] ||
        die "외부 netserver에 연결할 수 없습니다: $NET_PEER:12865"
      need netserver
      printf '%q ' netserver -D -4 -L 127.0.0.1,4 -p 12865 \
        >"$out/netserver.command"
      printf '\n' >>"$out/netserver.command"
      netserver -D -4 -L 127.0.0.1,4 -p 12865 \
        >"$out/netserver.log" 2>&1 &
      owned_netserver_pid=$!
      for _ in {1..50}; do
        nc -z -w 1 127.0.0.1 12865 && break
        kill -0 "$owned_netserver_pid" 2>/dev/null ||
          die "netserver 시작 실패: $out/netserver.log"
        sleep 0.1
      done
      nc -z -w 1 127.0.0.1 12865 ||
        die "netserver가 준비되지 않았습니다: $out/netserver.log"
      note "loopback netserver를 자동으로 시작했습니다."
    fi
    ;;
esac
case "$condition" in
  xdp-filter)
    append_executable_checksum "$out" xdp-filter "$XDP_FILTER_BIN"
    append_executable_checksum "$out" xdp-loader "$XDP_LOADER_BIN"
    ;;
  xdp-forward)
    append_executable_checksum "$out" xdp-forward "$XDP_FORWARD_BIN"
    append_executable_checksum "$out" xdp-loader "$XDP_LOADER_BIN"
    ;;
  sockfilter)
    append_executable_checksum "$out" sockfilter "$SOCKFILTER_BIN"
    ;;
esac
case "$condition" in
  xdp-filter|xdp-forward|sockfilter)
    append_executable_checksum \
      "$out" netperf-client "$(resolve_command_executable "$netperf")"
    capture_tcp_listener_provenance \
      "$out" netserver-listener 12865
    ;;
  vfs)
    append_executable_checksum "$out" vfs-dd "$(resolve_command_executable dd)"
    append_executable_checksum \
      "$out" vfs-python3-loader "$(resolve_command_executable python3)"
    if [ "$_bench_x86_profile" -eq 1 ]; then
      append_regular_checksum "$out" vfs-funclatency "$VFS_FUNCLATENCY"
      append_regular_checksum "$out" vfs-read-input /bin/bash
      append_regular_checksum "$out" vfs-x86-workload "$BENCH_ROOT/ebpf-micro/vfs-workload.sh"
      python3 "$VFS_FUNCLATENCY" --ebpf vfs_read >"$out/vfs-program.c"
      [ -s "$out/vfs-program.c" ] || die "funclatency generated no BPF program."
      append_regular_checksum "$out" vfs-generated-program "$out/vfs-program.c"
      vfs_probe_args=("$out/vfs-program.c")
    fi
    ;;
esac
printf 'condition,run,prog_name,prog_id,run_time_ns,run_cnt\n' \
  >"$out/summary.csv"

loader_pid=""
xdp_filter_loaded=0
xdp_forward_loaded=0
old_stats="$(cat /proc/sys/kernel/bpf_stats_enabled)"
cleanup() {
  if [ -n "$loader_pid" ]; then
    kill "$loader_pid" >/dev/null 2>&1 || true
    wait "$loader_pid" >/dev/null 2>&1 || true
  fi
  case "$condition" in
    xdp-filter)
      if [ "$xdp_filter_loaded" -eq 1 ]; then
        "$XDP_FILTER_BIN" unload "$NET_IFACE" >/dev/null 2>&1 || true
      fi
      ;;
    xdp-forward)
      if [ "$xdp_forward_loaded" -eq 1 ]; then
        "$XDP_FORWARD_BIN" unload "${forward_ifaces[@]}" >/dev/null 2>&1 || true
      fi
      ;;
  esac
  printf '%s\n' "$old_stats" >/proc/sys/kernel/bpf_stats_enabled || true
  stop_owned_netserver
}
trap cleanup EXIT
printf 'before=%s\nmeasurement=1\nlock=/run/lock/pts-bench-ebpf.lock\n' \
  "$old_stats" >"$out/bpf-stats.env"
printf '1\n' >/proc/sys/kernel/bpf_stats_enabled
bpftool -j prog show >"$out/preload.json"
all_bench_prog_names=(
  xdpfilt_alw_all
  xdp_fwd_fib_full
  socket_handler
  vfs_do_entry
  vfs_do_exit
)
vfs_program_names=(vfs_do_entry vfs_do_exit)
if [ "$_bench_x86_profile" -eq 1 ]; then
  vfs_program_names=(trace_func_entry trace_func_return)
  all_bench_prog_names+=("${vfs_program_names[@]}")
fi
case "$condition" in
  xdp-filter) names=(xdpfilt_alw_all) ;;
  xdp-forward) names=(xdp_fwd_fib_full) ;;
  sockfilter) names=(socket_handler) ;;
  vfs) names=("${vfs_program_names[@]}") ;;
esac
assert_bpf_program_names_absent "$out/preload.json" "${all_bench_prog_names[@]}"

case "$condition" in
  xdp-filter)
    assert_no_xdp_attachment "$NET_IFACE"
    "${load_xdp[@]}" \
      "$XDP_FILTER_BIN" load -m "$XDP_MODE" "$NET_IFACE"
    xdp_filter_loaded=1
    ;;
  xdp-forward)
    [ -n "$NET_PEER" ] || die "config.env에 NET_PEER를 설정하세요."
    read -r -a forward_ifaces <<<"$FORWARD_IFACES"
    [ "${#forward_ifaces[@]}" -gt 0 ] || die "FORWARD_IFACES가 비어 있습니다."
    for iface in "${forward_ifaces[@]}"; do
      assert_no_xdp_attachment "$iface"
    done
    "${load_xdp[@]}" \
      "$XDP_FORWARD_BIN" load -m "$XDP_MODE" "${forward_ifaces[@]}"
    xdp_forward_loaded=1
    ;;
  sockfilter)
    [ -x "$SOCKFILTER_BIN" ] || die "sockfilter binary 없음: $SOCKFILTER_BIN"
    assert_no_xdp_attachment "$NET_IFACE"
    "$SOCKFILTER_BIN" -i "$NET_IFACE" >/dev/null 2>"$out/loader.log" & loader_pid=$!
    ;;
  vfs)
    python3 "$(dirname "$0")/vfs_probe.py" "${vfs_probe_args[@]}" >"$out/loader.log" 2>&1 &
    loader_pid=$!
    ;;
esac
if [ "$condition" = vfs ]; then
  vfs_ready=0
  for _ in $(seq 1 600); do
    if grep -Fxq VFS_PROBES_READY "$out/loader.log"; then
      vfs_ready=1
      break
    fi
    if ! kill -0 "$loader_pid" 2>/dev/null; then
      wait "$loader_pid" >/dev/null 2>&1 || true
      sed 's/^/  /' "$out/loader.log" >&2
      die "VFS BPF loader가 attach 전에 종료됐습니다: $out/loader.log"
    fi
    sleep 0.1
  done
  if [ "$vfs_ready" -ne 1 ]; then
    sed 's/^/  /' "$out/loader.log" >&2
    die "VFS BPF probe attach가 60초 안에 완료되지 않았습니다: $out/loader.log"
  fi
else
  sleep 2
fi
[ -z "$loader_pid" ] || kill -0 "$loader_pid" 2>/dev/null || die "BPF loader가 종료됐습니다: $out/loader.log"
bpftool -j prog show >"$out/attached.json"

printf 'prog_name,prog_id\n' >"$out/targets.csv"
for name in "${names[@]}"; do
  mapfile -t matching_ids < <(
    jq -nr --arg n "$name" \
      --slurpfile old "$out/preload.json" \
      --slurpfile new "$out/attached.json" '
      ($old[0] | map(.id)) as $old_ids |
      $new[0][] |
      select((.name == $n or .name == $n[:15]) and
        (.id as $candidate | ($old_ids | index($candidate)) == null)) |
      .id
    '
  )
  [ "${#matching_ids[@]}" -eq 1 ] ||
    die "새 target BPF program이 정확히 하나가 아닙니다: name=$name ids=${matching_ids[*]:-none}"
  id="${matching_ids[0]}"
  printf '%s,%s\n' "$name" "$id" >>"$out/targets.csv"
done

stats_targets="$out/targets.csv"
dispatcher_id=""
if [ "$_bench_x86_profile" -eq 1 ]; then
  stats_targets="$out/stats-targets.csv"
  case "$condition" in
    xdp-filter|xdp-forward)
      component_name="${names[0]}"
      component_id="$(awk -F, 'NR == 2 { print $2 }' "$out/targets.csv")"
      dispatcher_id="$(xdp_program_attachment_id "$NET_IFACE" "$component_id" "$component_name" 1)"
      [ "$dispatcher_id" != "$component_id" ] ||
        die "The x86 XDP profile requires a libxdp dispatcher."
      jq -e --argjson id "$dispatcher_id" 'any(.[]; .id == $id)' "$out/preload.json" >/dev/null &&
        die "The x86 XDP measurement dispatcher was already present."
      printf 'prog_name,prog_id\nxdp_dispatcher,%s\n' "$dispatcher_id" >"$stats_targets"
      {
        printf 'scope=dispatcher_including_component_and_gate\n'
        printf 'component_name=%s\ncomponent_id=%s\n' "$component_name" "$component_id"
        printf 'stats_prog_name=xdp_dispatcher\nstats_prog_id=%s\n' "$dispatcher_id"
      } >"$out/measurement-scope.env"
      "$XDP_LOADER_BIN" status "$NET_IFACE" >"$out/xdp-loader-measurement-start.txt"
      ;;
    *)
      cp "$out/targets.csv" "$stats_targets"
      printf 'scope=program\n' >"$out/measurement-scope.env"
      ;;
  esac
fi

get_stat() {
  local id="$1" raw="$2"
  bpftool -j prog show id "$id" >"$raw"
  parse_bpftool_program_stat "$raw"
}

run_workload() {
  local run="$1"
  case "$condition" in
    xdp-filter|xdp-forward|sockfilter)
      printf '%q ' "$netperf" -H "$NET_PEER" -t TCP_STREAM -l "$TRAFFIC_SECONDS" \
        >"$out/workload-run-$run.command"
      printf '\n' >>"$out/workload-run-$run.command"
      "$netperf" -H "$NET_PEER" -t TCP_STREAM -l "$TRAFFIC_SECONDS" >"$out/workload-run-$run.log" 2>&1
      ;;
    vfs)
      local -a command
      if [ "$_bench_x86_profile" -eq 1 ]; then
        command=(bash "$BENCH_ROOT/ebpf-micro/vfs-workload.sh" "$VFS_READ_COUNT")
      else
        command=(dd if=/dev/zero of=/dev/null bs=4k count="$VFS_READ_COUNT"
                 iflag=fullblock status=none)
      fi
      printf '%q ' "${command[@]}" >"$out/workload-run-$run.command"
      printf '\n' >>"$out/workload-run-$run.command"
      "${command[@]}" 2>"$out/workload-run-$run.log"
      ;;
  esac
}

if [ "$_bench_x86_legacy" -eq 1 ]; then
  x86_frequency_policy frequency-check-before.txt --check
fi
declare -A before_time before_cnt
zero_calls=0
for run in $(seq 1 "$RUNS"); do
  while IFS=, read -r name id; do
    [ "$name" != prog_name ] || continue
    read -r before_time["$id"] before_cnt["$id"] < <(
      get_stat "$id" "$out/run-$run-$name-$id-before.json"
    )
  done <"$stats_targets"

  run_workload "$run"

  while IFS=, read -r name id; do
    [ "$name" != prog_name ] || continue
    read -r after_time after_cnt < <(
      get_stat "$id" "$out/run-$run-$name-$id-after.json"
    )
    dt=$((after_time - before_time[$id]))
    dc=$((after_cnt - before_cnt[$id]))
    printf '%s,%s,%s,%s,%s,%s\n' \
      "$condition" "$run" "$name" "$id" "$dt" "$dc" \
      >>"$out/summary.csv"
    if [ "$dc" -le 0 ] || [ "$dt" -le 0 ]; then
      if [ "$_bench_x86_profile" -eq 1 ]; then
        bpftool -j prog show >"$out/invalid-counters.json" || true
        die "Nonpositive BPF counter delta for run $run, program $name ($id): calls=$dc time_ns=$dt."
      fi
      zero_calls=1
    fi
  done <"$stats_targets"
done

if [ "$_bench_x86_legacy" -eq 1 ]; then
  capture_cpufreq_snapshot "$out/cpufreq-after.txt"
  x86_frequency_policy frequency-check-after.txt --check
  grep -Fxq "cpu_online=$(cat /sys/devices/system/cpu/online)" "$out/metadata.txt" ||
    die "The online CPU set changed during measurement."
fi
[ "$zero_calls" -eq 0 ] ||
  die "호출 수 또는 실행 시간이 0 이하인 target이 있습니다: $out/summary.csv"
if [ "$condition" = vfs ]; then
  awk -F, -v expected="$VFS_READ_COUNT" -v x86="$_bench_x86_profile" '
    NR == 1 { next }
    {
      count[$2, $3] = $6
      if ($6 < expected)
        bad = 1
    }
    END {
      for (key in count) {
        split(key, part, SUBSEP)
        if (x86 == 0 && part[2] == "vfs_do_entry") {
          exit_count = count[part[1], "vfs_do_exit"]
          diff = count[key] - exit_count
          if (diff < 0) diff = -diff
          if (exit_count == "" || diff > (expected / 100))
            bad = 1
        }
      }
      exit bad
    }
  ' "$out/summary.csv" ||
    die "VFS counters do not satisfy the selected workload's validation: $out/summary.csv"
fi
[ "$(cat /proc/sys/kernel/bpf_stats_enabled)" = 1 ] ||
  die "측정 중 bpf_stats_enabled가 변경됐습니다."
case "$condition" in
  xdp-filter|xdp-forward|sockfilter)
    verify_tcp_listener_provenance \
      "$out" netserver-listener 12865
    ;;
esac
bpftool -j prog show >"$out/measurement-end.json"
assert_recorded_bpf_programs_exact \
  "$out/measurement-end.json" "$out/targets.csv" "${all_bench_prog_names[@]}"
if [ -n "$dispatcher_id" ]; then
  [ "$(xdp_program_attachment_id "$NET_IFACE" "$component_id" "$component_name" 1)" = "$dispatcher_id" ] ||
    die "The libxdp dispatcher changed during measurement."
fi
case "$condition" in
  xdp-filter)
    "$XDP_LOADER_BIN" status "$NET_IFACE" \
      >"$out/xdp-loader-measurement-end.txt"
    assert_xdp_program_attached "$NET_IFACE" \
      "$(awk -F, '$1 == "xdpfilt_alw_all" { print $2 }' "$out/targets.csv")" \
      xdpfilt_alw_all
    ;;
  xdp-forward)
    xdp_id="$(awk -F, '$1 == "xdp_fwd_fib_full" { print $2 }' "$out/targets.csv")"
    : >"$out/xdp-loader-measurement-end.txt"
    for iface in "${forward_ifaces[@]}"; do
      printf '=== %s ===\n' "$iface" >>"$out/xdp-loader-measurement-end.txt"
      "$XDP_LOADER_BIN" status "$iface" \
        >>"$out/xdp-loader-measurement-end.txt"
      assert_xdp_program_attached "$iface" "$xdp_id" xdp_fwd_fib_full
    done
    ;;
esac

finish_cleanup() {
  local name id
  if [ -n "$loader_pid" ]; then
    kill "$loader_pid"
    wait "$loader_pid" >/dev/null 2>&1 || true
    loader_pid=""
  fi
  case "$condition" in
    xdp-filter)
      "$XDP_FILTER_BIN" unload "$NET_IFACE"
      xdp_filter_loaded=0
      assert_no_xdp_attachment "$NET_IFACE"
      ;;
    xdp-forward)
      "$XDP_FORWARD_BIN" unload "${forward_ifaces[@]}"
      xdp_forward_loaded=0
      for iface in "${forward_ifaces[@]}"; do
        assert_no_xdp_attachment "$iface"
      done
      ;;
  esac
  printf '%s\n' "$old_stats" >/proc/sys/kernel/bpf_stats_enabled
  [ "$(cat /proc/sys/kernel/bpf_stats_enabled)" = "$old_stats" ] ||
    die "bpf_stats_enabled 복원에 실패했습니다."
  if ! wait_recorded_bpf_programs_absent \
    "$out/cleaned.json" "$out/targets.csv"; then
    while IFS=, read -r name id; do
      [ "$name" != prog_name ] || continue
      if jq -e --argjson id "$id" 'any(.[]; .id == $id)' \
        "$out/cleaned.json" >/dev/null; then
        die "cleanup 후에도 target BPF program이 남았습니다: name=$name id=$id"
      fi
    done <"$out/targets.csv"
    die "cleanup 후 target BPF program 확인에 실패했습니다."
  fi
  if [ -n "$dispatcher_id" ]; then
    wait_recorded_bpf_programs_absent "$out/cleaned.json" "$stats_targets" ||
      die "The measured libxdp dispatcher is still present after cleanup."
  fi
}

finish_cleanup
stop_owned_netserver
trap - EXIT

write_micro_summary_text "$out/summary.csv" >"$out/summary.txt" ||
  die "eBPF micro summary.txt 생성에 실패했습니다: $out/summary.csv"
if [ "$RUNS" -ge 100 ]; then
  write_micro_repetition_stats "$out/summary.csv" csv >"$out/repetition-stats.csv"
  printf '\n' >>"$out/summary.txt"
  write_micro_repetition_stats "$out/summary.csv" text >>"$out/summary.txt"
fi
mark_result_complete "$out"
printf '\n'
cat "$out/summary.txt"
note "완료: $out"
