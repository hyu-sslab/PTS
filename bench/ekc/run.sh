#!/usr/bin/env bash
set -Eeuo pipefail

SELF="$(readlink -f -- "${BASH_SOURCE[0]}")"
[ -n "$SELF" ] || {
  printf 'ERROR: EKC runner path를 해석하지 못했습니다: %s\n' \
    "${BASH_SOURCE[0]}" >&2
  exit 1
}
HERE="$(cd "$(dirname "$SELF")" && pwd)"
BENCH_ROOT="$(cd "$HERE/.." && pwd)"
CONTRACT="$HERE/canonical-workload.env"
FIO_RUNNER="$BENCH_ROOT/module/run.sh"
MEMCACHED_RUNNER="$BENCH_ROOT/module/run-memcached.sh"
MICRO_RUNNER="$BENCH_ROOT/ebpf-micro/run.sh"
MACRO_RUNNER="$BENCH_ROOT/ebpf-macro/run.sh"
PRIMITIVE_RUNNER="$HERE/run-primitive.sh"
MACB_RUNNER="$BENCH_ROOT/module/macb/run-server.sh"

# This is a top-level benchmark entry point.  Never trust a caller-provided
# inherited-lock claim; after acquiring our real lock below, the verified FD
# is exported to the current child runners.
unset BENCH_RESULT_LOCK_FD BENCH_RESULT_LOCK_MODE BENCH_RESULT_LOCK_FILE

usage() {
  cat <<EOF
Usage:
  sudo $0
  sudo $0 run=1
  sudo $0 {fio|veth|ebmi|ebma} [run=1]
  sudo $0 ebmi [run=100|run=1000] [seconds=N]
  sudo $0 --only-primitive
  sudo $0 --only-macb
  $0 --verify-workload

The normal run executes the current shared dm-zero/null_blk fio, veth
memcached, eBPF micro, PTS Nginx eBPF macro, and EKC primitive runners in
order. --only-primitive applies the normal board setup once and executes only
the EKC primitive runner. --only-macb applies the same board setup and starts
only the interactive MACB server for the external memtier client.
run=1 changes the repeat count of fio, veth memcached, eBPF micro, and eBPF
macro from 3 to 1. fio, veth, ebmi, or ebma selects only that experiment;
the selector and run=1 may be given in either order.
With ebmi, run=100 and run=1000 report the mean and sample standard deviation
across 100 or 1000 workloads per condition.
With ebmi, seconds=N sets the network workload time per run (default: 30).
--verify-workload performs only an optional current-tree sanity check and
does not start a benchmark.
EOF
}

run_mode=all
run_override=""
traffic_override=""
selector=""

case "${1:-}" in
  --verify-workload)
    [ "$#" -eq 1 ] || { usage >&2; exit 2; }
    exec "$HERE/verify-workload.sh"
    ;;
  -h|--help)
    [ "$#" -eq 1 ] || { usage >&2; exit 2; }
    usage
    exit 0
    ;;
esac

while [ "$#" -gt 0 ]; do
  case "$1" in
    --only-primitive)
      [ "$run_mode" = all ] || { usage >&2; exit 2; }
      run_mode=primitive-only
      ;;
    --only-macb)
      [ "$run_mode" = all ] || { usage >&2; exit 2; }
      run_mode=macb-only
      ;;
    run=1|run=100|run=1000)
      [ -z "$run_override" ] || { usage >&2; exit 2; }
      run_override="${1#run=}"
      ;;
    run=*)
      printf 'ERROR: 반복 횟수 option은 run=1, run=100, run=1000 중 하나여야 합니다: %s\n' \
        "$1" >&2
      usage >&2
      exit 2
      ;;
    seconds=*)
      if [ -n "$traffic_override" ] || [ "$1" = seconds= ]; then
        printf 'ERROR: seconds=N을 한 번 지정하세요.\n' >&2
        exit 2
      fi
      traffic_override="${1#seconds=}"
      ;;
    fio|veth|ebmi|ebma)
      [ -z "$selector" ] || { usage >&2; exit 2; }
      selector="$1"
      ;;
    *)
      usage >&2
      exit 2
      ;;
  esac
  shift
done

if [ -n "$selector" ]; then
  [ "$run_mode" = all ] || { usage >&2; exit 2; }
  run_mode="$selector-only"
fi
case "$run_override" in
  100|1000)
    if [ "$run_mode" != ebmi-only ]; then
      printf 'ERROR: run=%s 옵션은 ebmi selector와 함께 사용하세요.\n' "$run_override" >&2
      exit 2
    fi
    ;;
esac
if [ -n "$traffic_override" ] && [ "$run_mode" != ebmi-only ]; then
  printf 'ERROR: seconds= option은 ebmi selector와 함께 사용하세요.\n' >&2
  exit 2
fi
if [ "$run_mode" = primitive-only ] || [ "$run_mode" = macb-only ]; then
  [ -z "$run_override" ] || {
    printf 'ERROR: run=1은 fio/veth/ebmi/ebma 실행에만 사용합니다.\n' >&2
    usage >&2
    exit 2
  }
fi

# shellcheck source=canonical-workload.env
source "$CONTRACT"

# Override every scientific workload setting before sourcing common.sh.  Its
# configuration loader preserves explicit environment values, so neither
# config.local.env nor a caller environment can turn this into another test.
export KERNEL_VARIANT="$EKC_CANONICAL_VARIANT"
export RESULT_ROOT="$EKC_CANONICAL_RESULT_ROOT"
export DEPS_ROOT="$EKC_CANONICAL_DEPS_ROOT"
export DEPS_SRC="$EKC_CANONICAL_DEPS_SRC"
export RUNS="${run_override:-$EKC_CANONICAL_RUNS}"
export CPU_FREQ_MHZ="$EKC_CANONICAL_CPU_FREQ_MHZ"
export FIO_RUNTIME="$EKC_CANONICAL_FIO_RUNTIME"
export FIO_BS="$EKC_CANONICAL_FIO_BS"
export MEMCACHED_PORT="$EKC_CANONICAL_MEMCACHED_PORT"
export MEMCACHED_MEMORY_MB="$EKC_CANONICAL_MEMCACHED_MEMORY_MB"
export MEMTIER_THREADS="$EKC_CANONICAL_MEMTIER_THREADS"
export MEMTIER_CLIENTS="$EKC_CANONICAL_MEMTIER_CLIENTS"
export MEMTIER_REQUESTS="$EKC_CANONICAL_MEMTIER_REQUESTS"
export MEMTIER_RATIO="$EKC_CANONICAL_MEMTIER_RATIO"
export MEMTIER_DATA_SIZE="$EKC_CANONICAL_MEMTIER_DATA_SIZE"
export MEMTIER_BIN="$EKC_CANONICAL_MEMTIER_BIN"
export NET_IFACE="$EKC_CANONICAL_NET_IFACE"
export NET_PEER="$EKC_CANONICAL_NET_PEER"
export FORWARD_IFACES="$EKC_CANONICAL_FORWARD_IFACES"
export XDP_MODE="$EKC_CANONICAL_XDP_MODE"
export TRAFFIC_SECONDS="${traffic_override:-$EKC_CANONICAL_TRAFFIC_SECONDS}"
export VFS_READ_COUNT="$EKC_CANONICAL_VFS_READ_COUNT"
export PTS_PROFILE="$EKC_CANONICAL_PTS_PROFILE"
export PTS_RUNS="$EKC_CANONICAL_PTS_RUNS"
if [ "$run_override" = 1 ]; then
  export PTS_RUNS=1
fi
export PTS_COMMAND="$EKC_CANONICAL_PTS_COMMAND"
export PTS_NGINX_CONNECTIONS="$EKC_CANONICAL_PTS_NGINX_CONNECTIONS"
export MACRO_COOLDOWN_SECONDS="$EKC_CANONICAL_MACRO_COOLDOWN_SECONDS"
export EKC_PRIMITIVE_INPUT="$EKC_CANONICAL_PRIMITIVE_INPUT"

# shellcheck source=../lib/common.sh
source "$BENCH_ROOT/lib/common.sh"
# shellcheck source=../lib/provenance.sh
source "$BENCH_ROOT/lib/provenance.sh"

require_micro_traffic_seconds "$TRAFFIC_SECONDS"
need_root
if [ "$run_mode" = macb-only ] && [ "$MACB_WAIT_MODE" = interactive ]; then
  [ -t 0 ] ||
    die "EKC --only-macb interactive 실행에는 terminal이 필요합니다."
fi
need tee
summary_dir="$RESULT_ROOT/summary"
summary_stamp="$(date +%Y%m%d%H%M)"
summary_base="$summary_dir/ekc-$summary_stamp"
run_summary="$summary_base.log"
summary_index=2
mkdir -p "$summary_dir"
while [ -e "$run_summary" ]; do
  run_summary="$summary_base-$summary_index.log"
  summary_index=$((summary_index + 1))
done
exec > >(tee "$run_summary") 2>&1
printf '[bench] EKC 실행 요약 파일: %s\n' "$run_summary"
if [ "$run_mode" = ebmi-only ]; then
  printf '[bench] eBPF Micro 네트워크 workload 시간: %s초/회\n' "$TRAFFIC_SECONDS"
  printf '[bench] eBPF Micro 조건별 workload 반복 횟수: %s\n' "$RUNS"
fi

# Apply the same normal 1200-MHz board setup used by run-kernel.sh exactly
# once.  Kernel/DT implementation details are deliberately not used as gates.
"$BENCH_ROOT/prepare-board.sh"

policy=/sys/devices/system/cpu/cpufreq/policy0
available="$(cat "$policy/scaling_available_frequencies" 2>/dev/null || true)"

acquire_result_writer_lock
export BENCH_RESULT_LOCK_FD BENCH_RESULT_LOCK_MODE
out="$(new_result_dir ekc "$run_mode")"
stage=metadata
completed=0
current_step=0
case "$run_mode" in
  all) total_steps=10 ;;
  fio-only|veth-only) total_steps=1 ;;
  ebmi-only) total_steps=4 ;;
  ebma-only) total_steps=3 ;;
  primitive-only) total_steps=1 ;;
  macb-only) total_steps=1 ;;
esac

record_failure_on_exit() {
  local status=$?
  if [ "$completed" -eq 0 ] && [ -n "${out:-}" ] &&
     [ -d "$out" ] && [ ! -L "$out" ]; then
    {
      printf 'status=failed\n'
      printf 'exit_status=%s\n' "$status"
      printf 'stage=%s\n' "$stage"
      printf 'failed_at=%s\n' "$(date --iso-8601=ns)"
    } >"$out/failure.env"
  fi
}
trap record_failure_on_exit EXIT

capture_metadata "$out"
append_regular_checksum "$out" ekc-runner "$HERE/run.sh"
append_regular_checksum "$out" ekc-workload-contract "$CONTRACT"
case "$run_mode" in
  all|primitive-only)
    append_regular_checksum "$out" ekc-primitive-runner "$PRIMITIVE_RUNNER"
    ;;
  macb-only)
    append_regular_checksum "$out" shared-macb-server-runner "$MACB_RUNNER"
    ;;
esac
case "$run_mode" in
  all|fio-only)
  append_executable_checksum "$out" fio "$(resolve_command_executable fio)"
  append_regular_checksum "$out" shared-fio-runner "$FIO_RUNNER"
  ;;
esac
case "$run_mode" in
  all|veth-only)
  append_executable_checksum \
    "$out" memcached "$(resolve_command_executable memcached)"
  append_executable_checksum \
    "$out" memtier_benchmark "$EKC_CANONICAL_MEMTIER_BIN"
  append_regular_checksum "$out" shared-memcached-runner "$MEMCACHED_RUNNER"
  ;;
esac
case "$run_mode" in
  all|ebmi-only)
  append_regular_checksum "$out" shared-ebpf-micro-runner "$MICRO_RUNNER"
  ;;
esac
case "$run_mode" in
  all|ebma-only)
  append_regular_checksum "$out" shared-ebpf-macro-runner "$MACRO_RUNNER"
  ;;
esac
{
  printf 'kernel_release=%s\n' "$(uname -r)"
  printf 'kernel_variant=ekc\n'
  printf 'requested_cpu_khz=%s\n' "$EKC_CANONICAL_CPU_KHZ"
  printf 'scaling_available_frequencies=%s\n' "$available"
  for field in scaling_governor scaling_min_freq scaling_max_freq \
    scaling_cur_freq; do
    printf '%s=%s\n' "$field" \
      "$(cat "$policy/$field" 2>/dev/null || printf unavailable)"
  done
} >"$out/clock.env"

{
  printf 'format_version=1\n'
  printf 'run_mode=%q\n' "$run_mode"
  printf 'transcript_log=%q\n' "$run_summary"
  printf 'total_steps=%q\n' "$total_steps"
  case "$run_mode" in
    all)
      printf 'executed_workloads=%q\n' \
        'fio memcached ebpf-micro ebpf-macro ekc-primitive'
      ;;
    fio-only)
      printf 'executed_workloads=%q\n' 'fio'
      ;;
    veth-only)
      printf 'executed_workloads=%q\n' 'memcached'
      ;;
    ebmi-only)
      printf 'executed_workloads=%q\n' 'ebpf-micro'
      ;;
    ebma-only)
      printf 'executed_workloads=%q\n' 'ebpf-macro'
      ;;
    primitive-only)
      printf 'executed_workloads=%q\n' 'ekc-primitive'
      ;;
    macb-only)
      printf 'executed_workloads=%q\n' 'macb'
      ;;
  esac
  printf 'kernel_variant=ekc\n'
  printf 'kernel_release=%q\n' "$(uname -r)"
  printf 'run_override=%q\n' "${run_override:-default}"
  printf 'fio_runner=%q\n' "$FIO_RUNNER"
  printf 'memcached_runner=%q\n' "$MEMCACHED_RUNNER"
  printf 'runs=%q\n' "$RUNS"
  printf 'fio_runtime_seconds=%q\n' "$FIO_RUNTIME"
  printf 'fio_block_sizes=%q\n' "$FIO_BS"
  printf 'memtier_threads=%q\n' "$MEMTIER_THREADS"
  printf 'memtier_clients_per_thread=%q\n' "$MEMTIER_CLIENTS"
  printf 'memtier_requests_per_client=%q\n' "$MEMTIER_REQUESTS"
  printf 'memtier_ratio=%q\n' "$MEMTIER_RATIO"
  printf 'memtier_data_size_bytes=%q\n' "$MEMTIER_DATA_SIZE"
  printf 'ebpf_micro_conditions=%q\n' \
    'xdp-filter xdp-forward sockfilter vfs'
  printf 'net_iface=%q\nnet_peer=%q\nforward_ifaces=%q\n' \
    "$NET_IFACE" "$NET_PEER" "$FORWARD_IFACES"
  printf 'xdp_mode=%q\ntraffic_seconds=%q\nvfs_read_count=%q\n' \
    "$XDP_MODE" "$TRAFFIC_SECONDS" "$VFS_READ_COUNT"
  printf 'ebpf_macro_conditions=%q\n' \
    'xdp-filter xdp-forward sockfilter'
  printf 'pts_profile=%q\npts_runs=%q\npts_command=%q\n' \
    "$PTS_PROFILE" "$PTS_RUNS" "$PTS_COMMAND"
  printf 'pts_nginx_connections=%q\nmacro_cooldown_seconds=%q\n' \
    "$PTS_NGINX_CONNECTIONS" "$MACRO_COOLDOWN_SECONDS"
  printf 'ekc_primitive_input=%q\n' "$EKC_PRIMITIVE_INPUT"
  if [ "$run_mode" = macb-only ]; then
    printf 'macb_runner=%q\nmacb_interface=%q\n' \
      "$MACB_RUNNER" "$MACB_IFACE"
    printf 'macb_bind_ip=%q\nmacb_wait_mode=%q\nmacb_server_seconds=%q\n' \
      "$MACB_BIND_IP" "$MACB_WAIT_MODE" "$MACB_SERVER_SECONDS"
  fi
} >"$out/run-manifest.env"

extract_child_result() {
  local log="$1" result
  result="$(sed -n 's/^\[bench\] 완료: //p' "$log" | tail -n 1)"
  [ -n "$result" ] || die "shared runner result path를 찾지 못했습니다: $log"
  [ -d "$result" ] && [ ! -L "$result" ] ||
    die "shared runner result가 실제 directory가 아닙니다: $result"
  [ -r "$result/summary.txt" ] ||
    die "shared runner summary가 없습니다: $result/summary.txt"
  printf '%s\n' "$result"
}

extract_macb_result() {
  local log="$1" result
  result="$(sed -n 's/^\[bench\] MACB server 결과: //p' "$log" | tail -n 1)"
  [ -n "$result" ] || die "MACB server result path를 찾지 못했습니다: $log"
  [ -d "$result" ] && [ ! -L "$result" ] ||
    die "MACB server result가 실제 directory가 아닙니다: $result"
  [ -r "$result/summary.txt" ] ||
    die "MACB server summary가 없습니다: $result/summary.txt"
  grep -Fxq 'status=completed' "$result/run.status" ||
    die "MACB server result가 완료 상태가 아닙니다: $result/run.status"
  grep -Fxq 'status=completed' "$result/session.status" ||
    die "MACB server session이 완료 상태가 아닙니다: $result/session.status"
  printf '%s\n' "$result"
}

run_shared_benchmark() {
  local result_key="$1" label="$2" log status
  shift 2
  log="$out/$result_key-runner.log"
  current_step=$((current_step + 1))
  printf '\n[EKC 벤치 %s/%s] 시작: %s\n' \
    "$current_step" "$total_steps" "$label"
  set +e
  "$@" >"$log" 2>&1
  status=$?
  set -e
  cat "$log"
  [ "$status" -eq 0 ] ||
    die "shared $label runner 실패(status=$status)"
}

run_macb_benchmark() {
  local log="$out/macb-runner.log" status
  current_step=$((current_step + 1))
  printf '\n[EKC 벤치 %s/%s] 시작: MACB 외부 memcached\n' \
    "$current_step" "$total_steps"
  # MACB는 외부 client가 끝난 뒤 board에서 Enter를 받아야 한다. READY와
  # prompt만 즉시 보이도록 tee를 사용하고, 측정 중 polling은 추가하지 않는다.
  set +e
  "$MACB_RUNNER" 2>&1 | tee "$log"
  status=${PIPESTATUS[0]}
  set -e
  [ "$status" -eq 0 ] ||
    die "shared MACB server runner 실패(status=$status)"
}

fio_result=""
memcached_result=""
primitive_result=""
macb_result=""
micro_results=()
macro_results=()
case "$run_mode" in
  all|fio-only)
  stage=fio
  run_shared_benchmark fio fio "$FIO_RUNNER"
  fio_result="$(extract_child_result "$out/fio-runner.log")"
  printf 'fio_result=%q\n' "$fio_result" >>"$out/run-manifest.env"
  ;;
esac

case "$run_mode" in
  all|veth-only)
  stage=memcached
  run_shared_benchmark memcached memcached "$MEMCACHED_RUNNER"
  memcached_result="$(extract_child_result "$out/memcached-runner.log")"
  printf 'memcached_result=%q\n' "$memcached_result" >>"$out/run-manifest.env"
  ;;
esac

case "$run_mode" in
  all|ebmi-only)
  for condition in xdp-filter xdp-forward sockfilter vfs; do
    stage="ebpf-micro-$condition"
    result_key="ebpf-micro-$condition"
    run_shared_benchmark "$result_key" "eBPF Micro: $condition" \
      "$MICRO_RUNNER" "$condition"
    result="$(extract_child_result "$out/$result_key-runner.log")"
    manifest_condition="${condition//-/_}"
    printf 'ebpf_micro_%s_result=%q\n' "$manifest_condition" "$result" \
      >>"$out/run-manifest.env"
    micro_results+=("$condition|$result")
  done
  ;;
esac

case "$run_mode" in
  all|ebma-only)
  for condition in xdp-filter xdp-forward sockfilter; do
    stage="ebpf-macro-$condition"
    result_key="ebpf-macro-$condition"
    run_shared_benchmark "$result_key" "eBPF Macro: $condition" \
      env PTS_NGINX_CONNECTIONS="$PTS_NGINX_CONNECTIONS" \
      "$MACRO_RUNNER" "$condition"
    result="$(extract_child_result "$out/$result_key-runner.log")"
    manifest_condition="${condition//-/_}"
    printf 'ebpf_macro_%s_result=%q\n' "$manifest_condition" "$result" \
      >>"$out/run-manifest.env"
    macro_results+=("$condition|$result")
  done
  ;;
esac

case "$run_mode" in
  all|primitive-only)
    stage=ekc-primitive
    run_shared_benchmark ekc-primitive "EKC Primitive" "$PRIMITIVE_RUNNER"
    primitive_result="$(extract_child_result "$out/ekc-primitive-runner.log")"
    printf 'ekc_primitive_result=%q\n' "$primitive_result" \
      >>"$out/run-manifest.env"
    ;;
  macb-only)
    stage=macb
    run_macb_benchmark
    macb_result="$(extract_macb_result "$out/macb-runner.log")"
    printf 'macb_server_result=%q\n' "$macb_result" \
      >>"$out/run-manifest.env"
    ;;
esac

stage=summary
{
  printf 'EKC benchmark\n'
  printf 'kernel: %s\n' "$(uname -r)"
  printf 'requested clock: %s kHz (setfreq applied once)\n' \
    "$EKC_CANONICAL_CPU_KHZ"
  printf 'run_mode=%s\n' "$run_mode"
  printf 'transcript_log=%s\n' "$run_summary"
  if [ -n "$fio_result" ]; then
    printf 'fio_result=%s\n' "$fio_result"
    cat "$fio_result/summary.txt"
  fi
  if [ -n "$memcached_result" ]; then
    printf 'memcached_result=%s\n\n' "$memcached_result"
    cat "$memcached_result/summary.txt"
  fi
  if [ "${#micro_results[@]}" -gt 0 ]; then
    printf '\n\neBPF Micro\n'
    for entry in "${micro_results[@]}"; do
      condition="${entry%%|*}"
      result="${entry#*|}"
      printf '\n[%s]\n' "$condition"
      cat "$result/summary.txt"
    done
  fi
  if [ "${#macro_results[@]}" -gt 0 ]; then
    printf '\n\neBPF Macro: PTS Nginx\n'
    for entry in "${macro_results[@]}"; do
      condition="${entry%%|*}"
      result="${entry#*|}"
      printf '\n[%s]\n' "$condition"
      cat "$result/summary.txt"
    done
  fi
  if [ -n "$primitive_result" ]; then
    printf '\n\nEKC Primitive\n'
    printf 'result=%s\n\n' "$primitive_result"
    cat "$primitive_result/summary.txt"
  fi
  if [ -n "$macb_result" ]; then
    printf '\n\nMACB external memcached\n'
    printf 'server_result=%s\n\n' "$macb_result"
    cat "$macb_result/summary.txt"
    printf '\nexternal client command: ./run.sh BOARD_IP from its copy of bench_memclient\n'
    printf '\nexternal client result: results/macb-client/ in the client checkout\n'
  fi
} >"$out/summary.txt"

mark_result_complete "$out"
completed=1
trap - EXIT
printf '\n'
cat "$out/summary.txt"
note "EKC 완료: $out"
