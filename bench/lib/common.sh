#!/usr/bin/env bash

BENCH_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
_bench_config_vars=(
  KERNEL_VARIANT KERNEL_BUILD_LABEL UBOOT_BUILD_LABEL PTS_BPF_BUILD_EXPECTED
  DEPS_ROOT DEPS_SRC RESULT_ROOT SPEC_ROOT
  RUNS CPU_FREQ_MHZ CPU_ONLINE_EXPECTED FIO_RUNTIME FIO_BS
  NET_IFACE NET_PEER FORWARD_IFACES XDP_MODE NETPERF
  TRAFFIC_SECONDS VFS_READ_COUNT VFS_READ_REPEATS VFS_FUNCLATENCY
  MEMCACHED_PORT MEMCACHED_MEMORY_MB MEMTIER_THREADS
  MEMTIER_CLIENTS MEMTIER_REQUESTS MEMTIER_RATIO MEMTIER_DATA_SIZE
  MACB_IFACE MACB_BIND_IP MACB_CLIENT_IFACE MACB_EXPECTED_LINK_SPEED_MBPS
  MACB_WAIT_MODE MACB_SERVER_SECONDS
  PTS_PROFILE PTS_RUNS PTS_COMMAND PTS_NGINX_CONNECTIONS
  MACRO_COOLDOWN_SECONDS PTS_USER
  SPEC_CONFIG SPEC_TUNE SPEC_COPIES LMBENCH_ROOT PHORONIX_ROOT
  LIBBPF_BOOTSTRAP XDP_TOOLS_ROOT PTS_BIN XDP_FILTER_BIN
  XDP_FORWARD_BIN XDP_LOADER_BIN SOCKFILTER_BIN MEMTIER_BIN BPFT
)
declare -A _bench_env_overrides=()
for _bench_name in "${_bench_config_vars[@]}"; do
  if [[ -v "$_bench_name" ]]; then
    _bench_env_overrides["$_bench_name"]="${!_bench_name}"
  fi
done
if [ "${_bench_x86_legacy:-0}" = 1 ]; then
  RUNS=1000
  TRAFFIC_SECONDS=5
  CPU_FREQ_MHZ=0
  CPU_ONLINE_EXPECTED="$(< /sys/devices/system/cpu/online)"
  if [ "$(x86_cpu_vendor)" = AuthenticAMD ]; then
    CPU_FREQ_MHZ=3700
  fi
fi
# shellcheck source=../config.env
source "$BENCH_ROOT/config.env"
if [ -f "$BENCH_ROOT/config.local.env" ]; then
  # shellcheck source=/dev/null
  source "$BENCH_ROOT/config.local.env"
fi
for _bench_name in "${!_bench_env_overrides[@]}"; do
  printf -v "$_bench_name" '%s' "${_bench_env_overrides[$_bench_name]}"
done
unset _bench_name _bench_config_vars _bench_env_overrides
_bench_x86_profile=0
_bench_x86_frequency_control=external

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
note() { printf '[bench] %s\n' "$*"; }
need() { command -v "$1" >/dev/null 2>&1 || die "필요한 명령이 없습니다: $1"; }
need_root() { [ "$(id -u)" -eq 0 ] || die "sudo로 실행하세요."; }

enable_x86_benchmark_profile() {
  [ "$(uname -m)" = x86_64 ] || die "This benchmark profile requires x86-64."
  _bench_x86_profile=1
  if [ "${_bench_x86_legacy:-0}" != 1 ] && [ "$RESULT_ROOT" = "$BENCH_ROOT/results" ]; then
    RESULT_ROOT="$BENCH_ROOT/results-x86"
  fi
}

running_x86_kernel_config() {
  local config="/boot/config-$(uname -r)"
  if [ -r /proc/config.gz ]; then
    printf '/proc/config.gz\n'
  elif [ -r "$config" ]; then
    printf '%s\n' "$config"
  else
    die "Cannot read the running kernel configuration from /proc/config.gz or $config."
  fi
}

require_micro_traffic_seconds() {
  # netperf parses -l as an int, and negative values select a byte count.
  [[ "$1" =~ ^[1-9][0-9]{0,8}$ ]] ||
    die "eBPF Micro 측정 시간은 1 이상 9자리 이하의 정수(초)여야 합니다: $1"
}

git_repo() {
  local path="$1"
  shift
  git -c "safe.directory=$path" -C "$path" "$@"
}

git_tree_state() {
  local path="$1"
  if ! git_repo "$path" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    printf 'unavailable\n'
  elif [ -n "$(git_repo "$path" status --porcelain --untracked-files=no 2>/dev/null)" ]; then
    printf 'dirty\n'
  else
    printf 'clean\n'
  fi
}

acquire_result_lock() {
  local requested="$1" lock parent before opened
  need flock
  case "$requested" in
    shared|exclusive) ;;
    *) die "잘못된 result lock mode입니다: $requested" ;;
  esac
  if [ -n "${BENCH_RESULT_LOCK_FD:-}" ]; then
    [ "${BENCH_RESULT_LOCK_MODE:-}" = "$requested" ] ||
      die "이미 다른 mode의 result lock을 보유하고 있습니다: current=${BENCH_RESULT_LOCK_MODE:-unknown} requested=$requested"
    return
  fi
  # External MACB client는 일반 사용자로 실행한다. /run/lock은 배포판에
  # 따라 root-only이므로 board/client 모두 bench tree의 0666 lock을 쓴다.
  lock="${BENCH_RESULT_LOCK_FILE:-$BENCH_ROOT/.pts-bench-results.lock}"
  [[ "$lock" = /* ]] || die "result lock path는 절대경로여야 합니다: $lock"
  parent="$(dirname -- "$lock")"
  [ -d "$parent" ] && [ ! -L "$parent" ] ||
    die "result lock parent가 실제 directory가 아닙니다: $parent"
  if [ ! -e "$lock" ]; then
    (
      umask 000
      set -o noclobber
      : >"$lock"
    ) 2>/dev/null || true
  fi
  [ -f "$lock" ] && [ ! -L "$lock" ] ||
    die "result lock file이 없거나 regular file이 아닙니다: $lock"
  chmod a+r "$lock" 2>/dev/null || true
  before="$(stat -Lc '%d:%i' -- "$lock")" ||
    die "result lock identity를 읽지 못했습니다: $lock"
  exec {BENCH_RESULT_LOCK_FD}<"$lock" ||
    die "result lock file을 열지 못했습니다: $lock"
  opened="$(stat -Lc '%d:%i' -- "/proc/$$/fd/$BENCH_RESULT_LOCK_FD")" || {
    exec {BENCH_RESULT_LOCK_FD}<&-
    unset BENCH_RESULT_LOCK_FD
    die "열린 result lock identity를 읽지 못했습니다: $lock"
  }
  if [ "$before" != "$opened" ] || [ -L "$lock" ] || [ ! -f "$lock" ]; then
    exec {BENCH_RESULT_LOCK_FD}<&-
    unset BENCH_RESULT_LOCK_FD
    die "result lock file이 여는 동안 바뀌었습니다: $lock"
  fi
  case "$requested" in
    shared)
      flock -n -s "$BENCH_RESULT_LOCK_FD" || {
        exec {BENCH_RESULT_LOCK_FD}<&-
        unset BENCH_RESULT_LOCK_FD
        die "result archive가 실행 중이어서 새 benchmark를 시작하지 않습니다."
      }
      ;;
    exclusive)
      flock -n -x "$BENCH_RESULT_LOCK_FD" || {
        exec {BENCH_RESULT_LOCK_FD}<&-
        unset BENCH_RESULT_LOCK_FD
        die "benchmark result writer가 실행 중이어서 archive를 만들지 않습니다."
      }
      ;;
  esac
  BENCH_RESULT_LOCK_MODE="$requested"
}

acquire_result_writer_lock() {
  acquire_result_lock shared
}

acquire_result_archive_lock() {
  acquire_result_lock exclusive
}

release_result_lock() {
  if [ -n "${BENCH_RESULT_LOCK_FD:-}" ]; then
    flock -u "$BENCH_RESULT_LOCK_FD" 2>/dev/null || true
    exec {BENCH_RESULT_LOCK_FD}<&-
  fi
  unset BENCH_RESULT_LOCK_FD BENCH_RESULT_LOCK_MODE
}

require_local_path() {
  local path="$1" fs
  need findmnt
  fs="$(findmnt -T "$path" -n -o FSTYPE 2>/dev/null || true)"
  [ -n "$fs" ] || die "filesystem type을 확인하지 못했습니다: $path"
  case "$fs" in
    nfs|nfs4|cifs)
      die "벤치 I/O 또는 NIC unload에 원격 filesystem을 사용할 수 없습니다: path=$path fstype=$fs"
      ;;
  esac
}

resolve_local_module_file() {
  local module="$1" reported canonical
  need modinfo
  need readlink
  reported="$(modinfo -n "$module")" ||
    die "현재 kernel의 module을 찾지 못했습니다: $module"
  canonical="$(readlink -f -- "$reported")" ||
    die "module 파일의 canonical path를 얻지 못했습니다: module=$module path=$reported"
  [ -f "$canonical" ] ||
    die "module 파일이 없거나 regular file이 아닙니다: module=$module path=$canonical"
  require_local_path "$canonical"
  printf '%s\n' "$canonical"
}

require_local_module_file() {
  resolve_local_module_file "$1" >/dev/null
}

module_file_identity() {
  local path="$1"
  need python3
  python3 - "$path" <<'PY'
import os
import stat
import sys

path = sys.argv[1]
info = os.stat(path, follow_symlinks=False)
if not stat.S_ISREG(info.st_mode):
    raise SystemExit(f"not a regular file: {path}")
print(f"{info.st_dev}:{info.st_ino}:{info.st_size}:{info.st_mtime_ns}")
PY
}

capture_module_metadata_file() {
  local out="$1" module="$2" path="$3" safe
  safe="${module//-/_}"
  mkdir -p "$out/modules"
  modinfo "$module" >"$out/modules/$safe.modinfo.txt" 2>&1 ||
    die "module 정보를 읽지 못했습니다: $module"
  sha256sum "$path" |
    awk -v name="$(basename "$path")" '{print $1 "  " name}' \
    >"$out/modules/$safe.sha256"
}

capture_module_metadata() {
  local out="$1" module path
  shift
  for module in "$@"; do
    path="$(resolve_local_module_file "$module")"
    capture_module_metadata_file "$out" "$module" "$path"
  done
}

capture_cpufreq_snapshot() {
  local destination="$1" cpufreq field
  : >"$destination"
  for cpufreq in /sys/devices/system/cpu/cpu[0-9]*/cpufreq; do
    [ -d "$cpufreq" ] || continue
    for field in scaling_driver scaling_governor scaling_min_freq \
      scaling_max_freq scaling_cur_freq; do
      [ -r "$cpufreq/$field" ] &&
        printf '%s/%s=%s\n' \
          "$cpufreq" "$field" "$(cat "$cpufreq/$field")" >>"$destination"
    done
  done
  if [ "$_bench_x86_profile" -eq 1 ]; then
    for cpufreq in /sys/devices/system/cpu/online \
      /sys/devices/system/cpu/intel_pstate/no_turbo \
      /sys/devices/system/cpu/cpufreq/{boost,policy*/boost}; do
      if [ -r "$cpufreq" ]; then
        printf '%s=%s\n' "$cpufreq" "$(cat "$cpufreq")" >>"$destination"
      fi
    done
  fi
  [ -s "$destination" ] || printf 'unavailable\n' >"$destination"
}

resolve_board_frequency_khz() {
  local requested available candidate nearest="" nearest_delta="" freq delta
  requested=$((CPU_FREQ_MHZ * 1000))
  available="$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_available_frequencies 2>/dev/null || true)"
  [ -n "$available" ] || {
    printf '%s\n' "$requested"
    return
  }
  for freq in $available; do
    delta=$((freq > requested ? freq - requested : requested - freq))
    if [ -z "$nearest_delta" ] || [ "$delta" -lt "$nearest_delta" ]; then
      nearest="$freq"
      nearest_delta="$delta"
    fi
  done
  candidate="$nearest"
  [ "$nearest_delta" -le $((requested / 100)) ] ||
    die "${CPU_FREQ_MHZ}MHz에 1% 이내인 OPP가 없습니다. available(kHz): $available"
  printf '%s\n' "$candidate"
}

kernel_release_variant_hint() {
  local rel
  rel="$(uname -r | tr '[:upper:]' '[:lower:]')"
  case "$rel" in
    *ekc*) printf 'ekc\n' ;;
    *pts_mod*|*pts-mod*) printf 'pts_mod\n' ;;
    *pts_bpf*|*pts-bpf*) printf 'pts_bpf\n' ;;
    *pts*) printf 'pts\n' ;;
    *-org*|*_org*) printf 'org\n' ;;
    *-native*|*_native*)
      [ "$_bench_x86_profile" -eq 1 ] || return 1
      printf 'org\n'
      ;;
    *) return 1 ;;
  esac
}

detect_variant() {
  kernel_release_variant_hint ||
    die "uname -r에서 kernel variant를 판별할 수 없습니다. org kernel이면 KERNEL_VARIANT=org를 명시하세요: $(uname -r)"
}

variant() {
  local configured="$KERNEL_VARIANT" hinted=""
  if [ "$configured" = auto ]; then
    detect_variant
    return
  fi
  case "$configured" in
    org|pts|pts_mod|pts_bpf|ekc) ;;
    *) die "잘못된 KERNEL_VARIANT: $configured" ;;
  esac
  if [ "$configured" = ekc ]; then
    printf 'ekc\n'
    return
  fi
  hinted="$(kernel_release_variant_hint || true)"
  if [ -n "$hinted" ] && [ "$configured" != "$hinted" ]; then
    die "KERNEL_VARIANT가 uname -r과 다릅니다: configured=$configured detected=$hinted uname=$(uname -r)"
  fi
  printf '%s\n' "$configured"
}

validate_variant() {
  variant >/dev/null
}

kernel_config_symbol_value() {
  local symbol="$1" config="${2:-/proc/config.gz}"
  [[ "$symbol" =~ ^CONFIG_[A-Z0-9_]+$ ]] ||
    die "잘못된 kernel config symbol입니다: $symbol"
  [ -r "$config" ] || die "kernel config를 읽을 수 없습니다: $config"
  if [[ "$config" = *.gz ]]; then
    gzip -cd -- "$config"
  else
    cat -- "$config"
  fi |
    awk -v symbol="$symbol" '
      !found && $0 == "# " symbol " is not set" {
        print "n"
        found = 1
      }
      !found && index($0, symbol "=") == 1 {
        print substr($0, length(symbol) + 2)
        found = 1
      }
      END { if (!found) print "absent" }
    '
}

require_kernel_config_y() {
  local config="$1" symbol value
  shift
  [ "$#" -gt 0 ] || die "확인할 kernel config symbol이 없습니다."
  for symbol in "$@"; do
    value="$(kernel_config_symbol_value "$symbol" "$config")"
    [ "$value" = y ] ||
      die "필수 kernel config가 활성화되지 않았습니다: $symbol=$value (필요: y)"
  done
}

kernel_config_matches_variant() {
  local expected="$1" config="${2:-/proc/config.gz}"
  local pts lkm bpf
  case "$expected" in
    ekc) return 0 ;;
    org|pts|pts_mod|pts_bpf) ;;
    *) die "잘못된 kernel variant contract입니다: $expected" ;;
  esac
  pts="$(kernel_config_symbol_value CONFIG_PTS "$config")"
  lkm="$(kernel_config_symbol_value CONFIG_PTS_LKM "$config")"
  bpf="$(kernel_config_symbol_value CONFIG_PTS_BPF "$config")"
  case "$expected" in
    org)
      [[ "$pts" != y && "$pts" != m ]]
      ;;
    pts)
      [[ "$pts" = y || "$pts" = m ]] &&
        [[ "$lkm" != y && "$lkm" != m ]] &&
        [[ "$bpf" != y && "$bpf" != m ]]
      ;;
    pts_mod)
      [[ "$pts" = y || "$pts" = m ]] &&
        [[ "$lkm" = y || "$lkm" = m ]] &&
        [[ "$bpf" != y && "$bpf" != m ]]
      ;;
    pts_bpf)
      [[ "$pts" = y || "$pts" = m ]] &&
        [[ "$bpf" = y || "$bpf" = m ]]
      ;;
  esac
}

ekc_driver_status_value() {
  local key="$1" status="${2:-/sys/kernel/ekc_a64_driver/status}"
  [[ "$key" =~ ^[a-z][a-z0-9_]*$ ]] ||
    die "잘못된 EKC driver status key입니다: $key"
  [ -r "$status" ] || return 1
  awk -v wanted="$key" '
    {
      for (i = 1; i <= NF; i++) {
        if (index($i, wanted "=") == 1) {
          count++
          value = substr($i, length(wanted) + 2)
        }
      }
    }
    END {
      if (count != 1 || value == "") exit 1
      print value
    }
  ' "$status"
}

require_kernel_variant_contract() {
  local config="${1:-/proc/config.gz}" expected pts lkm bpf build
  expected="$(variant)"
  # EKC images expose several implementation/status formats while keeping the
  # same comparison workload.  Do not gate EKC measurements on a particular
  # CONFIG_PTS combination or /sys status string; capture whatever identity is
  # available in result metadata instead.
  [ "$expected" != ekc ] || return 0
  if [[ "$_bench_x86_profile" -eq 1 && "$expected" = pts_bpf &&
        -n "${PTS_BPF_BUILD_EXPECTED:-}" ]]; then
    build="$(uname -v)"
    [ "$build" = "$PTS_BPF_BUILD_EXPECTED" ] ||
      die "Boot the requested PTS_BPF build. Running: $build. Requested: $PTS_BPF_BUILD_EXPECTED."
  fi
  [ -r "$config" ] ||
    die "실행 kernel contract 검증에 필요한 $config 파일이 없습니다."
  if kernel_config_matches_variant "$expected" "$config"; then
    return
  fi
  pts="$(kernel_config_symbol_value CONFIG_PTS "$config")"
  lkm="$(kernel_config_symbol_value CONFIG_PTS_LKM "$config")"
  bpf="$(kernel_config_symbol_value CONFIG_PTS_BPF "$config")"
  die "kernel config가 variant contract와 다릅니다: variant=$expected CONFIG_PTS=$pts CONFIG_PTS_LKM=$lkm CONFIG_PTS_BPF=$bpf"
}

assert_no_xdp_attachment() {
  local iface="$1" net_json xdp_count
  [ -n "$iface" ] || die "XDP interface가 비어 있습니다."
  net_json="$(bpftool -j net show dev "$iface" 2>/dev/null)" ||
    die "XDP interface를 확인하지 못했습니다: $iface"
  jq -e '
    type == "array" and length > 0 and
    all(.[]; type == "object" and has("xdp") and (.xdp | type == "array"))
  ' <<<"$net_json" >/dev/null ||
    die "bpftool net JSON 형식이 예상과 다릅니다: interface=$iface"
  xdp_count="$(jq -r '[.[].xdp[]?] | length' <<<"$net_json")"
  if [ "$xdp_count" -ne 0 ]; then
    die "기존 XDP attachment를 덮어쓰지 않습니다: interface=$iface state=$net_json"
  fi
}

assert_bpf_program_names_absent() {
  local snapshot="$1" name
  shift
  jq -e 'type == "array"' "$snapshot" >/dev/null ||
    die "bpftool prog JSON 형식이 예상과 다릅니다: $snapshot"
  for name in "$@"; do
    if jq -e --arg name "$name" 'any(.[]; .name == $name or .name == $name[:15])' \
      "$snapshot" >/dev/null; then
      die "기존 target-name BPF program이 남아 있습니다: name=$name snapshot=$snapshot"
    fi
  done
}

assert_recorded_bpf_programs_exact() {
  local snapshot="$1" targets="$2" name actual expected
  shift 2
  jq -e 'type == "array"' "$snapshot" >/dev/null ||
    die "bpftool prog JSON 형식이 예상과 다릅니다: $snapshot"
  [ -f "$targets" ] || die "BPF target 목록이 없습니다: $targets"
  for name in "$@"; do
    actual="$(
      jq -r --arg name "$name" '.[] | select(.name == $name or .name == $name[:15]) | .id' \
        "$snapshot" | sort -n | paste -sd, -
    )"
    expected="$(
      awk -F, -v name="$name" '$1 == name { print $2 }' "$targets" |
        sort -n | paste -sd, -
    )"
    [ "$actual" = "$expected" ] ||
      die "측정 중 benchmark BPF program 집합이 바뀌었습니다: name=$name expected=${expected:-none} actual=${actual:-none}"
  done
}

wait_recorded_bpf_programs_absent() {
  local snapshot="$1" targets="$2" attempts="${3:-50}" delay="${4:-0.1}"
  local attempt name id found
  [ -f "$targets" ] || die "BPF target 목록이 없습니다: $targets"
  [[ "$attempts" =~ ^[1-9][0-9]*$ ]] ||
    die "BPF cleanup 확인 횟수가 올바르지 않습니다: $attempts"
  for attempt in $(seq 1 "$attempts"); do
    bpftool -j prog show >"$snapshot"
    jq -e 'type == "array"' "$snapshot" >/dev/null ||
      die "bpftool prog JSON 형식이 예상과 다릅니다: $snapshot"
    found=0
    while IFS=, read -r name id; do
      [ "$name" != prog_name ] || continue
      [[ "$id" =~ ^[0-9]+$ ]] ||
        die "BPF target ID가 숫자가 아닙니다: name=$name id=$id"
      if jq -e --argjson id "$id" 'any(.[]; .id == $id)' \
        "$snapshot" >/dev/null; then
        found=1
        break
      fi
    done <"$targets"
    [ "$found" -eq 1 ] || return 0
    [ "$attempt" -eq "$attempts" ] || sleep "$delay"
  done
  return 1
}

xdp_program_attachment_id() {
  local iface="$1" expected_id="$2" expected_name="$3" single_component="${4:-0}"
  local net_json attached_id attached_prog target_prog loader_status
  [[ "$expected_id" =~ ^[0-9]+$ ]] ||
    die "XDP program ID가 숫자가 아닙니다: $expected_id"
  net_json="$(bpftool -j net show dev "$iface" 2>/dev/null)" ||
    die "XDP interface를 확인하지 못했습니다: $iface"
  jq -e '
    type == "array" and length > 0 and
    all(.[]; type == "object" and has("xdp") and (.xdp | type == "array")) and
    ([.[].xdp[]?] | length) == 1 and
    ([.[].xdp[]?][0].id | type) == "number" and
    ([.[].xdp[]?][0].id | floor) == [.[].xdp[]?][0].id and
    [.[].xdp[]?][0].id > 0
  ' <<<"$net_json" >/dev/null ||
    die "측정 중 XDP attachment가 없거나 여러 개입니다: interface=$iface state=$net_json"
  attached_id="$(jq -r '[.[].xdp[]?][0].id' <<<"$net_json")"
  target_prog="$(bpftool -j prog show id "$expected_id" 2>/dev/null)" ||
    die "측정 target XDP component를 찾지 못했습니다: name=$expected_name id=$expected_id"
  jq -e --argjson id "$expected_id" --arg name "$expected_name" '
    (if type == "array" and length == 1 then .[0]
     elif type == "object" then .
     else error("expected one target program")
     end) |
    .id == $id and .name == $name
  ' <<<"$target_prog" >/dev/null ||
    die "측정 target XDP component identity가 바뀌었습니다: name=$expected_name id=$expected_id"

  # libxdp 기본 경로는 NIC에 dispatcher를 붙이고 실제 측정 program을
  # component chain에 둔다. direct attach와 dispatcher chain을 모두 검증한다.
  if [ "$attached_id" != "$expected_id" ]; then
    attached_prog="$(bpftool -j prog show id "$attached_id" 2>/dev/null)" ||
      die "NIC에 붙은 XDP dispatcher를 찾지 못했습니다: interface=$iface id=$attached_id"
    jq -e --argjson id "$attached_id" '
      (if type == "array" and length == 1 then .[0]
       elif type == "object" then .
       else error("expected one attached program")
       end) |
      .id == $id and .name == "xdp_dispatcher"
    ' <<<"$attached_prog" >/dev/null ||
      die "NIC top-level XDP program이 target도 libxdp dispatcher도 아닙니다: interface=$iface id=$attached_id"
    [ -x "$XDP_LOADER_BIN" ] ||
      die "libxdp component membership 검증용 xdp-loader가 없습니다: $XDP_LOADER_BIN"
    loader_status="$("$XDP_LOADER_BIN" status "$iface" 2>&1)" ||
      die "xdp-loader status 실패: interface=$iface"
    awk -v id="$expected_id" -v single="$single_component" '
      $1 == "=>" { count++; if ($4 == id) found++ }
      END { exit found != 1 || (single && count != 1) }
    ' <<<"$loader_status" ||
      die "target program이 interface의 libxdp component chain에 정확히 한 번 있지 않습니다: interface=$iface name=$expected_name id=$expected_id status=$loader_status"
  fi
  printf '%s\n' "$attached_id"
}

assert_xdp_program_attached() {
  xdp_program_attachment_id "$@" >/dev/null
}

mark_result_started() {
  local out="$1"
  [ -d "$out" ] && [ ! -L "$out" ] ||
    die "result directory가 없거나 symlink입니다: $out"
  {
    printf 'status=incomplete\n'
    printf 'started_at=%s\n' "$(date --iso-8601=ns)"
    printf 'pid=%s\n' "$$"
  } >"$out/run.status"
}

assert_regular_result_tree() {
  local out="$1" special
  [ -d "$out" ] && [ ! -L "$out" ] ||
    die "result directory가 없거나 symlink입니다: $out"
  special="$(find "$out" -mindepth 1 ! -type f ! -type d -print -quit)" ||
    die "result tree를 안전하게 검사하지 못했습니다: $out"
  [ -z "$special" ] ||
    die "result에는 regular file과 directory만 허용합니다: $special"
}

mark_result_complete() {
  local out="$1" started_at current_status status_tmp checksum_tmp special
  assert_regular_result_tree "$out"
  current_status="$(awk -F= '$1 == "status" { print $2 }' \
    "$out/run.status" 2>/dev/null || true)"
  [ "$current_status" = incomplete ] ||
    die "completed로 바꿀 result의 현재 상태가 incomplete가 아닙니다: ${current_status:-missing}"
  started_at="$(awk -F= '$1 == "started_at" {print substr($0, index($0, "=") + 1)}' \
    "$out/run.status" 2>/dev/null || true)"
  [ -n "$started_at" ] || die "result 시작 marker가 없습니다: $out/run.status"
  checksum_tmp="$out/result-files.sha256.tmp.$$"
  if ! (
    cd "$out" || exit
    find . -type f \
      ! -path ./run.status \
      ! -path ./result-files.sha256 \
      ! -path './result-files.sha256.tmp.*' \
      -print0 |
      sort -z |
      xargs -0 -r sha256sum
  ) >"$checksum_tmp"; then
    rm -f -- "$checksum_tmp"
    die "result checksum manifest 생성에 실패했습니다: $out"
  fi
  if [ ! -s "$checksum_tmp" ]; then
    rm -f -- "$checksum_tmp"
    die "완료할 result에 checksum 대상 파일이 하나도 없습니다: $out"
  fi
  special="$(find "$out" -mindepth 1 ! -type f ! -type d -print -quit)" || {
    rm -f -- "$checksum_tmp"
    die "checksum 후 result tree를 다시 검사하지 못했습니다: $out"
  }
  if [ -n "$special" ]; then
    rm -f -- "$checksum_tmp"
    die "checksum 중 non-regular result node가 생겼습니다: $special"
  fi
  if ! mv "$checksum_tmp" "$out/result-files.sha256"; then
    rm -f -- "$checksum_tmp"
    die "result checksum manifest 게시에 실패했습니다: $out"
  fi
  status_tmp="$out/run.status.tmp.$$"
  if ! {
    printf 'status=completed\n'
    printf 'started_at=%s\n' "$started_at"
    printf 'completed_at=%s\n' "$(date --iso-8601=ns)"
    printf 'pid=%s\n' "$$"
  } >"$status_tmp"; then
    rm -f -- "$status_tmp"
    die "completed result status 생성에 실패했습니다: $out"
  fi
  if ! mv "$status_tmp" "$out/run.status"; then
    rm -f -- "$status_tmp"
    die "completed result status 게시에 실패했습니다: $out"
  fi
}

new_result_dir() {
  local bench="$1" condition="${2:-default}" stamp parent out
  validate_variant
  case "$bench:$condition" in
    *[!A-Za-z0-9_.:-]*|*..*|.:*|*:.)
      die "result path segment가 안전하지 않습니다: bench=$bench condition=$condition"
      ;;
  esac
  stamp="$(date +%Y%m%d-%H%M%S-%N)"
  parent="$RESULT_ROOT/$bench/$(variant)/$condition"
  out="$parent/$stamp"
  mkdir -p "$parent" || die "result parent 생성 실패: $parent"
  require_local_path "$parent"
  mkdir "$out" || die "이미 존재하거나 생성할 수 없는 result directory: $out"
  mark_result_started "$out"
  printf '%s\n' "$out"
}

capture_bench_checksums() {
  local out="$1" file
  (
    cd "$BENCH_ROOT" || exit
    while IFS= read -r -d '' file; do
      sha256sum "$file"
    done < <(
      find . \
        \( -path ./dependencies/src -o -path ./dependencies/build -o \
           -path ./results -o -path ./results.quarantine -o \
           -path ./results-x86 -o \
           -path ./archive \) -prune -o \
        ! -path ./.pts-bench-results.lock \
        -type f -print0 | sort -z
    )
  ) >"$out/bench-files.sha256"
}

capture_dependency_binary_checksums() {
  local out="$1" label path canonical os file rel
  : >"$out/dependency-binaries.sha256"
  : >"$out/dependency-files.tsv"
  while IFS='|' read -r label path; do
    [ -f "$path" ] || continue
    canonical="$(readlink -f -- "$path")" ||
      die "dependency canonical path를 얻지 못했습니다: label=$label path=$path"
    [ -f "$canonical" ] ||
      die "dependency가 regular file이 아닙니다: label=$label path=$canonical"
    case "$canonical" in
      *$'\n'*|*$'\t'*)
        die "dependency path에 newline/tab을 허용하지 않습니다: $canonical"
        ;;
    esac
    printf '%s  %s\n' "$(sha256sum "$canonical" | awk '{print $1}')" "$label" \
      >>"$out/dependency-binaries.sha256"
    printf '%s\t%s\n' "$label" "$canonical" \
      >>"$out/dependency-files.tsv"
  done <<EOF
phoronix-test-suite|$PTS_BIN
xdp-filter|$XDP_FILTER_BIN
xdp-forward|$XDP_FORWARD_BIN
xdp-loader|$XDP_LOADER_BIN
sockfilter|$SOCKFILTER_BIN
memtier_benchmark|$MEMTIER_BIN
EOF
  if [ -d "$LMBENCH_ROOT/src" ]; then
    os="$(cd "$LMBENCH_ROOT/src" && ../scripts/os 2>/dev/null || true)"
    if [ -n "$os" ] && [ -d "$LMBENCH_ROOT/bin/$os" ]; then
      while IFS= read -r -d '' file; do
        rel="${file#"$LMBENCH_ROOT/bin/$os/"}"
        canonical="$(readlink -f -- "$file")" ||
          die "LMBench executable canonical path를 얻지 못했습니다: $file"
        printf '%s  lmbench/%s\n' \
          "$(sha256sum "$canonical" | awk '{print $1}')" "$rel" \
          >>"$out/dependency-binaries.sha256"
        printf 'lmbench/%s\t%s\n' "$rel" "$canonical" \
          >>"$out/dependency-files.tsv"
      done < <(
        find "$LMBENCH_ROOT/bin/$os" -type f -perm /111 -print0 | sort -z
      )
    fi
  fi
}

capture_ekc_driver_metadata() {
  local out="$1" status="${2:-/sys/kernel/ekc_a64_driver/status}"
  local snapshot digest implementation actual_driver_io pts
  [ "$(variant)" = ekc ] || return 0
  if [ ! -r "$status" ]; then
    {
      printf 'ekc_driver_status_path=%s\n' "$status"
      printf 'ekc_driver_status_snapshot=unavailable\n'
      printf 'ekc_driver_status_sha256=unavailable\n'
      printf 'ekc_driver_implementation=missing\n'
      printf 'ekc_driver_actual_driver_io=missing\n'
      printf 'ekc_driver_pts=missing\n'
    } >>"$out/metadata.txt"
    return 0
  fi
  snapshot="$out/ekc-driver-status.txt"
  cp -- "$status" "$snapshot" ||
    die "EKC driver status snapshot 저장 실패: $status"
  digest="$(sha256sum -- "$snapshot" | awk '{print $1}')"
  [[ "$digest" =~ ^[0-9a-f]{64}$ ]] ||
    die "EKC driver status SHA-256 결과가 잘못됐습니다: $snapshot"
  printf '%s  ekc-driver-status.txt\n' "$digest" \
    >"$out/ekc-driver-status.txt.sha256"
  implementation="$(ekc_driver_status_value implementation "$snapshot" || true)"
  actual_driver_io="$(ekc_driver_status_value actual_driver_io "$snapshot" || true)"
  pts="$(ekc_driver_status_value pts "$snapshot" || true)"
  {
    printf 'ekc_driver_status_path=%s\n' "$status"
    printf 'ekc_driver_status_snapshot=ekc-driver-status.txt\n'
    printf 'ekc_driver_status_sha256=%s\n' "$digest"
    printf 'ekc_driver_implementation=%s\n' "${implementation:-missing}"
    printf 'ekc_driver_actual_driver_io=%s\n' "${actual_driver_io:-missing}"
    printf 'ekc_driver_pts=%s\n' "${pts:-missing}"
  } >>"$out/metadata.txt"
}

capture_metadata() {
  local out="$1" kernel_config="${2:-/proc/config.gz}"
  tr '\0' ' ' <"/proc/$$/cmdline" >"$out/invocation.txt" 2>/dev/null || true
  printf '\n' >>"$out/invocation.txt"
  printf 'cwd=%q\nuid=%q\neuid=%q\n' "$PWD" "$(id -u)" "$EUID" >>"$out/invocation.txt"
  {
    printf 'timestamp=%s\n' "$(date --iso-8601=seconds)"
    printf 'kernel_variant=%s\n' "$(variant)"
    printf 'kernel_build_label=%s\n' "$KERNEL_BUILD_LABEL"
    printf 'uboot_build_label=%s\n' "$UBOOT_BUILD_LABEL"
    printf 'uname=%s\n' "$(uname -a)"
    printf 'hostname=%s\n' "$(hostname)"
    printf 'device_tree_model=%s\n' "$(tr '\0' ' ' </proc/device-tree/model 2>/dev/null || true)"
    printf 'u_boot_version=%s\n' "$(tr '\0' ' ' </proc/device-tree/chosen/u-boot,version 2>/dev/null || true)"
    printf 'cmdline=%s\n' "$(tr '\n' ' ' </proc/cmdline)"
    printf 'git_pts=%s\n' "$(git_repo "$PHORONIX_ROOT" rev-parse HEAD 2>/dev/null || true)"
    printf 'git_pts_state=%s\n' "$(git_tree_state "$PHORONIX_ROOT")"
    printf 'git_xdp_tools=%s\n' "$(git_repo "$XDP_TOOLS_ROOT" rev-parse HEAD 2>/dev/null || true)"
    printf 'git_xdp_tools_state=%s\n' "$(git_tree_state "$XDP_TOOLS_ROOT")"
    printf 'git_libbpf_bootstrap=%s\n' "$(git_repo "$LIBBPF_BOOTSTRAP" rev-parse HEAD 2>/dev/null || true)"
    printf 'git_libbpf_bootstrap_state=%s\n' "$(git_tree_state "$LIBBPF_BOOTSTRAP")"
    printf 'git_lmbench=%s\n' "$(git_repo "$LMBENCH_ROOT" rev-parse HEAD 2>/dev/null || true)"
    printf 'git_lmbench_state=%s\n' "$(git_tree_state "$LMBENCH_ROOT")"
    printf 'git_memtier=%s\n' "$(git_repo "$(dirname "$MEMTIER_BIN")" rev-parse HEAD 2>/dev/null || true)"
    printf 'git_memtier_state=%s\n' "$(git_tree_state "$(dirname "$MEMTIER_BIN")")"
    printf 'package_python3_bpfcc=%s\n' "$(dpkg-query -W -f='${Version}' python3-bpfcc 2>/dev/null || true)"
    printf 'git_bench=%s\n' "$(git_repo "$BENCH_ROOT" rev-parse HEAD 2>/dev/null || true)"
    printf 'git_bench_state=%s\n' "$(git_tree_state "$BENCH_ROOT")"
    printf 'cpu_online=%s\n' "$(cat /sys/devices/system/cpu/online 2>/dev/null || true)"
    printf 'cpu0_scaling_cur_freq_khz=%s\n' "$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq 2>/dev/null || true)"
    printf 'uptime_seconds=%s\n' "$(cut -d' ' -f1 /proc/uptime 2>/dev/null || true)"
    if [ "$_bench_x86_profile" -eq 1 ]; then
      printf 'benchmark_profile=x86_64\ncpu_frequency_control=%s\n' \
        "${_bench_x86_frequency_control:-external}"
    fi
  } >"$out/metadata.txt"
  capture_ekc_driver_metadata "$out"
  cp "$BENCH_ROOT/config.env" "$out/config.env"
  {
    printf 'KERNEL_VARIANT=%q\n' "$(variant)"
    printf 'KERNEL_BUILD_LABEL=%q\n' "$KERNEL_BUILD_LABEL"
    printf 'UBOOT_BUILD_LABEL=%q\n' "$UBOOT_BUILD_LABEL"
    if [ "$_bench_x86_profile" -eq 1 ]; then
      printf 'PTS_BPF_BUILD_EXPECTED=%q\n' "${PTS_BPF_BUILD_EXPECTED:-}"
      if [ -n "${BPFT:-}" ]; then
        printf 'BPFT=%q\n' "$BPFT"
      fi
    fi
    printf 'RUNS=%q\n' "$RUNS"
    printf 'CPU_FREQ_MHZ=%q\n' "$CPU_FREQ_MHZ"
    printf 'CPU_ONLINE_EXPECTED=%q\n' "$CPU_ONLINE_EXPECTED"
    printf 'FIO_RUNTIME=%q\n' "$FIO_RUNTIME"
    printf 'FIO_BS=%q\n' "$FIO_BS"
    printf 'NET_IFACE=%q\n' "$NET_IFACE"
    printf 'NET_PEER=%q\n' "$NET_PEER"
    printf 'FORWARD_IFACES=%q\n' "$FORWARD_IFACES"
    printf 'XDP_MODE=%q\n' "$XDP_MODE"
    printf 'TRAFFIC_SECONDS=%q\n' "$TRAFFIC_SECONDS"
    printf 'VFS_READ_COUNT=%q\n' "$VFS_READ_COUNT"
    printf 'MEMTIER_THREADS=%q\n' "$MEMTIER_THREADS"
    printf 'MEMTIER_CLIENTS=%q\n' "$MEMTIER_CLIENTS"
    printf 'MEMTIER_REQUESTS=%q\n' "$MEMTIER_REQUESTS"
    printf 'MEMTIER_RATIO=%q\n' "$MEMTIER_RATIO"
    printf 'MEMTIER_DATA_SIZE=%q\n' "$MEMTIER_DATA_SIZE"
    printf 'MEMCACHED_PORT=%q\n' "$MEMCACHED_PORT"
    printf 'MEMCACHED_MEMORY_MB=%q\n' "$MEMCACHED_MEMORY_MB"
    printf 'MACB_IFACE=%q\n' "$MACB_IFACE"
    printf 'MACB_BIND_IP=%q\n' "$MACB_BIND_IP"
    printf 'MACB_CLIENT_IFACE=%q\n' "$MACB_CLIENT_IFACE"
    printf 'MACB_EXPECTED_LINK_SPEED_MBPS=%q\n' \
      "$MACB_EXPECTED_LINK_SPEED_MBPS"
    printf 'MACB_WAIT_MODE=%q\n' "$MACB_WAIT_MODE"
    printf 'MACB_SERVER_SECONDS=%q\n' "$MACB_SERVER_SECONDS"
    printf 'PTS_PROFILE=%q\n' "$PTS_PROFILE"
    printf 'PTS_RUNS=%q\n' "$PTS_RUNS"
    printf 'PTS_COMMAND=%q\n' "$PTS_COMMAND"
    printf 'PTS_NGINX_CONNECTIONS=%q\n' "$PTS_NGINX_CONNECTIONS"
    printf 'MACRO_COOLDOWN_SECONDS=%q\n' "$MACRO_COOLDOWN_SECONDS"
    printf 'PTS_USER=%q\n' "$PTS_USER"
    printf 'SPEC_ROOT=%q\n' "$SPEC_ROOT"
    printf 'SPEC_CONFIG=%q\n' "$SPEC_CONFIG"
    printf 'SPEC_TUNE=%q\n' "$SPEC_TUNE"
    printf 'SPEC_COPIES=%q\n' "$SPEC_COPIES"
  } >"$out/resolved-config.env"
  if [ -f "$BENCH_ROOT/config.local.env" ]; then
    cp "$BENCH_ROOT/config.local.env" "$out/config.local.env"
  fi
  git_repo "$LMBENCH_ROOT" status --porcelain --untracked-files=no \
    --ignore-submodules=untracked >"$out/lmbench-git-status.txt" 2>/dev/null || true
  git_repo "$LMBENCH_ROOT" diff -- src/memsize.c \
    >"$out/lmbench-src-memsize.diff" 2>/dev/null || true
  [ -r "$kernel_config" ] ||
    die "kernel config 증거를 읽을 수 없습니다: $kernel_config"
  if [[ "$kernel_config" = *.gz ]]; then
    cp -- "$kernel_config" "$out/kernel-config.gz"
  else
    gzip -n -c -- "$kernel_config" >"$out/kernel-config.gz"
  fi
  (cd "$out" || exit; sha256sum kernel-config.gz >kernel-config.gz.sha256)
  if [ -r /sys/kernel/notes ]; then
    cp /sys/kernel/notes "$out/kernel-notes"
    (cd "$out" || exit; sha256sum kernel-notes >kernel-notes.sha256)
  fi
  if [ -r /sys/firmware/fdt ]; then
    sha256sum /sys/firmware/fdt |
      awk '{print $1 "  firmware-fdt"}' >"$out/firmware-fdt.sha256"
  fi
  capture_bench_checksums "$out"
  capture_dependency_binary_checksums "$out"
  lscpu >"$out/lscpu.txt" 2>&1 || true
  capture_cpufreq_snapshot "$out/cpufreq.txt"
  lsmod >"$out/lsmod.txt" 2>&1 || true
  ip -details -statistics link >"$out/ip-link.txt" 2>&1 || true
  ip address >"$out/ip-address.txt" 2>&1 || true
}
