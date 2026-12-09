#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
cleanup() { rm -rf "$tmp"; }
trap cleanup EXIT

find "$root" \( -path "$root/dependencies/src" -o \
  -path "$root/bench_memclient/dependencies/src" \) -prune -o \
  -type f -name '*.sh' -print0 |
  xargs -0 -n1 bash -n
bash -n "$root/ebpf/ebpf_bench"

python3 - "$root/ebpf-macro/validate-result.py" \
  "$root/ebpf-macro/nginx-guard.py" \
  "$root/ebpf-micro/vfs_probe.py" \
  "$root/module/macb/import-client-helper.py" \
  "$root/lmbench/validate-result.py" \
  "$root/spec2017/validate-rsf.py" \
  "$root/pts-primitive/format-result.py" <<'PY'
import pathlib
import sys
for name in sys.argv[1:]:
    compile(pathlib.Path(name).read_bytes(), name, "exec")
print("python_syntax=OK")
PY

python3 -B "$root/tests/test-matrix-status.py"
python3 -B "$root/tests/test-nginx-guard.py"
bash "$root/tests/test-run-kernel.sh"
bash "$root/tests/test-archive-results.sh"
bash "$root/tests/test-ebpf-micro-stat.sh"
bash "$root/pts-primitive/tests/test-formatter.sh"
bash "$root/module/macb/tests/test-import-client.sh"
bash "$root/tests/test-provenance.sh"
bash "$root/module/macb/tests/test-verify-session.sh"
bash "$root/bench_memclient/check.sh" --scripts-only
bash "$root/bench_memclient/tests/test-run.sh"

if command -v shellcheck >/dev/null 2>&1; then
  find "$root" \( -path "$root/dependencies/src" -o \
    -path "$root/bench_memclient/dependencies/src" \) -prune -o \
    -type f -name '*.sh' -print0 |
    xargs -0 shellcheck -S warning -e SC1090,SC1091
  printf 'shellcheck=OK\n'
else
  printf 'shellcheck=SKIP (install packages target)\n'
fi

for executable in prepare.sh preflight.sh prepare-board.sh setfreq.sh run-kernel.sh archive-results.sh \
  quarantine-result.sh \
  lib/archive_audit.py tests/test-run-kernel.sh \
  tests/test-archive-results.sh tests/test-ebpf-micro-stat.sh \
  tests/test-provenance.sh \
  module/run.sh module/run-load.sh module/run-memcached.sh \
  module/macb/run-server.sh module/macb/run-client.sh \
  module/macb/verify-session.sh module/macb/tests/test-verify-session.sh \
  module/macb/import-client.sh module/macb/import-client-helper.py \
  module/macb/tests/test-import-client.sh \
  ebpf-micro/run.sh ebpf-micro/summarize.sh ebpf-micro/vfs-workload.sh \
  ebpf/ebpf_bench memcached.sh mod_bench/null_blk.sh \
  ebpf-macro/run.sh ebpf-macro/nginx-guard.py lmbench/run.sh \
  ekc/run.sh ekc/run-primitive.sh ekc/verify-workload.sh \
  ekc/install-launcher.sh \
  spec2017/run.sh spec2017/prepare-config.sh pts-primitive/run.sh dependencies/install.sh \
  pts-primitive/run-x86.sh pts-primitive/format-result.py pts-primitive/tests/test-formatter.sh \
  dependencies/check.sh dependencies/local/setfreq.sh; do
  [ -x "$root/$executable" ] ||
    { printf 'not executable: %s\n' "$executable" >&2; exit 1; }
done
for executable in bench_memclient/setup.sh bench_memclient/check.sh \
  bench_memclient/run.sh bench_memclient/tests/test-run.sh; do
  [ -x "$root/$executable" ] ||
    { printf 'not executable: %s\n' "$executable" >&2; exit 1; }
done

grep -Fq 'PTS_PROFILE="${PTS_PROFILE:-pts/nginx-3.0.1}"' "$root/config.env"
grep -Fq '"$root/dependencies/install.sh" all' "$root/prepare.sh"
grep -Fq 'systemctl enable --now rpcbind.service' "$root/prepare.sh"
grep -Fq '"$root/spec2017/prepare-config.sh"' "$root/prepare.sh"
grep -Fq 'Example-gcc-linux-aarch64.cfg' "$root/spec2017/prepare-config.sh"
grep -Fq 'define  gcc_dir        "/usr"' "$root/spec2017/prepare-config.sh"
grep -Fq 'define GCCge10' "$root/spec2017/prepare-config.sh"
grep -Fq 'CPU_FREQ_MHZ="${CPU_FREQ_MHZ:-1200}"' "$root/config.env"
grep -Fq 'PTS_NGINX_CONNECTIONS="${PTS_NGINX_CONNECTIONS:-20 100 200 500 1000}"' \
  "$root/config.env"
grep -Fq 'MACRO_COOLDOWN_SECONDS="${MACRO_COOLDOWN_SECONDS:-60}"' \
  "$root/config.env"
grep -Fq 'MACB_EXPECTED_LINK_SPEED_MBPS="${MACB_EXPECTED_LINK_SPEED_MBPS:-}"' \
  "$root/config.env"
grep -Fq 'stonewall=1' "$root/module/run.sh"
! grep -q 'TOTAL_LOOP_COUNT=' "$root/ebpf-macro/run.sh"
grep -Fq './run.sh %q' \
  "$root/module/macb/run-server.sh"
! grep -Fq 'MEMTIER_REQUESTS=%q' "$root/module/macb/run-server.sh"
grep -Fq 'eBPF Macro 반복 수는 PTS_RUNS=1 또는 3이어야 합니다' \
  "$root/ebpf-macro/run.sh"
grep -Fq '[ "$bench_uid" -gt 0 ]' "$root/ebpf-macro/run.sh"
grep -Fq '[ "$MACRO_COOLDOWN_SECONDS" = 60 ]' \
  "$root/ebpf-macro/run.sh"
grep -Fq 'nginx_guard_prefix="$nginx_guard_python -B $nginx_guard --"' \
  "$root/ebpf-macro/run.sh"
grep -Fq '"EXECUTE_BINARY_PREPEND=$nginx_guard_prefix"' \
  "$root/ebpf-macro/run.sh"
grep -Fq 'chmod 0444 "$published"' "$root/ebpf-macro/run.sh"
grep -Fq 'chmod 0444 "$out/result-$name.csv"' \
  "$root/ebpf-macro/run.sh"
grep -Fq 'pts-nginx-tls-key "$nginx_tls_key" regular' \
  "$root/ebpf-macro/run.sh"
! grep -Eq 'cp .*nginx_tls_key|nginx-localhost\.key' \
  "$root/ebpf-macro/run.sh"
grep -Fq '[ "$run_uid" -gt 0 ]' "$root/preflight.sh"
grep -Fq '"$install_dir/nginx_/conf/nginx.conf"' "$root/preflight.sh"
grep -Fq '"$install_dir/nginx_/conf/mime.types"' "$root/preflight.sh"
grep -Fq '"$install_dir/nginx_/html/test.html"' "$root/preflight.sh"
grep -Fq '"$install_dir/localhost.cert"' "$root/preflight.sh"
grep -Fq '"$install_dir/localhost.key"' "$root/preflight.sh"
grep -Fq 'fio 반복 수는 RUNS=1 또는 3이어야 합니다' \
  "$root/module/run.sh"
grep -Fq 'org|pts_mod|ekc' "$root/module/run.sh"
grep -Fq 'org|pts_mod|ekc' "$root/module/run-memcached.sh"
grep -Fq 'org|pts_mod|ekc' "$root/module/macb/run-server.sh"
grep -Fq 'eBPF micro 반복 수는 RUNS=1, 3, 100, 1000 중 하나여야 합니다' \
  "$root/ebpf-micro/run.sh"
grep -Fq 'org|pts_bpf|ekc' "$root/ebpf-micro/run.sh"
grep -Fq 'org|pts_bpf|ekc' "$root/ebpf-macro/run.sh"
grep -Fq 'for condition in xdp-filter xdp-forward sockfilter vfs' \
  "$root/ekc/run.sh"
grep -Fq 'for condition in xdp-filter xdp-forward sockfilter' \
  "$root/ekc/run.sh"
grep -Fq 'PTS_NGINX_CONNECTIONS="$PTS_NGINX_CONNECTIONS"' \
  "$root/ekc/run.sh"
grep -Fq 'all) total_steps=10' "$root/ekc/run.sh"
grep -Fq 'fio-only|veth-only) total_steps=1' "$root/ekc/run.sh"
grep -Fq 'ebmi-only) total_steps=4' "$root/ekc/run.sh"
grep -Fq 'ebma-only) total_steps=3' "$root/ekc/run.sh"
grep -Fq 'run=1|run=100|run=1000)' "$root/ekc/run.sh"
grep -Fq 'fio|veth|ebmi|ebma)' "$root/ekc/run.sh"
grep -Fq 'export RUNS="${run_override:-$EKC_CANONICAL_RUNS}"' \
  "$root/ekc/run.sh"
grep -Fq 'export PTS_RUNS="$EKC_CANONICAL_PTS_RUNS"' \
  "$root/ekc/run.sh"
grep -Fq 'primitive-only) total_steps=1' "$root/ekc/run.sh"
grep -Fq 'macb-only) total_steps=1' "$root/ekc/run.sh"
grep -Fq -- '--only-primitive' "$root/ekc/run.sh"
grep -Fq -- '--only-macb' "$root/ekc/run.sh"
grep -Fq 'summary_dir="$RESULT_ROOT/summary"' "$root/ekc/run.sh"
grep -Fq 'summary_stamp="$(date +%Y%m%d%H%M)"' "$root/ekc/run.sh"
grep -Fq 'summary_base="$summary_dir/ekc-$summary_stamp"' \
  "$root/ekc/run.sh"
grep -Fq 'run_summary="$summary_base-$summary_index.log"' \
  "$root/ekc/run.sh"
grep -Fq 'exec > >(tee "$run_summary") 2>&1' "$root/ekc/run.sh"
grep -Fq 'transcript_log=%q' "$root/ekc/run.sh"
grep -Fq 'run_shared_benchmark ekc-primitive "EKC Primitive"' \
  "$root/ekc/run.sh"
grep -Fq 'run_macb_benchmark' "$root/ekc/run.sh"
grep -Fq '"$MACB_RUNNER" 2>&1 | tee "$log"' "$root/ekc/run.sh"
grep -Fq 'shared-macb-server-runner' "$root/ekc/run.sh"
grep -Fq 'EKC MACB only mode' "$root/ekc/verify-workload.sh"
grep -Fq 'EKC_CANONICAL_RESULT_ROOT="$BENCH_ROOT/results"' \
  "$root/ekc/canonical-workload.env"
grep -Fq 'runner="$here/run.sh"' "$root/ekc/install-launcher.sh"
if grep -Eq "(^|[[:space:]\"'=(])/(home|Users|root)/[A-Za-z0-9_.-]+" \
  "$root/ekc/canonical-workload.env" "$root/ekc/install-launcher.sh"; then
  printf 'Host-specific home path found in EKC launcher configuration.\n' >&2
  exit 1
fi
grep -Fq 'sysfs_dir=/sys/kernel/ekc_a64_test' \
  "$root/ekc/run-primitive.sh"
grep -Fq 'input="${EKC_PRIMITIVE_INPUT:-10 10000 1000 1}"' \
  "$root/ekc/run-primitive.sh"
grep -Fq 'Memcached 반복 수는 RUNS=1 또는 3이어야 합니다' \
  "$root/lib/memtier.sh"
grep -Fq '[ "$iterations" = 1000 ]' "$root/pts-primitive/run.sh"
grep -Fq '"$BENCH_ROOT/spec2017/run.sh" "$spec_size" --exclude-631' \
  "$root/run-kernel.sh"
grep -Fq '[ "$repeats" = 101 ]' "$root/module/run-load.sh"
grep -Fq '"20 100 200 500 1000"' "$root/ebpf-macro/run.sh"
grep -Fq '/run/lock/pts-bench-ebpf.lock' "$root/ebpf-micro/run.sh"
grep -Fq '/run/lock/pts-bench-ebpf.lock' "$root/ebpf-macro/run.sh"
! grep -q 'PROG_NAMES' "$root/ebpf-micro/run.sh"
grep -Fq 'parse_bpftool_program_stat "$raw"' "$root/ebpf-micro/run.sh"
grep -Fq 'write_micro_summary_text "$out/summary.csv"' \
  "$root/ebpf-micro/run.sh"
grep -Fq 'grep -Fxq VFS_PROBES_READY "$out/loader.log"' \
  "$root/ebpf-micro/run.sh"
grep -Fq 'dmesg >"$out/dmesg-before.log"' "$root/pts-primitive/run.sh"
grep -Fq 'dmesg >"$out/dmesg-after.log"' "$root/pts-primitive/run.sh"
! grep -q 'dmesg --follow-new\|sleep 0\.2' "$root/pts-primitive/run.sh"
grep -Fq 'validation=OK' "$root/pts-primitive/run.sh"
! grep -q 'before_lines=' "$root/pts-primitive/run.sh"
grep -Fq 'write_load_summary_text' "$root/module/run-load.sh"
grep -Fq 'avg_load_ns avg_unload_ns' "$root/module/run-load.sh"
grep -Fq 'format-result.py' "$root/pts-primitive/run.sh"
grep -Fq 'git_repo "$LMBENCH_ROOT" status --porcelain --untracked-files=no' \
  "$root/lib/common.sh"
grep -Fq -- '--ignore-submodules=untracked >"$out/lmbench-git-status.txt"' \
  "$root/lib/common.sh"
grep -Fq 'git_repo "$LMBENCH_ROOT" diff -- src/memsize.c' \
  "$root/lib/common.sh"
grep -Fq 'git -c "safe.directory=$path" -C "$path" "$@"' \
  "$root/lib/common.sh"
grep -Fq 'git -c "safe.directory=$path" -C "$path" "$@"' \
  "$root/dependencies/check.sh"
grep -Fq 'git -c "safe.directory=$path" -C "$path" "$@"' \
  "$root/dependencies/install.sh"
! grep -q 'git -C ' "$root/lib/common.sh"
! grep -q 'git -C ' "$root/dependencies/check.sh"
! grep -q 'git -C ' "$root/dependencies/install.sh"
grep -Fq 'git_repo "$(dirname "$MEMTIER_BIN")" rev-parse HEAD' \
  "$root/module/macb/run-client.sh"
grep -Fq 'acquire_result_archive_lock' "$root/archive-results.sh"
grep -Fq -- '--require-complete' "$root/archive-results.sh"
grep -Fq 'BENCH_RESULT_LOCK_FILE:-$BENCH_ROOT/.pts-bench-results.lock' \
  "$root/lib/common.sh"
for writer in module/run.sh module/run-load.sh \
  module/run-memcached.sh module/macb/run-server.sh module/macb/run-client.sh \
  module/macb/import-client.sh module/macb/verify-session.sh \
  ebpf-micro/run.sh ebpf-macro/run.sh \
  lmbench/run.sh spec2017/run.sh pts-primitive/run.sh pts-primitive/run-x86.sh; do
  grep -Fq 'acquire_result_writer_lock' "$root/$writer" ||
    { printf 'missing result writer lock: %s\n' "$writer" >&2; exit 1; }
done
grep -Fq 'capture_module_metadata_file "$out" "$module" "$path"' \
  "$root/module/run-load.sh"
grep -Fq 'identity_match=yes' "$root/module/run-load.sh"
grep -Fq '"$BENCH_ROOT/dependencies/local/setfreq.sh" "$CPU_FREQ_MHZ"' \
  "$root/prepare-board.sh"
[ "$(grep -Fc '"$BENCH_ROOT/dependencies/local/setfreq.sh" "$CPU_FREQ_MHZ"' \
  "$root/prepare-board.sh")" -eq 1 ]
! grep -q 'new_result_dir\|capture_metadata\|require_board_frequency' \
  "$root/prepare-board.sh"
grep -Fq 'capture_cpufreq_snapshot "$out/cpufreq.txt"' "$root/lib/common.sh"
for board_runner in module/run.sh module/run-load.sh \
  module/run-memcached.sh module/macb/run-server.sh ebpf-micro/run.sh \
  ebpf-macro/run.sh lmbench/run.sh spec2017/run.sh pts-primitive/run.sh; do
  if grep -q \
      'require_board_frequency\|capture_post_board_frequency\|require_board_labels' \
      "$root/$board_runner"; then
    printf 'strict board-state gate remains in board runner: %s\n' \
      "$board_runner" >&2
    exit 1
  fi
done

(
  # shellcheck source=../lib/common.sh
  source "$root/lib/common.sh"
  module_fixture="$tmp/module-fixture.ko"
  printf 'module-v1\n' >"$module_fixture"
  identity_before="$(module_file_identity "$module_fixture")"
  IFS=: read -r dev inode size mtime_ns <<<"$identity_before"
  [[ "$dev" =~ ^[0-9]+$ && "$inode" =~ ^[0-9]+$ &&
     "$size" =~ ^[0-9]+$ && "$mtime_ns" =~ ^[0-9]+$ ]]
  printf 'module-v2-with-different-size\n' >"$module_fixture"
  identity_after="$(module_file_identity "$module_fixture")"
  [ "$identity_before" != "$identity_after" ]

  modinfo() {
    if [ "$1" = -n ]; then
      printf '%s\n' "$module_fixture"
    else
      printf 'filename: %s\nname: fixture\n' "$module_fixture"
    fi
  }
  findmnt() { printf 'ext4\n'; }
  [ "$(resolve_local_module_file fixture)" = "$(readlink -f "$module_fixture")" ]
  mkdir "$tmp/module-metadata"
  capture_module_metadata_file \
    "$tmp/module-metadata" fixture "$(readlink -f "$module_fixture")"
  grep -Fq 'name: fixture' \
    "$tmp/module-metadata/modules/fixture.modinfo.txt"
  [ "$(awk '{print $1}' "$tmp/module-metadata/modules/fixture.sha256")" = \
    "$(sha256sum "$module_fixture" | awk '{print $1}')" ]
  grep -Fq "  $(basename "$module_fixture")" \
    "$tmp/module-metadata/modules/fixture.sha256"
)

cat >"$tmp/memtier.json" <<'JSON'
{
  "ALL STATS": {
    "Sets": {
      "Count": 20,
      "Ops/sec": 123.45,
      "Average Latency": 2.0
    },
    "Gets": {
      "Count": 180,
      "Ops/sec": 1111.05,
      "Average Latency": 2.5
    },
    "Totals": {
      "Count": 200,
      "Ops/sec": 1234.5,
      "Average Latency": 2.5,
      "Percentile Latencies": {"p99.00": 8.5},
      "KB/sec": 456.7,
      "Hits/sec": 1000,
      "Misses/sec": 1,
      "Connection Errors": 0
    }
  }
}
JSON
(
  # shellcheck source=../lib/common.sh
  source "$root/lib/common.sh"
  # shellcheck source=../lib/memtier.sh
  source "$root/lib/memtier.sh"
  export MEMTIER_THREADS=1
  export MEMTIER_CLIENTS=2
  [ "$(memtier_json_to_csv "$tmp/memtier.json" 2 200)" = \
    '"2",123.45,2.0,1111.05,2.5' ]
  if memtier_json_to_csv "$tmp/memtier.json" 2 201 >/dev/null 2>&1; then
    printf 'partial memtier Count was accepted\n' >&2
    exit 1
  fi
  jq '."ALL STATS".Sets.Count = 100 |
      ."ALL STATS".Gets.Count = 100' \
    "$tmp/memtier.json" >"$tmp/memtier-wrong-ratio.json"
  if memtier_json_to_csv "$tmp/memtier-wrong-ratio.json" 2 200 \
      >/dev/null 2>&1; then
    printf 'wrong memtier SET:GET distribution was accepted\n' >&2
    exit 1
  fi
)

(
  # shellcheck source=../lib/common.sh
  source "$root/lib/common.sh"
  uname() { printf '6.8.0-pts_mod\n'; }
  export KERNEL_VARIANT=pts_mod
  [ "$(variant)" = pts_mod ]
  uname() { printf '6.8.0-ekc-c-driver\n'; }
  export KERNEL_VARIANT=auto
  [ "$(variant)" = ekc ]
  export KERNEL_VARIANT=ekc
  [ "$(variant)" = ekc ]
  export KERNEL_VARIANT=org
  if (variant >/dev/null 2>&1); then
    printf 'explicit variant mismatch was accepted\n' >&2
    exit 1
  fi
  uname() { printf '6.8.0-custom\n'; }
  export KERNEL_VARIANT=pts
  [ "$(variant)" = pts ]
  export KERNEL_VARIANT=auto
  if (variant >/dev/null 2>&1); then
    printf 'unknown uname release was silently classified as org\n' >&2
    exit 1
  fi
  uname() { printf '6.8.0-org\n'; }
  export KERNEL_VARIANT=pts
  if (variant >/dev/null 2>&1); then
    printf 'explicit variant mismatch against org suffix was accepted\n' >&2
    exit 1
  fi

  printf '# CONFIG_PTS is not set\n' >"$tmp/config-org"
  {
    printf 'CONFIG_EKC_A64=y\n'
    printf 'CONFIG_EKC_A64_DRIVER_BENCH=y\n'
    printf '# CONFIG_PTS is not set\n'
  } >"$tmp/config-ekc"
  {
    printf 'CONFIG_PTS=y\n'
    printf '# CONFIG_PTS_LKM is not set\n'
    printf '# CONFIG_PTS_BPF is not set\n'
  } >"$tmp/config-pts"
  {
    printf 'CONFIG_PTS=y\n'
    printf 'CONFIG_PTS_LKM=y\n'
    printf '# CONFIG_PTS_BPF is not set\n'
  } >"$tmp/config-pts-mod"
  {
    printf 'CONFIG_PTS=y\n'
    printf 'CONFIG_PTS_LKM=y\n'
    printf 'CONFIG_PTS_BPF=y\n'
  } >"$tmp/config-pts-bpf"
  {
    printf 'CONFIG_KPROBES=y\n'
    printf 'CONFIG_KRETPROBES=y\n'
    printf 'CONFIG_PERF_EVENTS=y\n'
    printf 'CONFIG_FTRACE=y\n'
    printf 'CONFIG_KPROBE_EVENTS=y\n'
    printf 'CONFIG_BPF_EVENTS=y\n'
  } >"$tmp/config-bpf-tracing"
  kernel_config_matches_variant org "$tmp/config-org"
  kernel_config_matches_variant ekc "$tmp/config-ekc"
  kernel_config_matches_variant pts "$tmp/config-pts"
  kernel_config_matches_variant pts_mod "$tmp/config-pts-mod"
  kernel_config_matches_variant pts_bpf "$tmp/config-pts-bpf"
  require_kernel_config_y "$tmp/config-bpf-tracing" \
    CONFIG_KPROBES CONFIG_KRETPROBES CONFIG_PERF_EVENTS \
    CONFIG_FTRACE CONFIG_KPROBE_EVENTS CONFIG_BPF_EVENTS
  if (require_kernel_config_y "$tmp/config-org" CONFIG_FTRACE \
      >/dev/null 2>&1); then
    printf 'disabled tracing config was accepted\n' >&2
    exit 1
  fi
  if kernel_config_matches_variant pts "$tmp/config-pts-mod"; then
    printf 'pts_mod config was accepted as pts\n' >&2
    exit 1
  fi
  if kernel_config_matches_variant org "$tmp/config-pts"; then
    printf 'PTS-enabled config was accepted as org\n' >&2
    exit 1
  fi
  kernel_config_matches_variant ekc "$tmp/config-pts"

  printf '%s\n' \
    'implementation=changing_ekc_backend actual_driver_io=1 pts=missing' \
    >"$tmp/ekc-current.status"
  [ "$(ekc_driver_status_value implementation "$tmp/ekc-current.status")" = \
    changing_ekc_backend ]

  uname() { printf '6.8.0-ekc-c-driver\n'; }
  export KERNEL_VARIANT=ekc
  require_kernel_variant_contract
  mkdir "$tmp/ekc-metadata"
  : >"$tmp/ekc-metadata/metadata.txt"
  capture_ekc_driver_metadata \
    "$tmp/ekc-metadata" "$tmp/ekc-current.status"
  grep -Fxq \
    'ekc_driver_implementation=changing_ekc_backend' \
    "$tmp/ekc-metadata/metadata.txt"
  grep -Fxq 'ekc_driver_actual_driver_io=1' \
    "$tmp/ekc-metadata/metadata.txt"
  grep -Fxq 'ekc_driver_pts=missing' "$tmp/ekc-metadata/metadata.txt"
  (cd "$tmp/ekc-metadata" && \
    sha256sum -c ekc-driver-status.txt.sha256 >/dev/null)

  printf '%s\n' \
    'implementation=real_linux_pts_patchpoints_with_ekc_pseudo_backend actual_driver_io=1 pts_backend=ekc_pseudo' \
    >"$tmp/ekc-pseudo.status"
  mkdir "$tmp/ekc-pseudo-metadata"
  : >"$tmp/ekc-pseudo-metadata/metadata.txt"
  capture_ekc_driver_metadata \
    "$tmp/ekc-pseudo-metadata" "$tmp/ekc-pseudo.status"
  grep -Fxq \
    'ekc_driver_implementation=real_linux_pts_patchpoints_with_ekc_pseudo_backend' \
    "$tmp/ekc-pseudo-metadata/metadata.txt"
  grep -Fxq 'ekc_driver_actual_driver_io=1' \
    "$tmp/ekc-pseudo-metadata/metadata.txt"
  grep -Fxq 'ekc_driver_pts=missing' \
    "$tmp/ekc-pseudo-metadata/metadata.txt"
  (cd "$tmp/ekc-pseudo-metadata" && \
    sha256sum -c ekc-driver-status.txt.sha256 >/dev/null)
)

(
  # shellcheck source=../lib/common.sh
  source "$root/lib/common.sh"
  bpftool() { printf '[{"xdp":[]}]\n'; }
  assert_no_xdp_attachment lo
  bpftool() {
    case "$*" in
      '-j net show dev lo')
        printf '[{"xdp":[{"devname":"lo","mode":"generic","id":7}]}]\n'
        ;;
      '-j prog show id 7')
        printf '{"id":7,"name":"xdpfilt_alw_all"}\n'
        ;;
      *) return 1 ;;
    esac
  }
  assert_xdp_program_attached lo 7 xdpfilt_alw_all
  [ "$(xdp_program_attachment_id lo 7 xdpfilt_alw_all)" = 7 ]
  if (assert_xdp_program_attached lo 8 xdpfilt_alw_all >/dev/null 2>&1); then
    printf 'wrong XDP program ID was accepted\n' >&2
    exit 1
  fi
  if (assert_no_xdp_attachment lo >/dev/null 2>&1); then
    printf 'pre-existing XDP attachment was accepted\n' >&2
    exit 1
  fi
  printf '%s\n' '#!/usr/bin/env bash' \
    'printf "Interface Prio Program name Mode ID Tag Chain actions\n"' \
    'printf "lo xdp_dispatcher skb 50 tag\n"' \
    'printf " => 50 xdp_filter_full_name 7 tag XDP_PASS\n"' \
    >"$tmp/xdp-loader-fixture"
  chmod +x "$tmp/xdp-loader-fixture"
  export XDP_LOADER_BIN="$tmp/xdp-loader-fixture"
  bpftool() {
    case "$*" in
      '-j net show dev lo')
        printf '[{"xdp":[{"devname":"lo","mode":"generic","id":50}]}]\n'
        ;;
      '-j prog show id 7')
        printf '{"id":7,"name":"xdpfilt_alw_all"}\n'
        ;;
      '-j prog show id 50')
        printf '{"id":50,"name":"xdp_dispatcher"}\n'
        ;;
      *) return 1 ;;
    esac
  }
  assert_xdp_program_attached lo 7 xdpfilt_alw_all
  [ "$(xdp_program_attachment_id lo 7 xdpfilt_alw_all)" = 50 ]
  [ "$(xdp_program_attachment_id lo 7 xdpfilt_alw_all 1)" = 50 ]
  printf 'printf " => 50 other_component 8 tag XDP_PASS\\n"\n' >>"$tmp/xdp-loader-fixture"
  [ "$(xdp_program_attachment_id lo 7 xdpfilt_alw_all)" = 50 ]
  if (xdp_program_attachment_id lo 7 xdpfilt_alw_all 1 >/dev/null 2>&1); then
    printf 'The x86 dispatcher check accepted an unexpected component.\n' >&2
    exit 1
  fi
  bpftool() { printf '[]\n'; }
  if (assert_no_xdp_attachment lo >/dev/null 2>&1); then
    printf 'unexpected bpftool JSON was accepted\n' >&2
    exit 1
  fi
)

printf '[{"id":7,"name":"trace_func_entr"},{"id":8,"name":"trace_func_return"}]\n' \
  >"$tmp/x86-vfs-programs.json"
printf 'prog_name,prog_id\ntrace_func_entry,7\ntrace_func_return,8\n' \
  >"$tmp/x86-vfs-targets.csv"
(
  # shellcheck source=../lib/common.sh
  source "$root/lib/common.sh"
  assert_recorded_bpf_programs_exact "$tmp/x86-vfs-programs.json" \
    "$tmp/x86-vfs-targets.csv" trace_func_entry trace_func_return
  if (assert_bpf_program_names_absent "$tmp/x86-vfs-programs.json" \
       trace_func_entry >/dev/null 2>&1); then
    printf 'An unexpected truncated x86 VFS program was accepted.\n' >&2
    exit 1
  fi
)

(
  # shellcheck source=../lib/common.sh
  source "$root/lib/common.sh"
  # shellcheck source=../lib/x86.sh
  source "$root/lib/x86.sh"
  uname() {
    case "$1" in
      -m) printf 'x86_64\n' ;;
      -r) printf '%s\n' "${release:-6.8.0-native}" ;;
      -v) printf '#1 SMP\n' ;;
      *) return 1 ;;
    esac
  }
  KERNEL_VARIANT=auto
  if kernel_release_variant_hint; then
    printf 'native kernel accepted by the board profile\n' >&2
    exit 1
  fi
  enable_x86_benchmark_profile
  [ "$RESULT_ROOT" = "$BENCH_ROOT/results-x86" ]
  [ "$(variant)" = org ]
  printf '# CONFIG_PTS is not set\n' >"$tmp/native.config"
  require_kernel_variant_contract "$tmp/native.config"
  release=6.8.0-pts_bpf
  printf 'CONFIG_PTS=y\nCONFIG_PTS_BPF=y\n' >"$tmp/pts_bpf.config"
  PTS_BPF_BUILD_EXPECTED='#1 SMP' require_kernel_variant_contract "$tmp/pts_bpf.config"
  if (PTS_BPF_BUILD_EXPECTED='#2 SMP' require_kernel_variant_contract \
      "$tmp/pts_bpf.config" >/dev/null 2>&1); then
    printf 'An unexpected x86 PTS BPF build was accepted.\n' >&2
    exit 1
  fi
  RESULT_ROOT="$tmp/legacy-results"
  _bench_x86_legacy=1 enable_x86_benchmark_profile
  [ "$RESULT_ROOT" = "$tmp/legacy-results" ]
)

cpu="$tmp/cpu-frequency"
policy="$cpu/cpufreq/policy0"
mkdir -p "$policy" "$cpu/cpu0"
ln -s "$policy" "$cpu/cpu0/cpufreq"
printf '800000\n' >"$policy/cpuinfo_min_freq"
printf '4500000\n' >"$policy/cpuinfo_max_freq"
printf '800000\n' >"$policy/scaling_min_freq"
printf '2000000\n' >"$policy/scaling_max_freq"
printf 'powersave\n' >"$policy/scaling_governor"
printf 'powersave performance\n' >"$policy/scaling_available_governors"
printf '1\n' >"$cpu/cpufreq/boost"
if CPUFREQ_PATH="$cpu" bash "$root/setfreq.sh" 2200 --check >/dev/null 2>&1; then
  printf 'An unset x86 frequency policy passed --check.\n' >&2
  exit 1
fi
[ "$(cat "$policy/scaling_min_freq")" = 800000 ]
[ "$(cat "$cpu/cpufreq/boost")" = 1 ]
CPUFREQ_PATH="$cpu" bash "$root/setfreq.sh" 2200 >/dev/null
CPUFREQ_PATH="$cpu" bash "$root/setfreq.sh" 2200 --check |
  grep -Fxq 'frequency_policy_verified=2200000_kHz boost=disabled policies=1'

(
  # shellcheck source=../lib/common.sh
  source "$root/lib/common.sh"
  mkdir "$tmp/status-fixture"
  mark_result_started "$tmp/status-fixture"
  grep -Fxq 'status=incomplete' "$tmp/status-fixture/run.status"
  printf 'fixture\n' >"$tmp/status-fixture/raw.txt"
  mark_result_complete "$tmp/status-fixture"
  grep -Fxq 'status=completed' "$tmp/status-fixture/run.status"
  [ -f "$tmp/status-fixture/result-files.sha256" ]
  (cd "$tmp/status-fixture"; sha256sum -c result-files.sha256)
  if (mark_result_complete "$tmp/status-fixture" >/dev/null 2>&1); then
    printf 'already-completed result was completed twice\n' >&2
    exit 1
  fi

  mkdir "$tmp/status-special-fixture"
  mark_result_started "$tmp/status-special-fixture"
  printf 'fixture\n' >"$tmp/status-special-fixture/raw.txt"
  mkfifo "$tmp/status-special-fixture/raw.fifo"
  if (mark_result_complete "$tmp/status-special-fixture" >/dev/null 2>&1); then
    printf 'result containing FIFO was marked completed\n' >&2
    exit 1
  fi
  grep -Fxq 'status=incomplete' \
    "$tmp/status-special-fixture/run.status"
  [ ! -e "$tmp/status-special-fixture/result-files.sha256" ]

  mkdir "$tmp/status-symlink-fixture"
  mark_result_started "$tmp/status-symlink-fixture"
  printf 'fixture\n' >"$tmp/status-symlink-fixture/raw.txt"
  ln -s raw.txt "$tmp/status-symlink-fixture/raw-link"
  if (mark_result_complete "$tmp/status-symlink-fixture" >/dev/null 2>&1); then
    printf 'result containing symlink was marked completed\n' >&2
    exit 1
  fi
  grep -Fxq 'status=incomplete' \
    "$tmp/status-symlink-fixture/run.status"
  [ ! -e "$tmp/status-symlink-fixture/result-files.sha256" ]

  mkdir "$tmp/status-checksum-failure"
  mark_result_started "$tmp/status-checksum-failure"
  printf 'fixture\n' >"$tmp/status-checksum-failure/raw.txt"
  xargs() { return 42; }
  if (mark_result_complete "$tmp/status-checksum-failure" \
      >/dev/null 2>&1); then
    printf 'checksum command failure was marked completed\n' >&2
    exit 1
  fi
  unset -f xargs
  grep -Fxq 'status=incomplete' \
    "$tmp/status-checksum-failure/run.status"
  [ ! -e "$tmp/status-checksum-failure/result-files.sha256" ]
  [ -z "$(find "$tmp/status-checksum-failure" \
    -name 'result-files.sha256.tmp.*' -print -quit)" ]

  mkdir "$tmp/status-empty-fixture"
  mark_result_started "$tmp/status-empty-fixture"
  if (mark_result_complete "$tmp/status-empty-fixture" \
      >/dev/null 2>&1); then
    printf 'empty result was marked completed\n' >&2
    exit 1
  fi
  grep -Fxq 'status=incomplete' \
    "$tmp/status-empty-fixture/run.status"
  [ -z "$(find "$tmp/status-empty-fixture" \
    -name 'result-files.sha256.tmp.*' -print -quit)" ]
)

cat >"$tmp/composite.xml" <<'XML'
<PhoronixTestSuite>
  <Result><Identifier>pts/nginx-3.0.1</Identifier><Arguments>-c 20</Arguments><Scale>Requests Per Second</Scale><Proportion>HIB</Proportion><Data><Entry><Value>2</Value><RawString>1:2:3</RawString></Entry></Data></Result>
  <Result><Identifier>pts/nginx-3.0.1</Identifier><Arguments>-c 100</Arguments><Scale>Requests Per Second</Scale><Proportion>HIB</Proportion><Data><Entry><Value>2</Value><RawString>1:2:3</RawString></Entry></Data></Result>
  <Result><Identifier>pts/nginx-3.0.1</Identifier><Arguments>-c 200</Arguments><Scale>Requests Per Second</Scale><Proportion>HIB</Proportion><Data><Entry><Value>2</Value><RawString>1:2:3</RawString></Entry></Data></Result>
  <Result><Identifier>pts/nginx-3.0.1</Identifier><Arguments>-c 500</Arguments><Scale>Requests Per Second</Scale><Proportion>HIB</Proportion><Data><Entry><Value>2</Value><RawString>1:2:3</RawString></Entry></Data></Result>
  <Result><Identifier>pts/nginx-3.0.1</Identifier><Arguments>-c 1000</Arguments><Scale>Requests Per Second</Scale><Proportion>HIB</Proportion><Data><Entry><Value>2</Value><RawString>1:2:3</RawString></Entry></Data></Result>
</PhoronixTestSuite>
XML
cat >"$tmp/pts-result.csv" <<'CSV'
"nginx - Connections: 20 (Reqs/sec)",HIB,2
"nginx - Connections: 100 (Reqs/sec)",HIB,2
"nginx - Connections: 200 (Reqs/sec)",HIB,2
"nginx - Connections: 500 (Reqs/sec)",HIB,2
"nginx - Connections: 1000 (Reqs/sec)",HIB,2
CSV
python3 "$root/ebpf-macro/validate-result.py" \
  "$tmp/composite.xml" "$tmp/pts-result.csv" 3 \
  20 100 200 500 1000 >"$tmp/pts-validation.txt"
grep -Fxq 'validation=OK' "$tmp/pts-validation.txt"
python3 "$root/ebpf-macro/validate-result.py" \
  "$tmp/composite.xml" "$tmp/pts-result.csv" 3 \
  20 100 200 500 1000 --summary >"$tmp/pts-summary.txt"
grep -Fxq 'connections  requests_per_sec  raw_runs' "$tmp/pts-summary.txt"
[ "$(tail -n +2 "$tmp/pts-summary.txt" | wc -l)" -eq 5 ]
grep -Eq '^ +20 +2\.00 +1:2:3$' "$tmp/pts-summary.txt"
grep -Eq '^ +1000 +2\.00 +1:2:3$' "$tmp/pts-summary.txt"
sed '0,/<RawString>1:2:3/s//<RawString>nan:0:inf/' \
  "$tmp/composite.xml" >"$tmp/composite-invalid-values.xml"
if python3 "$root/ebpf-macro/validate-result.py" \
  "$tmp/composite-invalid-values.xml" "$tmp/pts-result.csv" 3 \
  20 100 200 500 1000 >/dev/null 2>&1; then
  printf 'invalid PTS NaN/zero/Inf values were accepted\n' >&2
  exit 1
fi
sed '0,/<RawString>1:2:3/s//<RawString>1::2:3/' \
  "$tmp/composite.xml" >"$tmp/composite-empty-sample.xml"
if python3 "$root/ebpf-macro/validate-result.py" \
  "$tmp/composite-empty-sample.xml" "$tmp/pts-result.csv" 3 \
  20 100 200 500 1000 >/dev/null 2>&1; then
  printf 'empty PTS raw sample was accepted\n' >&2
  exit 1
fi
sed 's#</PhoronixTestSuite>#<Result><Identifier>pts/other-1.0.0</Identifier></Result></PhoronixTestSuite>#' \
  "$tmp/composite.xml" >"$tmp/composite-extra-profile.xml"
if python3 "$root/ebpf-macro/validate-result.py" \
  "$tmp/composite-extra-profile.xml" "$tmp/pts-result.csv" 3 \
  20 100 200 500 1000 >/dev/null 2>&1; then
  printf 'extra PTS profile was accepted\n' >&2
  exit 1
fi
sed 's#1000 (Reqs/sec)",HIB,2#1000 (Reqs/sec)",HIB,999#' \
  "$tmp/pts-result.csv" >"$tmp/pts-result-mismatch.csv"
if python3 "$root/ebpf-macro/validate-result.py" \
  "$tmp/composite.xml" "$tmp/pts-result-mismatch.csv" 3 \
  20 100 200 500 1000 >/dev/null 2>&1; then
  printf 'PTS CSV/XML mismatch was accepted\n' >&2
  exit 1
fi

lmbench_invalid=()
for old_result in \
  "$root/dependencies/src/lmbench/results/aarch64-linux-gnu/zynqmp.11" \
  "$root/dependencies/src/lmbench/results/aarch64-linux-gnu/zynqmp.12"; do
  [ ! -f "$old_result" ] || lmbench_invalid+=("$old_result")
done
"$root/lmbench/tests/test-validator.sh" "${lmbench_invalid[@]}"

write_spec_suite() {
  local destination="$1" suite="$2" input_size="$3" benchmark key status
  shift 3
  {
    printf 'spec.cpu2017.name: %s\n' "$suite"
    if [ "$input_size" = ref ]; then
      printf 'spec.cpu2017.size: reference workload (ref)\n'
    else
      printf 'spec.cpu2017.size: %s\n' "$input_size"
    fi
    printf 'spec.cpu2017.tunelist000: base\n'
    printf 'spec.cpu2017.suitehash: %0128d\n' 0
    printf 'spec.cpu2017.suitever: 1.1.9\n'
    printf 'spec.cpu2017.toolset: linux-aarch64\n'
    for benchmark in "$@"; do
      key="${benchmark//./_}"
      status=S
      [ "$benchmark" != 605.mcf_s ] || status=RE
      printf 'spec.cpu2017.results.%s.base.000.benchmark: %s\n' \
        "$key" "$benchmark"
      printf 'spec.cpu2017.results.%s.base.000.copies: 1\n' "$key"
      printf 'spec.cpu2017.results.%s.base.000.iteration: 0\n' "$key"
      printf 'spec.cpu2017.results.%s.base.000.reported_time: 1.25\n' \
        "$key"
      if [ "$input_size" = train ]; then
        printf 'spec.cpu2017.results.%s.base.000.ratio: --\n' "$key"
      else
        printf 'spec.cpu2017.results.%s.base.000.ratio: 0.8\n' "$key"
      fi
      printf 'spec.cpu2017.results.%s.base.000.valid: %s\n' "$key" "$status"
      printf 'spec.cpu2017.results.%s.base.000.exehash: %s\n' \
        "$key" "$(printf '%s' "$benchmark" | sha256sum | awk '{print $1}')"
    done
  } >"$destination"
}
write_spec_suite "$tmp/spec-intrate.rsf" intrate test \
  500.perlbench_r 502.gcc_r 505.mcf_r 520.omnetpp_r 523.xalancbmk_r \
  525.x264_r 531.deepsjeng_r 541.leela_r 548.exchange2_r 557.xz_r
write_spec_suite "$tmp/spec-intspeed.rsf" intspeed test \
  600.perlbench_s 602.gcc_s 605.mcf_s 620.omnetpp_s 623.xalancbmk_s \
  625.x264_s 631.deepsjeng_s 641.leela_s 648.exchange2_s 657.xz_s
python3 "$root/spec2017/validate-rsf.py" --format validation \
  test base 1 "$tmp/spec-intrate.rsf" "$tmp/spec-intspeed.rsf" \
  >"$tmp/spec-validation.txt"
grep -Fxq 'validation=OK' "$tmp/spec-validation.txt"
grep -Fxq 'benchmarks_requested=20' "$tmp/spec-validation.txt"
grep -Fxq 'benchmarks_failed=1' "$tmp/spec-validation.txt"
python3 "$root/spec2017/validate-rsf.py" --format text \
  test base 1 "$tmp/spec-intrate.rsf" "$tmp/spec-intspeed.rsf" \
  >"$tmp/spec-summary.txt"
grep -Eq '^605\.mcf_s +speed +test +RE +-+ +unavailable$' \
  "$tmp/spec-summary.txt"
python3 "$root/spec2017/validate-rsf.py" --format tsv \
  test base 1 "$tmp/spec-intrate.rsf" "$tmp/spec-intspeed.rsf" \
  >"$tmp/spec-summary.tsv"
grep -Fxq $'benchmark\tmode\tinput_size\tstatus\tratio\tratio_source' \
  "$tmp/spec-summary.tsv"
grep -Fxq $'500.perlbench_r\trate\ttest\tS\t0.800000\tspec' \
  "$tmp/spec-summary.tsv"
grep -Fxq $'605.mcf_s\tspeed\ttest\tRE\t-\tunavailable' \
  "$tmp/spec-summary.tsv"

write_spec_suite "$tmp/spec-mixed-intrate-ref.rsf" intrate ref \
  500.perlbench_r 502.gcc_r 505.mcf_r 520.omnetpp_r 523.xalancbmk_r \
  525.x264_r 531.deepsjeng_r 541.leela_r 548.exchange2_r 557.xz_r
write_spec_suite "$tmp/spec-mixed-intspeed-ref.rsf" intspeed ref \
  600.perlbench_s 620.omnetpp_s 623.xalancbmk_s 625.x264_s \
  631.deepsjeng_s 641.leela_s 648.exchange2_s
write_spec_suite "$tmp/spec-mixed-intspeed-train.rsf" intspeed train \
  602.gcc_s 605.mcf_s 657.xz_s
python3 "$root/spec2017/validate-rsf.py" --format tsv \
  mixed base 1 "$tmp/spec-mixed-intrate-ref.rsf" \
  "$tmp/spec-mixed-intspeed-ref.rsf" "$tmp/spec-mixed-intspeed-train.rsf" \
  >"$tmp/spec-mixed-summary.tsv"
grep -Fxq $'500.perlbench_r\trate\tref\tS\t0.800000\tspec' \
  "$tmp/spec-mixed-summary.tsv"
grep -Fxq $'602.gcc_s\tspeed\ttrain\tS\t800.000000\tderived_1000/time' \
  "$tmp/spec-mixed-summary.tsv"
write_spec_suite "$tmp/spec-mixed-intspeed-ref-no-631.rsf" intspeed ref \
  600.perlbench_s 620.omnetpp_s 623.xalancbmk_s 625.x264_s \
  641.leela_s 648.exchange2_s
python3 "$root/spec2017/validate-rsf.py" --exclude-631 \
  --format validation mixed base 1 \
  "$tmp/spec-mixed-intrate-ref.rsf" \
  "$tmp/spec-mixed-intspeed-ref-no-631.rsf" \
  "$tmp/spec-mixed-intspeed-train.rsf" \
  >"$tmp/spec-mixed-no-631-validation.txt"
grep -Fxq 'benchmarks_requested=19' \
  "$tmp/spec-mixed-no-631-validation.txt"
grep -Fxq 'benchmarks_recorded=19' \
  "$tmp/spec-mixed-no-631-validation.txt"
python3 "$root/spec2017/validate-rsf.py" --exclude-631 \
  --format tsv mixed base 1 \
  "$tmp/spec-mixed-intrate-ref.rsf" \
  "$tmp/spec-mixed-intspeed-ref-no-631.rsf" \
  "$tmp/spec-mixed-intspeed-train.rsf" \
  >"$tmp/spec-mixed-no-631-summary.tsv"
[ "$(wc -l <"$tmp/spec-mixed-no-631-summary.tsv")" -eq 20 ]
! grep -Fq '631.deepsjeng_s' "$tmp/spec-mixed-no-631-summary.tsv"
grep -v '657_xz_s' "$tmp/spec-intspeed.rsf" \
  >"$tmp/spec-missing.rsf"
if python3 "$root/spec2017/validate-rsf.py" --format validation \
  test base 1 "$tmp/spec-intrate.rsf" "$tmp/spec-missing.rsf" \
  >/dev/null 2>&1; then
  printf 'SPEC result with a missing benchmark was accepted\n' >&2
  exit 1
fi

cat >"$tmp/old.json" <<'JSON'
[{"id": 1, "name": "xdpfilt_alw_all"}]
JSON
cat >"$tmp/new.json" <<'JSON'
[{"id": 1, "name": "xdpfilt_alw_all"}, {"id": 7, "name": "xdpfilt_alw_all"}]
JSON
cat >"$tmp/only-new.json" <<'JSON'
[{"id": 7, "name": "xdpfilt_alw_all"}]
JSON
(
  # shellcheck source=../lib/common.sh
  source "$root/lib/common.sh"
  printf '[]\n' >"$tmp/no-programs.json"
  printf 'prog_name,prog_id\n' >"$tmp/no-targets.csv"
  assert_bpf_program_names_absent "$tmp/no-programs.json" xdpfilt_alw_all
  assert_recorded_bpf_programs_exact \
    "$tmp/no-programs.json" "$tmp/no-targets.csv" \
    xdpfilt_alw_all xdp_fwd_fib_full socket_handler vfs_do_entry vfs_do_exit
  printf 'prog_name,prog_id\nxdpfilt_alw_all,7\n' >"$tmp/target-7.csv"
  assert_recorded_bpf_programs_exact \
    "$tmp/only-new.json" "$tmp/target-7.csv" xdpfilt_alw_all
  if (assert_recorded_bpf_programs_exact \
      "$tmp/old.json" "$tmp/target-7.csv" xdpfilt_alw_all \
      >/dev/null 2>&1); then
    printf 'wrong recorded BPF program set was accepted\n' >&2
    exit 1
  fi
  if (assert_bpf_program_names_absent "$tmp/old.json" xdpfilt_alw_all \
      >/dev/null 2>&1); then
    printf 'stale target-name BPF program was accepted\n' >&2
    exit 1
  fi
  mkdir "$tmp/mock-bin"
  printf '0\n' >"$tmp/mock-bpftool-count"
  cat >"$tmp/mock-bin/bpftool" <<'SH'
#!/usr/bin/env bash
count="$(cat "$MOCK_BPFTOOL_COUNT")"
count=$((count + 1))
printf '%s\n' "$count" >"$MOCK_BPFTOOL_COUNT"
if [ "$count" -lt 3 ]; then
  printf '[{"id":7,"name":"xdpfilt_alw_all"}]\n'
else
  printf '[]\n'
fi
SH
  chmod +x "$tmp/mock-bin/bpftool"
  PATH="$tmp/mock-bin:$PATH" MOCK_BPFTOOL_COUNT="$tmp/mock-bpftool-count" \
    wait_recorded_bpf_programs_absent \
      "$tmp/cleanup-retry.json" "$tmp/target-7.csv" 3 0
  [ "$(cat "$tmp/mock-bpftool-count")" = 3 ]
  printf '0\n' >"$tmp/mock-bpftool-count"
  if PATH="$tmp/mock-bin:$PATH" \
      MOCK_BPFTOOL_COUNT="$tmp/mock-bpftool-count" \
      wait_recorded_bpf_programs_absent \
        "$tmp/cleanup-timeout.json" "$tmp/target-7.csv" 2 0; then
    printf 'BPF cleanup timeout was accepted\n' >&2
    exit 1
  fi
)
mapfile -t ids < <(jq -nr --arg n xdpfilt_alw_all \
  --slurpfile old "$tmp/old.json" --slurpfile new "$tmp/new.json" '
  ($old[0] | map(.id)) as $old_ids |
  $new[0][] |
  select(.name == $n and
    (.id as $candidate | ($old_ids | index($candidate)) == null)) |
  .id
')
[ "${#ids[@]}" -eq 1 ] && [ "${ids[0]}" = 7 ]

if [ "${VALIDATE_SKIP_DEPENDENCIES:-0}" = 1 ]; then
  printf 'dependencies=SKIP (VALIDATE_SKIP_DEPENDENCIES=1)\n'
else
  "$root/dependencies/check.sh"
fi
if [ "${VALIDATE_SKIP_PREFLIGHT:-0}" = 1 ]; then
  printf 'preflight=SKIP (VALIDATE_SKIP_PREFLIGHT=1)\n'
else
  "$root/preflight.sh" public
fi
printf 'validation=OK\n'
