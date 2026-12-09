#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/../lib/common.sh"

usage="Usage: $0 [samples: 1..78000; default 10000] [overhead-blocks.py options] (PTS_TEST_CPU defaults to 0)"
if [ "${1:-}" = --help ] || [ "${1:-}" = -h ]; then
  printf '%s\n' "$usage"
  exit 0
fi
samples=10000
if [[ $# -gt 0 && "$1" != -* ]]; then
  samples="${1:-10000}"
  shift
fi
cpu="${PTS_TEST_CPU:-0}"
if ! [[ "$samples" =~ ^[1-9][0-9]{0,4}$ ]] || (( samples > 78000 )); then
  die "$usage"
fi
[[ "$cpu" =~ ^[0-9]+$ ]] || die "PTS_TEST_CPU must be a CPU number."

tool="$BENCH_ROOT/../linux-6.8/tools/pts/overhead-blocks.py"
for arg in "$@"; do
  case "$arg" in
    --input|--input=*)
      exec python3 -B "$tool" --samples "$samples" --block-size "$samples" "$@"
      ;;
  esac
done

enable_x86_benchmark_profile
need_root
need python3
need taskset
case "$(variant)" in
  pts|pts_mod|pts_bpf) ;;
  *) die "Boot an x86 PTS kernel before running the primitive benchmark." ;;
esac
kernel_config="$(running_x86_kernel_config)"
require_kernel_variant_contract "$kernel_config"
acquire_result_writer_lock
exec 8>/run/lock/pts-bench-primitive.lock
flock -n 8 || die "Another x86 primitive benchmark is running."

if [ "$#" -gt 0 ] || [ "${_bench_primitive_legacy:-0}" = 1 ]; then
  exec taskset -c "$cpu" python3 -B "$tool" \
    --samples "$samples" --block-size "$samples" "$@"
fi

out="$(new_result_dir pts-primitive "$samples")"
capture_metadata "$out" "$kernel_config"
printf 'samples=%s\nblock_size=%s\ncpu=%s\n' "$samples" "$samples" "$cpu" \
  >"$out/measurement-scope.env"
taskset -c "$cpu" python3 -B "$tool" \
  --samples "$samples" --block-size "$samples" --output-dir "$out/blocks" |
  tee "$out/summary.txt"
mark_result_complete "$out"
note "Saved: $out"
