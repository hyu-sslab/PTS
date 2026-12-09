#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/../lib/common.sh"
# shellcheck source=../lib/provenance.sh
source "$(dirname "$0")/../lib/provenance.sh"

need_root
need python3
case "$(variant)" in org|pts) ;; *) die "SPEC2017은 org/pts에서 실행합니다." ;; esac
require_kernel_variant_contract

usage() {
  printf 'Usage: %s [test|train|ref|mixed] [--exclude-631]\n' "$0" >&2
  exit 1
}

size=mixed
exclude_631=no
if [ "$#" -gt 0 ] && [[ "$1" != --* ]]; then
  size="$1"
  shift
fi
while [ "$#" -gt 0 ]; do
  case "$1" in
    --exclude-631) exclude_631=yes ;;
    -h|--help) usage ;;
    *) usage ;;
  esac
  shift
done
case "$size" in test|train|ref|mixed) ;; *) usage ;; esac
case "$SPEC_TUNE" in base|peak) ;; *) die "SPEC_TUNE은 base 또는 peak여야 합니다." ;; esac
[[ "$SPEC_COPIES" =~ ^[0-9]+$ ]] && [ "$SPEC_COPIES" -gt 0 ] ||
  die "SPEC_COPIES는 양의 정수여야 합니다."

benchmarks=(
  500.perlbench_r
  502.gcc_r
  505.mcf_r
  520.omnetpp_r
  523.xalancbmk_r
  525.x264_r
  531.deepsjeng_r
  541.leela_r
  548.exchange2_r
  557.xz_r
  600.perlbench_s
  602.gcc_s
  605.mcf_s
  620.omnetpp_s
  623.xalancbmk_s
  625.x264_s
  631.deepsjeng_s
  641.leela_s
  648.exchange2_s
  657.xz_s
)
mixed_ref_benchmarks=(
  500.perlbench_r 502.gcc_r 505.mcf_r 520.omnetpp_r 523.xalancbmk_r
  525.x264_r 531.deepsjeng_r 541.leela_r 548.exchange2_r 557.xz_r
  600.perlbench_s 620.omnetpp_s 623.xalancbmk_s 625.x264_s
  631.deepsjeng_s 641.leela_s 648.exchange2_s
)
mixed_train_benchmarks=(602.gcc_s 605.mcf_s 657.xz_s)
if [ "$exclude_631" = yes ]; then
  filtered_benchmarks=()
  for benchmark in "${benchmarks[@]}"; do
    [ "$benchmark" = 631.deepsjeng_s ] ||
      filtered_benchmarks+=("$benchmark")
  done
  benchmarks=("${filtered_benchmarks[@]}")

  filtered_mixed_ref_benchmarks=()
  for benchmark in "${mixed_ref_benchmarks[@]}"; do
    [ "$benchmark" = 631.deepsjeng_s ] ||
      filtered_mixed_ref_benchmarks+=("$benchmark")
  done
  mixed_ref_benchmarks=("${filtered_mixed_ref_benchmarks[@]}")
fi

root="$SPEC_ROOT"
[[ "$root" = /* ]] ||
  die "SPEC_ROOT는 sudo에서도 바뀌지 않는 절대경로여야 합니다: $root"
[ -f "$root/shrc" ] || die "SPEC shrc 없음: $root/shrc"
[ -f "$root/config/$SPEC_CONFIG.cfg" ] ||
  die "SPEC config 없음: $root/config/$SPEC_CONFIG.cfg"
[ -d "$root/result" ] && [ -w "$root/result" ] ||
  die "SPEC result directory에 쓸 수 없습니다: $root/result"
runcpu_path="$(
  set +u
  cd "$root"
  source ./shrc
  type -P runcpu
)" || die "SPEC shrc 이후 runcpu executable을 찾을 수 없습니다."
[ -n "$runcpu_path" ] ||
  die "SPEC shrc 이후 runcpu executable path가 비어 있습니다."

acquire_result_writer_lock
result_condition="integer-$size"
validator_options=()
if [ "$exclude_631" = yes ]; then
  result_condition="integer-$size-no-631"
  validator_options+=(--exclude-631)
fi
out="$(new_result_dir spec2017 "$result_condition")"
capture_metadata "$out"
append_executable_checksum "$out" spec-runcpu "$runcpu_path"
cp "$root/config/$SPEC_CONFIG.cfg" "$out/spec-config.cfg"
marker="$out/run-start.marker"
touch "$marker"
: >"$out/runcpu.command"
: >"$out/runcpu.log"

run_runcpu() {
  local run_size="$1"
  shift
  printf '%q ' runcpu --config="$SPEC_CONFIG" --tune="$SPEC_TUNE" \
    --copies="$SPEC_COPIES" --size="$run_size" --iterations=1 \
    --noreportable "$@" >>"$out/runcpu.command"
  printf '\n' >>"$out/runcpu.command"
  printf '=== input_size=%s ===\n' "$run_size" >>"$out/runcpu.log"
  (
    set +u
    cd "$root"
    source ./shrc
    set -u
    command -v runcpu >/dev/null ||
      die "shrc 이후 runcpu를 찾지 못했습니다."
    runcpu --config="$SPEC_CONFIG" --tune="$SPEC_TUNE" \
      --copies="$SPEC_COPIES" --size="$run_size" --iterations=1 \
      --noreportable "$@"
  ) >>"$out/runcpu.log" 2>&1
}

runcpu_status=0
if [ "$size" = mixed ]; then
  ref_status=0
  train_status=0
  run_runcpu ref "${mixed_ref_benchmarks[@]}" || ref_status=$?
  printf '%s\n' "$ref_status" >"$out/runcpu-ref.exit-status"
  run_runcpu train "${mixed_train_benchmarks[@]}" || train_status=$?
  printf '%s\n' "$train_status" >"$out/runcpu-train.exit-status"
  if [ "$ref_status" -ne 0 ]; then
    runcpu_status="$ref_status"
  elif [ "$train_status" -ne 0 ]; then
    runcpu_status="$train_status"
  fi
else
  run_runcpu "$size" "${benchmarks[@]}" || runcpu_status=$?
fi
printf '%s\n' "$runcpu_status" >"$out/runcpu.exit-status"
oom_detected=no
if grep -Eqi \
  'out of memory|oom-kill|killed process [0-9]+|cannot allocate memory' \
  "$out/runcpu.log"; then
  oom_detected=yes
fi
printf 'oom_detected=%s\n' "$oom_detected" >"$out/oom-detection.txt"
report_incomplete_spec() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    printf '\nWARNING: OOM 또는 benchmark 실행 오류가 감지되어 SPEC이 제대로 실행되지 않았습니다.\n' >&2
    printf 'oom_detected=%s runcpu_exit_status=%s\n' \
      "$oom_detected" "$runcpu_status" >&2
  fi
  exit "$status"
}
trap report_incomplete_spec EXIT

copied=0
mkdir -p "$out/spec-result"
while IFS= read -r -d '' file; do
  rel="${file#"$root/result/"}"
  mkdir -p "$out/spec-result/$(dirname "$rel")"
  cp -a "$file" "$out/spec-result/$rel"
  copied=$((copied + 1))
done < <(find "$root/result" -type f -newer "$marker" -print0)
[ "$copied" -gt 0 ] ||
  die "새 SPEC result를 찾지 못했습니다. log: $out/runcpu.log"

mapfile -d '' rsfs < <(
  find "$out/spec-result" -type f -name '*.rsf' -print0 | sort -z
)
expected_rsfs=2
[ "$size" != mixed ] || expected_rsfs=3
[ "${#rsfs[@]}" -eq "$expected_rsfs" ] ||
  die "SPEC RSF 수가 예상과 다릅니다(expected=$expected_rsfs actual=${#rsfs[@]}): $out/runcpu.log"

validator="$(dirname "$0")/validate-rsf.py"
python3 "$validator" "${validator_options[@]}" --format validation \
  "$size" "$SPEC_TUNE" "$SPEC_COPIES" "${rsfs[@]}" \
  >"$out/result-validation.txt"
python3 "$validator" "${validator_options[@]}" --format tsv \
  "$size" "$SPEC_TUNE" "$SPEC_COPIES" "${rsfs[@]}" \
  >"$out/summary.tsv"

benchmark_failures="$(
  awk -F= '$1 == "benchmarks_failed" { print $2 }' \
    "$out/result-validation.txt"
)"
[[ "$benchmark_failures" =~ ^[0-9]+$ ]] ||
  die "SPEC benchmark failure 수를 읽지 못했습니다."
spec_run_proper=yes
health_reasons=()
if [ "$oom_detected" = yes ]; then
  spec_run_proper=no
  health_reasons+=(oom)
fi
if [ "$runcpu_status" -ne 0 ]; then
  spec_run_proper=no
  health_reasons+=("runcpu_exit_$runcpu_status")
fi
if [ "$benchmark_failures" -ne 0 ]; then
  spec_run_proper=no
  health_reasons+=("benchmark_failures_$benchmark_failures")
fi
{
  printf 'oom_detected=%s\n' "$oom_detected"
  printf 'runcpu_exit_status=%s\n' "$runcpu_status"
  printf 'benchmark_failures=%s\n' "$benchmark_failures"
  printf 'spec_run_proper=%s\n' "$spec_run_proper"
  if [ "${#health_reasons[@]}" -eq 0 ]; then
    printf 'reasons=none\n'
  else
    printf 'reasons=%s\n' "$(IFS=,; printf '%s' "${health_reasons[*]}")"
  fi
} >"$out/run-health.txt"
{
  python3 "$validator" "${validator_options[@]}" --format text \
    "$size" "$SPEC_TUNE" "$SPEC_COPIES" "${rsfs[@]}"
  if [ "$spec_run_proper" = no ]; then
    printf '\nWARNING: OOM 또는 benchmark 실행 오류가 감지되어 SPEC이 제대로 실행되지 않았습니다.\n'
    printf 'reasons=%s\n' "$(IFS=,; printf '%s' "${health_reasons[*]}")"
  fi
} >"$out/summary.txt"

mark_result_complete "$out"
trap - EXIT
printf '\n'
cat "$out/summary.txt"
note "완료: $out"
