#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/../lib/common.sh"
# shellcheck source=../lib/provenance.sh
source "$(dirname "$0")/../lib/provenance.sh"
need_root; need modprobe; need python3
target="${1:-all-safe}"
repeats="${2:-101}"
[[ "$repeats" =~ ^[0-9]+$ ]] && [ "$repeats" -gt 0 ] || die "repeats는 양의 정수여야 합니다."
case "$target" in
  all-safe|veth|null_blk|dm-zero|macb) ;;
  *) die "Usage: $0 {all-safe|veth|null_blk|dm-zero|macb} [repeats]" ;;
esac
[ "$target" != all-safe ] || [ "$repeats" = 101 ] ||
  die "논문 all-safe module load 반복 수는 정확히 101이어야 합니다: $repeats"
case "$(variant)" in org|pts_mod) ;; *) die "Module load는 org/pts_mod에서 실행합니다." ;; esac
require_kernel_variant_contract
acquire_result_writer_lock
out="$(new_result_dir module-load "$target")"; capture_metadata "$out"
deferred_executables=(
  "module-load-python3:python3"
  "module-load-bash:bash"
  "module-load-modprobe:modprobe"
  "module-load-rmmod:rmmod"
)
for deferred in "${deferred_executables[@]}"; do
  record_deferred_executable_pre \
    "$out" "${deferred%%:*}" "${deferred#*:}"
done
declare -A module_paths=()
declare -A module_identities=()
target_modules=()
case "$target" in
  veth) target_modules=(veth) ;;
  null_blk) target_modules=(null_blk) ;;
  dm-zero) target_modules=(dm-zero) ;;
  macb) target_modules=(macb) ;;
  all-safe) target_modules=(veth null_blk dm-zero) ;;
esac
printf 'module,iteration,load_ns,unload_ns\n' >"$out/summary.csv"
active_module=""
restore_macb=0
cleanup() {
  [ -z "$active_module" ] || modprobe -r "$active_module" >/dev/null 2>&1 || true
  [ "$restore_macb" -eq 0 ] || modprobe macb >/dev/null 2>&1 || true
}
trap cleanup EXIT

prepare_module_file() {
  local module="$1" path identity safe dev inode size mtime_ns
  path="$(resolve_local_module_file "$module")"
  identity="$(regular_file_numeric_identity "$path")" ||
    die "module 파일 identity를 얻지 못했습니다: module=$module path=$path"
  IFS=: read -r dev inode size mtime_ns <<<"$identity"
  [[ "$dev" =~ ^[0-9]+$ && "$inode" =~ ^[0-9]+$ &&
     "$size" =~ ^[0-9]+$ && "$mtime_ns" =~ ^[0-9]+$ ]] ||
    die "module 파일 identity 형식이 잘못되었습니다: module=$module identity=$identity"
  module_paths["$module"]="$path"
  module_identities["$module"]="$identity"
  safe="${module//-/_}"
  mkdir -p "$out/modules"
  {
    printf 'module=%s\n' "$module"
    printf 'canonical_path=%s\n' "$path"
    printf 'pre_dev=%s\npre_inode=%s\npre_size=%s\npre_mtime_ns=%s\n' \
      "$dev" "$inode" "$size" "$mtime_ns"
  } >"$out/modules/$safe.file-identity.env"
}

finalize_module_file() {
  local module="$1" path current_path before after safe
  local dev inode size mtime_ns
  path="${module_paths[$module]}"
  before="${module_identities[$module]}"
  current_path="$(resolve_local_module_file "$module")"
  [ "$current_path" = "$path" ] ||
    die "측정 중 module canonical path가 바뀌었습니다: module=$module before=$path after=$current_path"
  after="$(regular_file_numeric_identity "$path")" ||
    die "측정 후 module 파일 identity를 얻지 못했습니다: module=$module path=$path"
  [ "$after" = "$before" ] ||
    die "측정 중 module 파일이 바뀌었습니다: module=$module before=$before after=$after"

  # Module 내용을 읽는 modinfo/hash는 모든 load/unload iteration이 끝난 뒤에만
  # 수행해 첫 load sample의 page-cache 상태를 인위적으로 데우지 않는다.
  capture_module_metadata_file "$out" "$module" "$path"
  after="$(regular_file_numeric_identity "$path")" ||
    die "metadata capture 후 module 파일 identity를 얻지 못했습니다: module=$module path=$path"
  [ "$after" = "$before" ] ||
    die "metadata capture 중 module 파일이 바뀌었습니다: module=$module before=$before after=$after"
  IFS=: read -r dev inode size mtime_ns <<<"$after"
  safe="${module//-/_}"
  {
    printf 'post_dev=%s\npost_inode=%s\npost_size=%s\npost_mtime_ns=%s\n' \
      "$dev" "$inode" "$size" "$mtime_ns"
    printf 'identity_match=yes\n'
  } >>"$out/modules/$safe.file-identity.env"
}

for module in "${target_modules[@]}"; do
  prepare_module_file "$module"
done

measure_command_ns() {
  local command="$1"
  python3 - "$command" <<'PY'
import subprocess
import sys
import time

start = time.monotonic_ns()
subprocess.run(
    ["bash", "-c", sys.argv[1]],
    check=True,
    stdout=subprocess.DEVNULL,
)
elapsed = time.monotonic_ns() - start
if elapsed <= 0:
    raise SystemExit("non-positive CLOCK_MONOTONIC delta")
print(elapsed)
PY
}

measure() {
  local module="$1" load="$2" unload="$3" module_sys module_path i load_ns unload_ns
  module_sys="${module//-/_}"
  module_path="${module_paths[$module]}"
  [ -f "$module_path" ] ||
    die "고정한 $module module 파일이 없어졌습니다: $module_path"
  [ ! -e "/sys/module/$module_sys" ] || die "$module module이 이미 로드되어 있어 load 시간 측정이 무효입니다."
  for i in $(seq 1 "$repeats"); do
    active_module="$module"
    load_ns="$(measure_command_ns "$load")"
    [[ "$load_ns" =~ ^[0-9]+$ ]] && [ "$load_ns" -gt 0 ] ||
      die "$module load 시간이 양수가 아닙니다: $load_ns"
    [ -e "/sys/module/$module_sys" ] || die "$module load 확인 실패"
    unload_ns="$(measure_command_ns "$unload")"
    active_module=""
    [[ "$unload_ns" =~ ^[0-9]+$ ]] && [ "$unload_ns" -gt 0 ] ||
      die "$module unload 시간이 양수가 아닙니다: $unload_ns"
    [ ! -e "/sys/module/$module_sys" ] || die "$module unload 확인 실패"
    printf '%s,%s,%s,%s\n' "$module" "$i" "$load_ns" "$unload_ns" >>"$out/summary.csv"
  done
}

write_load_summary_text() {
  local module
  {
    printf 'Module load/unload latency (mean of %s iterations; lower is better)\n' \
      "$repeats"
    printf '%-12s %8s %18s %18s\n' \
      module samples avg_load_ns avg_unload_ns
    for module in "${target_modules[@]}"; do
      awk -F, -v expected_module="$module" -v expected_count="$repeats" '
        NR == 1 { next }
        $1 == expected_module {
          load_total += $3
          unload_total += $4
          count++
        }
        END {
          if (count != expected_count)
            exit 1
          printf "%-12s %8d %18.3f %18.3f\n",
            expected_module, count,
            load_total / count, unload_total / count
        }
      ' "$out/summary.csv" ||
        die "$module load/unload 평균을 생성하지 못했습니다."
    done
  } >"$out/summary.txt"
}

case "$target" in
  veth) measure veth 'modprobe veth' 'rmmod veth' ;;
  null_blk) measure null_blk 'modprobe null_blk nr_devices=1 queue_mode=2 irqmode=1 submit_queues=1 hw_queue_depth=64 bs=4096 gb=4' 'rmmod null_blk' ;;
  dm-zero) measure dm-zero 'modprobe dm-zero' 'rmmod dm-zero' ;;
  macb)
    [ "${ALLOW_NETWORK_MODULE_UNLOAD:-0}" = 1 ] || die "macb unload는 접속을 끊을 수 있습니다. 콘솔에서 ALLOW_NETWORK_MODULE_UNLOAD=1로 실행하세요."
    require_local_path "$out"
    if [ -e /sys/module/macb ]; then
      restore_macb=1
      note "초기 macb unload (측정 제외)"
      modprobe -r macb
    fi
    measure macb 'modprobe macb' 'rmmod macb'
    if [ "$restore_macb" -eq 1 ]; then
      note "초기 상태 복원을 위해 macb reload (측정 제외)"
      modprobe macb
      restore_macb=0
    fi
    ;;
  all-safe)
    measure veth 'modprobe veth' 'rmmod veth'
    measure null_blk 'modprobe null_blk nr_devices=1 queue_mode=2 irqmode=1 submit_queues=1 hw_queue_depth=64 bs=4096 gb=4' 'rmmod null_blk'
    measure dm-zero 'modprobe dm-zero' 'rmmod dm-zero'
    ;;
  *) die "Usage: $0 {all-safe|veth|null_blk|dm-zero|macb} [repeats]" ;;
esac
for module in "${target_modules[@]}"; do
  finalize_module_file "$module"
done
for deferred in "${deferred_executables[@]}"; do
  record_deferred_executable_post \
    "$out" "${deferred%%:*}" "${deferred#*:}"
done
write_load_summary_text
mark_result_complete "$out"
printf '\n'
cat "$out/summary.txt"
note "완료: $out"
