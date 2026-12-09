#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/../lib/common.sh"
need_root
for command_name in make python3 netstat ifconfig rpcinfo; do need "$command_name"; done
case "$(variant)" in org|pts) ;; *) die "LMBench는 org/pts에서 실행합니다." ;; esac
require_kernel_variant_contract
rpcinfo -p 127.0.0.1 >/dev/null 2>&1 ||
  die "LMBench RPC 항목에 필요한 rpcbind가 응답하지 않습니다."
config="${1:-zynqmp}"
[ "$config" = zynqmp ] || die "Usage: $0 [zynqmp]"
tree="$LMBENCH_ROOT"
[ -d "$tree" ] || die "LMBench tree 없음"
acquire_result_writer_lock
out="$(new_result_dir lmbench "$config")"; capture_metadata "$out"
os="$(cd "$tree/src" && ../scripts/os)"
mkdir -p "$tree/bin/$os"
used_config="$out/CONFIG.$(hostname)"
cp "$(dirname "$0")/CONFIG.zynqmp" "$used_config"
grep -Fxq 'MB=512' "$used_config" ||
  die "보드에서 검증된 LMBench memory ceiling은 MB=512입니다."
target_khz="$(resolve_board_frequency_khz)"
mhz_label="$(awk -v khz="$target_khz" 'BEGIN { printf "%.3f", khz / 1000 }')"
clock_ns="$(awk -v khz="$target_khz" 'BEGIN { printf "%.4f", 1000000 / khz }')"
sed -i "s/^MHZ=.*/MHZ=\"$mhz_label MHz, $clock_ns nanosec clock\"/" "$used_config"
cp "$used_config" "$tree/bin/$os/CONFIG.$(hostname)"
marker="$out/run-start.marker"
touch "$marker"
printf '%q ' env LC_ALL=C make rerun >"$out/lmbench.command"
printf '\n' >>"$out/lmbench.command"
(cd "$tree/src"; LC_ALL=C make rerun) >"$out/lmbench.log" 2>&1
copied=0
validation="$out/result-validation.txt"
: >"$validation"
stored_result=""
while IFS= read -r -d '' file; do
  rel="${file#"$tree/results/"}"
  mkdir -p "$out/results/$(dirname "$rel")"
  cp -a "$file" "$out/results/$rel"
  stored_result="$out/results/$rel"
  python3 "$(dirname "$0")/validate-result.py" \
    "$stored_result" >>"$validation"
  copied=$((copied + 1))
done < <(find "$tree/results" -type f -newer "$marker" -print0)
[ "$copied" -eq 1 ] ||
  die "새 LMBench result가 정확히 하나가 아닙니다(count=$copied). log: $out/lmbench.log"
python3 "$(dirname "$0")/validate-result.py" \
  "$stored_result" --summary >"$out/summary.txt"
mark_result_complete "$out"
printf '\n'
cat "$out/summary.txt"
note "완료: $out"
