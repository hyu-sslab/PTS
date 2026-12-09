#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/../lib/common.sh"

[ "$(variant)" = ekc ] || die "EKC primitive은 ekc variant에서 실행합니다."
need_root
require_kernel_variant_contract

sysfs_dir=/sys/kernel/ekc_a64_test
run_node="$sysfs_dir/run"
result_node="$sysfs_dir/result"
status_node="$sysfs_dir/status"
input="${EKC_PRIMITIVE_INPUT:-10 10000 1000 1}"

[ "$input" = "10 10000 1000 1" ] ||
  die "EKC primitive 입력은 정확히 '10 10000 1000 1'이어야 합니다: $input"
[ -w "$run_node" ] || die "쓰기 가능한 EKC primitive node가 없습니다: $run_node"
[ -r "$result_node" ] || die "읽을 수 있는 EKC primitive result가 없습니다: $result_node"

acquire_result_writer_lock
out="$(new_result_dir ekc-primitive switch)"
capture_metadata "$out"

{
  printf "echo '10 10000 1000 1' > /sys/kernel/ekc_a64_test/run\n"
  printf 'cat /sys/kernel/ekc_a64_test/result\n'
} >"$out/commands.txt"
printf 'input=%q\n' "$input" >"$out/input.env"

cat "$result_node" >"$out/result.before.txt"
if [ -r "$status_node" ]; then
  cat "$status_node" >"$out/status.before.txt"
fi

printf '%s\n' "$input" >"$run_node"
cat "$result_node" >"$out/result.raw.txt"
if [ -r "$status_node" ]; then
  cat "$status_node" >"$out/status.after.txt"
fi

[ -s "$out/result.raw.txt" ] ||
  die "EKC primitive result가 비어 있습니다: $result_node"
if grep -Eiq '(^|[[:space:]])status=(not_run|fail|failed|error)([[:space:]]|$)' \
    "$out/result.raw.txt"; then
  die "EKC primitive result가 실패 상태입니다: $out/result.raw.txt"
fi

{
  printf 'EKC A64 primitive\n'
  printf 'input: %s\n' "$input"
  cat "$out/result.raw.txt"
  case "$(tail -c 1 "$out/result.raw.txt" 2>/dev/null || true)" in
    '') ;;
    *) printf '\n' ;;
  esac
} >"$out/summary.txt"

mark_result_complete "$out"
printf '\n'
cat "$out/summary.txt"
note "완료: $out"
