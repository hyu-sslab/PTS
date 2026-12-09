#!/usr/bin/env bash
set -euo pipefail
if [ "$(uname -m)" = x86_64 ]; then
  _bench_primitive_legacy=1 exec bash "$(dirname "$0")/run-x86.sh" "$@"
fi
source "$(dirname "$0")/../lib/common.sh"
[ "$(variant)" = pts ] || die "PTS Primitive은 pts 커널에서 실행합니다."
need_root
require_kernel_variant_contract
need python3
iterations="${1:-1000}"
case "$iterations" in *[!0-9]*|'') die "반복 수는 양의 정수여야 합니다." ;; esac
[ "$iterations" = 1000 ] ||
  die "논문 PTS primitive 반복 수는 정확히 1000이어야 합니다: $iterations"
node=/sys/kernel/pts_test/pts_overhead
[ -w "$node" ] || die "쓰기 가능한 $node 가 없습니다."
acquire_result_writer_lock
out="$(new_result_dir pts-primitive "$iterations")"
capture_metadata "$out"
dmesg >"$out/dmesg-before.log"

printf '%s\n' "$iterations" >"$node"
dmesg >"$out/dmesg-after.log"

if ! python3 - "$out/dmesg-before.log" "$out/dmesg-after.log" \
    >"$out/dmesg-new.log" 2>"$out/dmesg-delta.stderr.log" <<'PY'
from pathlib import Path
import sys

before = Path(sys.argv[1]).read_bytes().splitlines(keepends=True)
after = Path(sys.argv[2]).read_bytes().splitlines(keepends=True)

if after[:len(before)] == before:
    new_lines = after[len(before):]
elif before:
    marker = before[-1]
    matches = [index for index, line in enumerate(after) if line == marker]
    if not matches:
        raise SystemExit("dmesg snapshots do not overlap")
    new_lines = after[matches[-1] + 1:]
else:
    new_lines = after

sys.stdout.buffer.writelines(new_lines)
PY
then
  die "dmesg 전후 snapshot 차분 생성에 실패했습니다: $out/dmesg-delta.stderr.log"
fi
formatter="$(dirname "$0")/format-result.py"
if ! python3 "$formatter" "$out/dmesg-new.log" --extract \
    >"$out/primitive-result-lines.log" \
    2>"$out/primitive-extract.stderr.log"; then
  sed 's/^/  /' "$out/primitive-extract.stderr.log" >&2
  die "sysfs write 뒤 유효한 PTS_TEST cycle 결과가 없습니다: $out/dmesg-new.log"
fi
dmesg | tail -n 40 >"$out/dmesg-tail.log"
python3 "$formatter" "$out/primitive-result-lines.log" \
  >"$out/summary.txt" ||
  die "PTS primitive cycle summary 생성에 실패했습니다."
{
  printf 'validation=OK\n'
  printf 'iterations=%s\n' "$iterations"
  printf 'capture=dmesg-before-after\n'
  printf 'result_selector=format-result.py:CYCLE_LINE\n'
  printf 'matched_lines=%s\n' "$(wc -l <"$out/primitive-result-lines.log")"
  python3 "$formatter" "$out/primitive-result-lines.log" --validation
} >"$out/result-validation.txt"
mark_result_complete "$out"
printf '\n'
cat "$out/summary.txt"
note "완료: $out"
