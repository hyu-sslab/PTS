#!/usr/bin/env bash
set -euo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
formatter="$here/../format-result.py"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT

cat >"$tmp/current.log" <<'EOF'
[ 1.0] PTS_TEST: TTBR switch         : min 14 | [MED 14] | aver 14 | max 14 cycles
[ 1.0] PTS_TEST: TxSZ switch         : min 15 | [MED 15] | aver 15 | max 86 cycles
[ 1.0] PTS_TEST: ----------------------------------------------------------------
[ 1.0] PTS_TEST: PTS call            : min 376 | [MED 376] | aver 377 | max 1072 cycles
[ 1.0] PTS_TEST: Validated PT switch : min 119 | [MED 119] | aver 119 | max 476 cycles
[ 1.0] PTS_TEST: PT list add         : min 718 | [MED 799] | aver 806 | max 1992 cycles
[ 1.0] PTS_TEST: PT list free        : min 655 | [MED 657] | aver 664 | max 1323 cycles
[ 1.0] PTS_TEST: Interrupt prologue  : min 17 | [MED 17] | aver 17 | max 121 cycles
EOF

python3 "$formatter" "$tmp/current.log" --extract >"$tmp/extracted.log"
[ "$(wc -l <"$tmp/extracted.log")" -eq 7 ]
! grep -Fq -- '----------------------------------------------------------------' "$tmp/extracted.log"
grep -Fq 'PTS_TEST: PTS call' "$tmp/extracted.log"

python3 "$formatter" "$tmp/current.log" >"$tmp/summary.txt"
grep -Fxq 'PTS primitive ARM operation cost (median/mean cycles; spreadsheet order)' \
  "$tmp/summary.txt"
[ "$(tail -n +3 "$tmp/summary.txt" | wc -l)" -eq 11 ]
grep -Fxq $'PTS Call\t376\t377\tPTS call' "$tmp/summary.txt"
grep -Fxq $'PTBR Add\t799\t806\tPT list add' "$tmp/summary.txt"
grep -Fxq $'TCR_EL1 Switch\t15\t15\tTxSZ switch' "$tmp/summary.txt"
grep -Fxq $'Base\t-\t-\tunavailable' "$tmp/summary.txt"
python3 "$formatter" "$tmp/current.log" --validation >"$tmp/validation.txt"
grep -Fxq 'spreadsheet_rows=11' "$tmp/validation.txt"
grep -Fxq 'available_rows=7' "$tmp/validation.txt"
grep -Fxq 'missing_rows=4' "$tmp/validation.txt"

sed 's/PT list add         : min 718/PT list add         : min 900/' \
  "$tmp/current.log" >"$tmp/invalid.log"
if python3 "$formatter" "$tmp/invalid.log" >/dev/null 2>&1; then
  printf 'inconsistent cycle row was accepted\n' >&2
  exit 1
fi
if python3 "$formatter" "$tmp/invalid.log" --extract >/dev/null 2>&1; then
  printf 'inconsistent cycle row was extracted\n' >&2
  exit 1
fi
printf '[ 2.0] unrelated kernel message\n' >"$tmp/no-results.log"
if python3 "$formatter" "$tmp/no-results.log" --extract >/dev/null 2>&1; then
  printf 'log without cycle rows was accepted for extraction\n' >&2
  exit 1
fi

printf 'pts_primitive_formatter_tests=OK\n'
