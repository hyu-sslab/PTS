#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../ebpf-micro/stat-parser.sh
source "$root/ebpf-micro/stat-parser.sh"

tmp="$(mktemp -d)"
cleanup() { rm -rf "$tmp"; }
trap cleanup EXIT

case_number=0

expect_ok() {
  local label="$1" payload="$2" expected="$3" raw actual
  case_number=$((case_number + 1))
  raw="$tmp/case-$case_number.json"
  printf '%s\n' "$payload" >"$raw"
  actual="$(parse_bpftool_program_stat "$raw")" || {
    printf 'valid bpftool stat was rejected: %s\n' "$label" >&2
    exit 1
  }
  [ "$actual" = "$expected" ] || {
    printf 'wrong bpftool stat for %s: actual=%q expected=%q\n' \
      "$label" "$actual" "$expected" >&2
    exit 1
  }
}

expect_fail() {
  local label="$1" payload="$2" raw
  case_number=$((case_number + 1))
  raw="$tmp/case-$case_number.json"
  printf '%s\n' "$payload" >"$raw"
  if parse_bpftool_program_stat "$raw" >/dev/null 2>&1; then
    printf 'invalid bpftool stat was accepted: %s\n' "$label" >&2
    exit 1
  fi
}

expect_ok "object with both fields omitted" \
  '{"id":40,"name":"socket_handler"}' $'0\t0'
expect_ok "one-element array with both fields omitted" \
  '[{"id":40,"name":"socket_handler"}]' $'0\t0'
expect_ok "explicit zero pair" \
  '{"run_time_ns":0,"run_cnt":0}' $'0\t0'
expect_ok "positive integer pair" \
  '{"run_time_ns":123456789,"run_cnt":42}' $'123456789\t42'
expect_ok "one-element array with integer pair" \
  '[{"run_time_ns":9000,"run_cnt":7}]' $'9000\t7'

expect_fail "run_time_ns only" '{"run_time_ns":1}'
expect_fail "run_cnt only" '{"run_cnt":1}'
expect_fail "null run_time_ns" '{"run_time_ns":null,"run_cnt":1}'
expect_fail "null run_cnt" '{"run_time_ns":1,"run_cnt":null}'
expect_fail "string pair" '{"run_time_ns":"1","run_cnt":"2"}'
expect_fail "boolean pair" '{"run_time_ns":true,"run_cnt":false}'
expect_fail "fractional run_time_ns" '{"run_time_ns":1.5,"run_cnt":2}'
expect_fail "fractional run_cnt" '{"run_time_ns":1,"run_cnt":2.5}'
expect_fail "negative run_time_ns" '{"run_time_ns":-1,"run_cnt":2}'
expect_fail "negative run_cnt" '{"run_time_ns":1,"run_cnt":-2}'
expect_fail "empty array" '[]'
expect_fail "multiple programs" '[{},{}]'
expect_fail "scalar top level" '7'
expect_fail "array containing scalar" '[7]'
expect_fail "malformed JSON" '{"run_time_ns":'

cat >"$tmp/summary.csv" <<'CSV'
condition,run,prog_name,prog_id,run_time_ns,run_cnt
xdp-filter,1,xdpfilt_alw_all,42,3000,100
xdp-filter,2,xdpfilt_alw_all,42,1,3
xdp-filter,3,xdpfilt_alw_all,42,2,3
xdp-filter,4,xdpfilt_alw_all,42,2469,2000
CSV
write_micro_summary_text "$tmp/summary.csv" >"$tmp/summary.txt"
grep -Fxq \
  'eBPF Micro mean call cost (sum of workload deltas; ns_per_call=sum(run_time_ns)/sum(run_cnt), 3 decimals round-half-up)' \
  "$tmp/summary.txt"
[ "$(awk 'NR == 3 { print $1 }' "$tmp/summary.txt")" = "xdp-filter" ]
[ "$(awk 'NR == 3 { print $2 }' "$tmp/summary.txt")" = "4" ]
[ "$(awk 'NR == 3 { print $3 }' "$tmp/summary.txt")" = "5472" ]
[ "$(awk 'NR == 3 { print $4 }' "$tmp/summary.txt")" = "2106" ]
[ "$(awk 'NR == 3 { print $5 }' "$tmp/summary.txt")" = "2.598" ]
[ "$(wc -l <"$tmp/summary.txt")" -eq 3 ]

printf '%s\n' \
  'condition,run,prog_name,prog_id,run_time_ns,run_cnt' \
  'xdp-filter,1,xdpfilt_alw_all,42,0,100' \
  >"$tmp/summary-zero.csv"
if write_micro_summary_text "$tmp/summary-zero.csv" >/dev/null 2>&1; then
  printf 'non-positive raw counter was accepted by summary formatter\n' >&2
  exit 1
fi

printf '%s\n' \
  'condition,run,prog_name,prog_id,run_time_ns,run_cnt' \
  'xdp-filter,1,xdpfilt_alw_all,42,1,10000' \
  >"$tmp/summary-rounded-zero.csv"
if write_micro_summary_text "$tmp/summary-rounded-zero.csv" \
    >/dev/null 2>&1; then
  printf 'ns_per_call rounded-zero display was accepted\n' >&2
  exit 1
fi

printf 'ebpf_micro_stat_parser=OK cases=%s\n' "$case_number"

# The xdp-filter ratios are 20/11 and 80/21. Their unequal call counts
# distinguish an arithmetic mean of runs from a counter-weighted mean.
cat >"$tmp/repetitions.csv" <<'CSV'
condition,run,prog_name,prog_id,run_time_ns,run_cnt
xdp-filter,1,xdpfilt_alw_all,42,20,11
xdp-filter,2,xdpfilt_alw_all,42,80,21
vfs,1,vfs_do_entry,43,10,5
vfs,1,vfs_do_exit,44,20,5
vfs,2,vfs_do_entry,43,40,10
vfs,2,vfs_do_exit,44,80,10
CSV

bash "$root/ebpf-micro/summarize.sh" "$tmp/repetitions.csv" csv >"$tmp/repetition-stats.csv"
diff -u "$tmp/repetition-stats.csv" - <<'CSV'
benchmark,samples,mean_ns_per_call,stddev_ns_per_call
xdp-filter,2,2.813853,1.408091
vfs_do_entry,2,3.000000,1.414214
vfs_do_exit,2,6.000000,2.828427
CSV

write_micro_repetition_stats "$tmp/repetitions.csv" text >"$tmp/repetition-stats.txt"
awk '$1 == "xdp-filter" {print $1, $2, $3, $4}' "$tmp/repetition-stats.txt" |
  grep -Fxq 'xdp-filter 2 2.813853 1.408091'

if write_micro_repetition_stats "$tmp/summary-zero.csv" csv >/dev/null 2>&1; then
  printf 'non-positive raw counter was accepted by repetition stats formatter\n' >&2
  exit 1
fi
printf 'ebpf_micro_repetition_stats=OK\n'
