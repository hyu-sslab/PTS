#!/usr/bin/env bash
set -euo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
validator="$here/../validate-result.py"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT

all_sizes=(512 1k 2k 4k 8k 16k 32k 64k 128k 256k 512k 1m 2m 4m 8m 16m 32m 64m 128m 256m 512m)
half_sizes=("${all_sizes[@]:0:${#all_sizes[@]}-1}")

two_column_table() {
  local heading="$1" count="$2" i
  printf '%s\n' "$heading"
  for ((i = 1; i <= count; i++)); do
    printf '%d %d\n' "$i" "$((i + 10))"
  done
  printf '\n'
}

{
  printf '%s\n' \
    '[lmbench3.0 results for Linux fixture]' \
    '[BENCHMARK_OS: YES]' \
    '[MB: 512]' \
    '[USER: root]'
  printf '[ALL:'
  printf ' %s' "${all_sizes[@]}"
  printf ']\n'
  printf '[HALF:'
  printf ' %s' "${half_sizes[@]}"
  printf ']\n'
  printf '%s\n' \
    '[Thu Jul 23 00:00:00 KST 2026]' \
    'Simple syscall: 1 microseconds' \
    'Simple read: 1 microseconds' \
    'Simple write: 1 microseconds' \
    'Simple stat: 1 microseconds' \
    'Simple fstat: 1 microseconds' \
    'Simple open/close: 1 microseconds' \
    "Select on 10 fd's: 1 microseconds" \
    "Select on 100 fd's: 1 microseconds" \
    "Select on 250 fd's: 1 microseconds" \
    "Select on 500 fd's: 1 microseconds" \
    "Select on 10 tcp fd's: 1 microseconds" \
    "Select on 100 tcp fd's: 1 microseconds" \
    "Select on 250 tcp fd's: 1 microseconds" \
    "Select on 500 tcp fd's: 1 microseconds" \
    'Signal handler installation: 1 microseconds' \
    'Signal handler overhead: 1 microseconds' \
    'Protection fault: 1 microseconds' \
    'Pipe latency: 1 microseconds' \
    'AF_UNIX sock stream latency: 1 microseconds' \
    'Process fork+exit: 1 microseconds' \
    'Process fork+execve: 1 microseconds' \
    'Process fork+/bin/sh -c: 1 microseconds' \
    'File /var/tmp/XXX write bandwidth: 1 KB/sec' \
    'Pagefaults on /var/tmp/XXX: 1 microseconds'

  two_column_table '"mappings' 11

  printf '%s\n' \
    '"File system latency' \
    '0k 1 2 3' \
    '1k 1 2 3' \
    '4k 1 2 3' \
    '10k 1 2 3' \
    ''

  printf '%s\n' \
    'UDP latency using localhost: 1 microseconds' \
    'TCP latency using localhost: 1 microseconds' \
    'RPC/udp latency using localhost: 1 microseconds' \
    'RPC/tcp latency using localhost: 1 microseconds' \
    'TCP/IP connection cost to localhost: 1 microseconds' \
    '' \
    'Socket bandwidth using localhost' \
    '1 11 MB/sec' \
    '2 12 MB/sec' \
    '3 13 MB/sec' \
    '4 14 MB/sec' \
    '5 15 MB/sec' \
    '6 16 MB/sec' \
    '7 17 MB/sec' \
    '8 18 MB/sec' \
    '' \
    'Avg xfer: 1KB, 2KB in 3 millisecs, 4 MB/sec' \
    'AF_UNIX sock stream bandwidth: 1 MB/sec' \
    'Pipe bandwidth: 1 MB/sec' \
    ''

  two_column_table '"read bandwidth' "${#all_sizes[@]}"
  two_column_table '"read open2close bandwidth' "${#all_sizes[@]}"
  two_column_table '"Mmap read bandwidth' "${#all_sizes[@]}"
  two_column_table '"Mmap read open2close bandwidth' "${#all_sizes[@]}"
  two_column_table '"libc bcopy unaligned' "${#half_sizes[@]}"
  two_column_table '"libc bcopy aligned' "${#half_sizes[@]}"
  two_column_table 'Memory bzero bandwidth' "${#all_sizes[@]}"
  two_column_table '"unrolled bcopy unaligned' "${#half_sizes[@]}"
  two_column_table '"unrolled partial bcopy unaligned' "${#half_sizes[@]}"
  two_column_table 'Memory read bandwidth' "${#all_sizes[@]}"
  two_column_table 'Memory partial read bandwidth' "${#all_sizes[@]}"
  two_column_table 'Memory write bandwidth' "${#all_sizes[@]}"
  two_column_table 'Memory partial write bandwidth' "${#all_sizes[@]}"
  two_column_table 'Memory partial read/write bandwidth' "${#all_sizes[@]}"

  for size in 0k 4k 8k 16k 32k 64k; do
    printf '"size=%s ovr=1\n' "$size"
    for processes in 2 4 8 16 24 32 64 96; do
      printf '%s 1\n' "$processes"
    done
    printf '\n'
  done

  printf '%s\n' '[Thu Jul 23 00:01:00 KST 2026]'
} >"$tmp/complete.txt"

expect_reject() {
  local file="$1" description="$2"
  if python3 "$validator" "$file" >"$tmp/reject.out" 2>&1; then
    printf 'validator accepted %s\n' "$description" >&2
    exit 1
  fi
}

python3 "$validator" "$tmp/complete.txt" >"$tmp/complete.validation"
grep -Fxq 'validation=OK' "$tmp/complete.validation"
python3 "$validator" "$tmp/complete.txt" --summary >"$tmp/summary.txt"
grep -Fxq 'LMBench results (latency: lower is better; bandwidth: higher is better)' \
  "$tmp/summary.txt"
[ "$(tail -n +3 "$tmp/summary.txt" | wc -l)" -eq 11 ]
awk -F '\t' '
  NR == 2 {
    if ($1 != "benchmark" || $2 != "unit" || $3 != "value") exit 1
    next
  }
  NR > 2 {
    expected[++count] = $1
    if (NF != 3 || $3 != "1.0000") exit 1
    if ($1 == "File write bandwidth") {
      if ($2 != "KB/sec (lmbench raw)") exit 1
      found_bandwidth = 1
    } else if ($2 != "microseconds") {
      exit 1
    }
  }
  END {
    names[1] = "Signal handler installation"
    names[2] = "Signal handler overhead"
    names[3] = "File write bandwidth"
    names[4] = "Process fork+/bin/sh -c"
    names[5] = "Process fork+execve"
    names[6] = "Process fork+exit"
    names[7] = "Pagefaults"
    names[8] = "Simple open/close"
    names[9] = "Simple read"
    names[10] = "Simple syscall"
    names[11] = "Simple write"
    if (count != 11 || !found_bandwidth) exit 1
    for (i = 1; i <= 11; i++) {
      if (expected[i] != names[i]) exit 1
    }
  }
' "$tmp/summary.txt"

sed '/^Simple syscall:/a Kernel: error fetching interface information: Device not found' \
  "$tmp/complete.txt" >"$tmp/device-not-found.txt"
python3 "$validator" "$tmp/device-not-found.txt" \
  >"$tmp/device-not-found.validation"
grep -Fxq 'validation=OK' "$tmp/device-not-found.validation"

sed 's/^\[USER: root\]$/[USER: ubuntu]/' \
  "$tmp/complete.txt" >"$tmp/non-root.txt"
expect_reject "$tmp/non-root.txt" 'a non-root run'

sed '/^Simple syscall:/a ./lmbench: 104: netstat: not found' \
  "$tmp/complete.txt" >"$tmp/netstat-missing.txt"
expect_reject "$tmp/netstat-missing.txt" 'a missing netstat command'

sed '/^Simple syscall:/a free(): invalid pointer' \
  "$tmp/complete.txt" >"$tmp/allocator-failure.txt"
expect_reject "$tmp/allocator-failure.txt" 'an allocator failure'

sed '0,/^Simple syscall: 1 /s//Simple syscall: nan /' \
  "$tmp/complete.txt" >"$tmp/non-finite.txt"
expect_reject "$tmp/non-finite.txt" 'a non-finite scalar'

sed '0,/^Simple syscall: 1 /s//Simple syscall: 0 /' \
  "$tmp/complete.txt" >"$tmp/zero.txt"
expect_reject "$tmp/zero.txt" 'a zero scalar'

awk '
  $0 == "\"read bandwidth" { in_table = 1; print; next }
  in_table && !removed && NF == 2 { removed = 1; next }
  in_table && NF == 0 { in_table = 0 }
  { print }
' "$tmp/complete.txt" >"$tmp/missing-row.txt"
expect_reject "$tmp/missing-row.txt" 'a table with a missing row'

sed '$d' "$tmp/complete.txt" >"$tmp/partial.txt"
expect_reject "$tmp/partial.txt" 'a result without its completion timestamp'

for file in "$@"; do
  expect_reject "$file" "known-invalid result $file"
done

printf 'lmbench_validator_tests=OK\n'
