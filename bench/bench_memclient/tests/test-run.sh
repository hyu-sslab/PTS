#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d /tmp/bench-memclient-test.XXXXXX)"
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/fake-bin"

cat >"$tmp/fake-bin/nc" <<'EOF'
#!/usr/bin/env bash
printf 'OK\r\n'
EOF

cat >"$tmp/fake-bin/memtier_benchmark" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = --version ]; then
  printf 'memtier_benchmark fake-test\n'
  exit 0
fi
json=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = --json-out-file ]; then
    shift
    json="${1:-}"
  fi
  shift
done
[ -n "$json" ]
if [ "${FAKE_CLOCK_POISON:-0}" = 1 ]; then
  set_latency=483.108
  get_latency=427.734
  total_latency=432.000
  max_latency=603979.775
else
  set_latency=1.25
  get_latency=1.75
  total_latency=1.70
  max_latency=3.00
fi
cat >"$json" <<JSON
{
  "ALL STATS": {
    "Sets": {
      "Count": 181800,
      "Ops/sec": 100.0,
      "Average Latency": $set_latency
    },
    "Gets": {
      "Count": 1818200,
      "Ops/sec": 1000.0,
      "Average Latency": $get_latency
    },
    "Totals": {
      "Count": 2000000,
      "Ops/sec": 1100.0,
      "Average Latency": $total_latency,
      "Max Latency": $max_latency,
      "Percentile Latencies": {"p99.000": 2.0},
      "KB/sec": 1.0,
      "Hits/sec": 1.0,
      "Misses/sec": 0.0,
      "Connection Errors": 0
    },
    "Runtime": {
      "Start time": 0,
      "Finish time": 10000,
      "Total duration": 10000
    }
  }
}
JSON
EOF
chmod +x "$tmp/fake-bin/nc" "$tmp/fake-bin/memtier_benchmark"

output="$(
  PATH="$tmp/fake-bin:$PATH" \
  MACB_SERVER_IP=198.51.100.1 \
  MEMTIER_BIN="$tmp/fake-bin/memtier_benchmark" \
  RESULT_ROOT="$tmp/results" \
  BENCH_RESULT_LOCK_FILE="$tmp/result.lock" \
    "$root/run.sh" 192.0.2.1
)"

grep -Fq '[memclient] MACB memtier 시작: 192.0.2.1:11211, 3회' <<<"$output"
grep -Eq '^SET[[:space:]]+1\.250$' <<<"$output"
grep -Eq '^GET[[:space:]]+1\.750$' <<<"$output"
grep -Fq '[memclient] 보드에서 Enter를 눌러 server 검증을 계속하세요.' <<<"$output"

mapfile -t results < <(find "$tmp/results/macb-client" -mindepth 1 -maxdepth 1 -type d)
[ "${#results[@]}" -eq 1 ]
result="${results[0]}"
grep -Fxq 'status=completed' "$result/run.status"
[ "$(wc -l <"$result/summary.csv")" -eq 4 ]
grep -Eq '^SET[[:space:]]+1\.250$' "$result/summary.txt"
grep -Eq '^GET[[:space:]]+1\.750$' "$result/summary.txt"
grep -Fxq 'memtier_elapsed_clock=CLOCK_MONOTONIC' "$result/metadata.txt"
grep -Fxq 'board_target=192.0.2.1:11211' "$result/metadata.txt"
grep -Eq '^memtier_clock_patch_sha256=[0-9a-f]{64}$' "$result/metadata.txt"
(
  cd "$result"
  sha256sum --status -c result-files.sha256
)

if missing_output="$(MACB_SERVER_IP= "$root/run.sh" 2>&1)"; then
  printf 'The client accepted a missing server IP.\n' >&2
  exit 1
fi
grep -Fq 'or set MACB_SERVER_IP' <<<"$missing_output"

configured_output="$(
  PATH="$tmp/fake-bin:$PATH" \
  MACB_SERVER_IP=198.51.100.1 \
  MEMTIER_BIN="$tmp/fake-bin/memtier_benchmark" \
  RESULT_ROOT="$tmp/configured-results" \
  BENCH_RESULT_LOCK_FILE="$tmp/configured-result.lock" \
    "$root/run.sh"
)"
grep -Fq '[memclient] MACB memtier 시작: 198.51.100.1:11211, 3회' <<<"$configured_output"

if poison_output="$(
  PATH="$tmp/fake-bin:$PATH" \
  FAKE_CLOCK_POISON=1 \
  MEMTIER_BIN="$tmp/fake-bin/memtier_benchmark" \
  RESULT_ROOT="$tmp/poison-results" \
  BENCH_RESULT_LOCK_FILE="$tmp/poison-result.lock" \
    "$root/run.sh" 192.0.2.1 2>&1
)"; then
  printf 'clock-poison 결과가 성공으로 처리됐습니다.\n' >&2
  exit 1
fi
grep -Fq 'latency/clock 일관성이 잘못됐습니다' <<<"$poison_output"

printf 'bench_memclient_run_test=OK\n'
