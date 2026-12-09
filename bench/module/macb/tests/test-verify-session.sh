#!/usr/bin/env bash
set -euo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
verifier="$here/../verify-session.sh"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
export BENCH_RESULT_LOCK_FILE="$tmp/result.lock"

[ -x "$verifier" ] || {
  printf 'MACB session verifier is not executable: %s\n' "$verifier" >&2
  exit 1
}
verifier_sha="$(sha256sum "$(readlink -f -- "$verifier")" | awk '{print $1}')"

write_result_manifest() {
  local result="$1" tmp_manifest
  tmp_manifest="$result/result-files.sha256.tmp"
  (
    cd "$result"
    find . -type f \
      ! -name run.status \
      ! -name result-files.sha256 \
      ! -name result-files.sha256.tmp \
      -print0 |
      sort -z |
      xargs -0 -r sha256sum >"$tmp_manifest"
  )
  mv "$tmp_manifest" "$result/result-files.sha256"
}

create_fixture() {
  local fixture_root="$1" mode="$2"
  local session="$fixture_root/module-memcached/org/macb/run1"
  local server="$session/server" client="$session/client"
  local delta_set=20 after_set=25 actual_total=200 ratio_delta=0 digest
  local summary_ops=123.45 text_summary_latency=2.000
  local bench_verifier_sha="$verifier_sha"

  case "$mode" in
    valid|archive-mismatch|nonregular) ;;
    verifier-mismatch)
      bench_verifier_sha=0000000000000000000000000000000000000000000000000000000000000000
      ;;
    summary-mismatch)
      summary_ops=999.5
      ;;
    text-summary-mismatch)
      text_summary_latency=9.500
      ;;
    delta-mismatch)
      delta_set=21
      after_set=26
      actual_total=201
      ratio_delta=9
      ;;
    *)
      printf 'unknown fixture mode: %s\n' "$mode" >&2
      exit 1
      ;;
  esac

  mkdir -p "$server" "$client"
  printf '%s  ./module/macb/verify-session.sh\n' "$bench_verifier_sha" \
    >"$server/bench-files.sha256"
  printf '%s  ./module/macb/verify-session.sh\n' "$bench_verifier_sha" \
    >"$client/bench-files.sha256"
  printf 'status=completed\n' >"$server/run.status"
  printf 'status=completed\n' >"$server/session.status"
  cat >"$server/session.env" <<'EOF'
run_id=run1
board_variant=org
interface=end0
driver=macb
link_speed_mbps=100
link_duplex=half
link_mtu=1500
bind_ip=192.0.2.10
port=11211
memory_mb=256
wait_mode=interactive
server_seconds=1800
runs=1
memtier_threads=1
memtier_clients_per_thread=2
memtier_requests_per_client=100
memtier_ratio=1:9
memtier_data_size=32
EOF
  cat >"$server/metadata.txt" <<'EOF'
kernel_variant=org
git_memtier=1111111111111111111111111111111111111111
EOF
  printf '%064d  macb-server-memcached\n' 1 \
    >"$server/dependency-binaries.sha256"
  cat >"$server/resolved-config.env" <<'EOF'
KERNEL_VARIANT=org
RUNS=1
MEMCACHED_PORT=11211
MEMTIER_THREADS=1
MEMTIER_CLIENTS=2
MEMTIER_REQUESTS=100
MEMTIER_RATIO=1:9
MEMTIER_DATA_SIZE=32
EOF
  {
    printf 'before_cmd_get=10\n'
    printf 'before_cmd_set=5\n'
    printf 'after_cmd_get=190\n'
    printf 'after_cmd_set=%s\n' "$after_set"
    printf 'delta_cmd_get=180\n'
    printf 'delta_cmd_set=%s\n' "$delta_set"
    printf 'actual_total_ops=%s\n' "$actual_total"
    printf 'expected_total_ops=200\n'
    printf 'ratio=1:9\n'
    printf 'ratio_cross_delta=%s\n' "$ratio_delta"
    printf 'ratio_tolerance=20\n'
  } >"$server/workload-validation.env"

  printf 'status=completed\n' >"$client/run.status"
  cat >"$client/metadata.txt" <<'EOF'
run_id=run1
board_variant=org
board_target=192.0.2.10:11211
client_uname=Linux fixture 6.8.0
client_hostname=fixture-client
client_interface=enp1s0
client_driver=fixture_nic
git_memtier=1111111111111111111111111111111111111111
memtier_sha256=0000000000000000000000000000000000000000000000000000000000000000
runs=1
threads=1
clients_per_thread=2
requests_per_client=100
ratio=1:9
data_size=32
EOF
  printf '%064d  macb-client-memtier\n' 0 \
    >"$client/dependency-binaries.sha256"
  cat >"$client/resolved-config.env" <<'EOF'
RUNS=1
MEMCACHED_PORT=11211
MEMTIER_THREADS=1
MEMTIER_CLIENTS=2
MEMTIER_REQUESTS=100
MEMTIER_RATIO=1:9
MEMTIER_DATA_SIZE=32
EOF
  cat >"$client/client-platform.env" <<'EOF'
cpu_online=0-7
cpufreq_policy_count=1
cpufreq_policy0_name=policy0
cpufreq_policy0_scaling_driver=intel_pstate
cpufreq_policy0_scaling_governor=performance
cpufreq_policy0_scaling_min_freq=1200000
cpufreq_policy0_scaling_max_freq=3600000
nic_interface=enp1s0
nic_driver=fixture_nic
nic_speed_mbps=100
nic_duplex=half
nic_mtu=1500
EOF
  cat >"$client/summary.csv" <<'EOF'
run,set_ops_sec,set_latency_ms,get_ops_sec,get_latency_ms
EOF
  printf '"1",%s,2.0,1111.05,2.5\n' \
    "$summary_ops" >>"$client/summary.csv"
  {
    printf 'Memcached SET/GET latency (mean of 1 runs; lower is better)\n'
    printf 'operation latency_ms\n'
    printf 'SET %s\n' "$text_summary_latency"
    printf 'GET 2.500\n'
  } >"$client/summary.txt"
  cat >"$client/run-1.json" <<'EOF'
{
  "ALL STATS": {
    "Sets": {"Count": 20, "Ops/sec": 123.45, "Average Latency": 2.0},
    "Gets": {"Count": 180, "Ops/sec": 1111.05, "Average Latency": 2.5},
    "Totals": {
      "Count": 200,
      "Ops/sec": 1234.5,
      "Average Latency": 2.5,
      "Percentile Latencies": {"p99.00": 8.5},
      "KB/sec": 456.7,
      "Hits/sec": 1000,
      "Misses/sec": 1,
      "Connection Errors": 0
    }
  }
}
EOF

  write_result_manifest "$server"
  write_result_manifest "$client"
  tar -C "$session" -cJf "$session/client-run1.tar.xz" client
  (
    cd "$session"
    sha256sum client-run1.tar.xz >client-run1.tar.xz.sha256
  )
  digest="$(sha256sum "$session/client-run1.tar.xz" | awk '{print $1}')"
  {
    printf 'status=completed\n'
    printf 'archive=client-run1.tar.xz\n'
    printf 'sha256=%s\n' "$digest"
    printf 'completed_at=2026-07-24T00:00:00+09:00\n'
  } >"$session/client-transfer.status"

  if [ "$mode" = archive-mismatch ]; then
    printf 'not present in the transfer archive\n' >"$client/extra.txt"
    write_result_manifest "$client"
  elif [ "$mode" = nonregular ]; then
    mkfifo "$client/unexpected.fifo"
  fi
}

expect_reject() {
  local session="$1" slug="$2" expected_message="$3"
  local log="$tmp/$slug.log"
  if "$verifier" "$session" >"$log" 2>&1; then
    printf 'verifier accepted invalid fixture: %s\n' "$slug" >&2
    exit 1
  fi
  grep -Fxq 'status=invalid' "$session/session.status" || {
    printf 'invalid parent marker was not written: %s\n' "$slug" >&2
    exit 1
  }
  grep -Fq "$expected_message" "$log" || {
    printf 'expected rejection reason was not reported: %s\n' "$slug" >&2
    sed -n '1,20p' "$log" >&2
    exit 1
  }
}

valid="$tmp/valid/module-memcached/org/macb/run1"
bad_delta="$tmp/bad-delta/module-memcached/org/macb/run1"
bad_archive="$tmp/bad-archive/module-memcached/org/macb/run1"
bad_summary="$tmp/bad-summary/module-memcached/org/macb/run1"
bad_text_summary="$tmp/bad-text-summary/module-memcached/org/macb/run1"
bad_nonregular="$tmp/bad-nonregular/module-memcached/org/macb/run1"
bad_verifier="$tmp/bad-verifier/module-memcached/org/macb/run1"
create_fixture "$tmp/valid" valid
create_fixture "$tmp/bad-delta" delta-mismatch
create_fixture "$tmp/bad-archive" archive-mismatch
create_fixture "$tmp/bad-summary" summary-mismatch
create_fixture "$tmp/bad-text-summary" text-summary-mismatch
create_fixture "$tmp/bad-nonregular" nonregular
create_fixture "$tmp/bad-verifier" verifier-mismatch

"$verifier" "$valid" >"$tmp/valid.log"
grep -Fxq 'status=completed' "$valid/session.status"
grep -Fxq 'status=completed' "$valid/session-validation.env"
grep -Fxq 'client_set_ops=20' "$valid/session-validation.env"
grep -Fxq 'client_get_ops=180' "$valid/session-validation.env"
grep -Fxq 'server_delta_cmd_set=20' "$valid/session-validation.env"
grep -Fxq 'server_delta_cmd_get=180' "$valid/session-validation.env"
grep -Fxq 'server_link_speed_mbps=100' "$valid/session-validation.env"
grep -Fxq 'server_link_duplex=half' "$valid/session-validation.env"
grep -Fxq \
  'server_memcached_sha256=0000000000000000000000000000000000000000000000000000000000000001' \
  "$valid/session-validation.env"
grep -Fxq \
  'client_memtier_sha256=0000000000000000000000000000000000000000000000000000000000000000' \
  "$valid/session-validation.env"
grep -Fxq "verifier_sha256=$verifier_sha" "$valid/session-validation.env"
platform_sha="$(sha256sum "$valid/client/client-platform.env" | awk '{print $1}')"
grep -Fxq "client_platform_sha256=$platform_sha" \
  "$valid/session-validation.env"
validation_sha="$(awk -F= '$1 == "validation_sha256" {print $2}' "$valid/session.status")"
[ -n "$validation_sha" ]
[ "$validation_sha" = \
  "$(sha256sum "$valid/session-validation.env" | awk '{print $1}')" ]

expect_reject "$bad_delta" delta-mismatch \
  'client JSON 합계와 server workload-validation 값이 일치하지 않습니다.'
expect_reject "$bad_archive" archive-mismatch \
  'client archive 내용과 합친 client result가 다릅니다.'
expect_reject "$bad_summary" summary-mismatch \
  'client memtier JSON/summary 검증 실패'
expect_reject "$bad_text_summary" text-summary-mismatch \
  'client memtier JSON/summary 검증 실패'
expect_reject "$bad_nonregular" nonregular \
  'result 안에는 regular file과 directory만 허용합니다:'
expect_reject "$bad_verifier" verifier-mismatch \
  'server bench verifier SHA-256이 실행 verifier와 다릅니다.'

unsafe="$tmp/module-memcached/org/macb/run..evil"
mkdir -p "$unsafe"
if "$verifier" "$unsafe" >"$tmp/unsafe-run-id.log" 2>&1; then
  printf 'verifier accepted unsafe run ID\n' >&2
  exit 1
fi
grep -Fq '안전하지 않은 MACB run ID입니다:' "$tmp/unsafe-run-id.log"

printf 'macb_session_verifier_tests=OK\n'
