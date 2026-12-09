#!/usr/bin/env bash
set -euo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
importer="$here/../import-client.sh"
verifier="$here/../verify-session.sh"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT

mkdir "$tmp/mock-bin"
cat >"$tmp/mock-bin/id" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = -u ]; then
  printf '0\n'
else
  exec /usr/bin/id "$@"
fi
EOF
chmod +x "$tmp/mock-bin/id"
export PATH="$tmp/mock-bin:$PATH"
export RESULT_ROOT="$tmp/results"
export BENCH_RESULT_LOCK_FILE="$tmp/result.lock"
export BENCH_MACB_LOCK_FILE="$tmp/macb.lock"

[ -x "$importer" ] || {
  printf 'MACB client importer is not executable: %s\n' "$importer" >&2
  exit 1
}
verifier_sha="$(sha256sum "$(readlink -f -- "$verifier")" | awk '{print $1}')"

write_result_manifest() {
  local result="$1" temporary
  temporary="$result/result-files.sha256.tmp"
  (
    cd "$result"
    find . -type f \
      ! -path ./run.status \
      ! -path ./result-files.sha256 \
      ! -path ./result-files.sha256.tmp \
      -print0 |
      sort -z |
      xargs -0 -r sha256sum >"$temporary"
  )
  mv "$temporary" "$result/result-files.sha256"
}

write_server() {
  local session="$1" run_id="$2"
  local server="$session/server"
  mkdir -p "$server"
  printf '%s  ./module/macb/verify-session.sh\n' "$verifier_sha" \
    >"$server/bench-files.sha256"
  printf 'status=completed\n' >"$server/run.status"
  printf 'status=completed\n' >"$server/session.status"
  {
    printf 'run_id=%s\n' "$run_id"
    cat <<'EOF'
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
  } >"$server/session.env"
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
  cat >"$server/workload-validation.env" <<'EOF'
before_cmd_get=10
before_cmd_set=5
after_cmd_get=190
after_cmd_set=25
delta_cmd_get=180
delta_cmd_set=20
actual_total_ops=200
expected_total_ops=200
ratio=1:9
ratio_cross_delta=0
ratio_tolerance=20
EOF
  write_result_manifest "$server"
}

write_client() {
  local client="$1" run_id="$2"
  mkdir -p "$client"
  printf '%s  ./module/macb/verify-session.sh\n' "$verifier_sha" \
    >"$client/bench-files.sha256"
  printf 'status=completed\n' >"$client/run.status"
  {
    printf 'run_id=%s\n' "$run_id"
    cat <<'EOF'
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
  } >"$client/metadata.txt"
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
cpu_online=0-3
cpufreq_policy_count=1
cpufreq_policy0_name=policy0
cpufreq_policy0_scaling_driver=fixture_cpufreq
cpufreq_policy0_scaling_governor=performance
cpufreq_policy0_scaling_min_freq=1200000
cpufreq_policy0_scaling_max_freq=1200000
nic_interface=enp1s0
nic_driver=fixture_nic
nic_speed_mbps=100
nic_duplex=half
nic_mtu=1500
EOF
  cat >"$client/summary.csv" <<'EOF'
run,set_ops_sec,set_latency_ms,get_ops_sec,get_latency_ms
"1",123.45,2.0,1111.05,2.5
EOF
  cat >"$client/summary.txt" <<'EOF'
Memcached SET/GET latency (mean of 1 runs; lower is better)
operation        latency_ms
SET                   2.000
GET                   2.500
EOF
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
  write_result_manifest "$client"
}

write_transfer_status() {
  local stage="$1" run_id="$2" archive digest
  archive="$stage/client-$run_id.tar.xz"
  (
    cd "$stage"
    sha256sum "client-$run_id.tar.xz" \
      >"client-$run_id.tar.xz.sha256"
  )
  digest="$(sha256sum "$archive" | awk '{print $1}')"
  {
    printf 'status=completed\n'
    printf 'archive=client-%s.tar.xz\n' "$run_id"
    printf 'sha256=%s\n' "$digest"
    printf 'completed_at=2026-07-24T00:00:00+09:00\n'
  } >"$stage/client-transfer.status"
}

create_fixture() {
  local run_id="$1" session stage build
  session="$RESULT_ROOT/module-memcached/org/macb/$run_id"
  stage="$tmp/stage-$run_id"
  build="$tmp/build-$run_id"
  mkdir -p "$session" "$stage" "$build"
  write_server "$session" "$run_id"
  write_client "$build/client" "$run_id"
  tar -C "$build" -cJf "$stage/client-$run_id.tar.xz" client
  write_transfer_status "$stage" "$run_id"
}

expect_reject_clean() {
  local run_id="$1" log="$2" session
  session="$RESULT_ROOT/module-memcached/org/macb/$run_id"
  if "$importer" org "$run_id" "$tmp/stage-$run_id" >"$log" 2>&1; then
    printf 'importer accepted invalid fixture: %s\n' "$run_id" >&2
    exit 1
  fi
  [ ! -e "$session/client" ]
  [ ! -e "$session/client-$run_id.tar.xz" ]
  [ ! -e "$session/client-$run_id.tar.xz.sha256" ]
  [ ! -e "$session/client-transfer.status" ]
}

# Valid end-to-end import and paired verifier.
create_fixture run1
"$importer" org run1 "$tmp/stage-run1" >"$tmp/valid.log"
valid="$RESULT_ROOT/module-memcached/org/macb/run1"
grep -Fxq 'status=completed' "$valid/session.status"
grep -Fxq 'status=completed' "$valid/session-validation.env"
[ -d "$valid/client" ] && [ ! -L "$valid/client" ]
[ -f "$valid/client-run1.tar.xz" ] && [ ! -L "$valid/client-run1.tar.xz" ]
! find "$valid" -maxdepth 1 -name '.client-import.*' -print -quit | grep -q .

# Existing target must be preserved and no partial targets may be published.
create_fixture run2
overwrite="$RESULT_ROOT/module-memcached/org/macb/run2"
printf 'do-not-overwrite\n' >"$overwrite/client-transfer.status"
if "$importer" org run2 "$tmp/stage-run2" >"$tmp/overwrite.log" 2>&1; then
  printf 'importer overwrote an existing target\n' >&2
  exit 1
fi
grep -Fxq 'do-not-overwrite' "$overwrite/client-transfer.status"
[ ! -e "$overwrite/client" ]
[ ! -e "$overwrite/client-run2.tar.xz" ]
[ ! -e "$overwrite/client-run2.tar.xz.sha256" ]
grep -Fq '기존 MACB client/import target을 덮어쓰지 않습니다:' \
  "$tmp/overwrite.log"

# A traversal/symlink tar is rejected before anything is published.
create_fixture run3
python3 - "$tmp/stage-run3/client-run3.tar.xz" <<'PY'
import io
import tarfile
import sys

with tarfile.open(sys.argv[1], "w:xz") as archive:
    root = tarfile.TarInfo("client")
    root.type = tarfile.DIRTYPE
    archive.addfile(root)
    status = b"status=completed\n"
    member = tarfile.TarInfo("client/run.status")
    member.size = len(status)
    archive.addfile(member, io.BytesIO(status))
    manifest = b"0" * 64 + b"  ./payload.txt\n"
    member = tarfile.TarInfo("client/result-files.sha256")
    member.size = len(manifest)
    archive.addfile(member, io.BytesIO(manifest))
    payload = b"payload"
    member = tarfile.TarInfo("client/payload.txt")
    member.size = len(payload)
    archive.addfile(member, io.BytesIO(payload))
    link = tarfile.TarInfo("client/../../outside")
    link.type = tarfile.SYMTYPE
    link.linkname = "/etc/passwd"
    archive.addfile(link)
PY
write_transfer_status "$tmp/stage-run3" run3
expect_reject_clean run3 "$tmp/malicious.log"
grep -Eq 'unsafe archive member name|non-regular archive member' \
  "$tmp/malicious.log"
[ ! -e "$tmp/outside" ]

# A canonical-name symlink member is rejected by type, independently of traversal.
create_fixture run5
python3 - "$tmp/stage-run5/client-run5.tar.xz" <<'PY'
import io
import tarfile
import sys

with tarfile.open(sys.argv[1], "w:xz") as archive:
    root = tarfile.TarInfo("client")
    root.type = tarfile.DIRTYPE
    archive.addfile(root)
    status = b"status=completed\n"
    member = tarfile.TarInfo("client/run.status")
    member.size = len(status)
    archive.addfile(member, io.BytesIO(status))
    link = tarfile.TarInfo("client/link")
    link.type = tarfile.SYMTYPE
    link.linkname = "/etc/passwd"
    archive.addfile(link)
    manifest = b"0" * 64 + b"  ./link\n"
    member = tarfile.TarInfo("client/result-files.sha256")
    member.size = len(manifest)
    archive.addfile(member, io.BytesIO(manifest))
PY
write_transfer_status "$tmp/stage-run5" run5
expect_reject_clean run5 "$tmp/symlink-member.log"
grep -Fq 'non-regular archive member is forbidden:' \
  "$tmp/symlink-member.log"

# A stage symlink is rejected before its target is opened.
create_fixture run6
mv "$tmp/stage-run6/client-run6.tar.xz.sha256" "$tmp/run6-real.sha256"
ln -s "$tmp/run6-real.sha256" "$tmp/stage-run6/client-run6.tar.xz.sha256"
expect_reject_clean run6 "$tmp/stage-symlink.log"
grep -Fq 'stage contains a symlink or non-regular entry:' \
  "$tmp/stage-symlink.log"

# If paired verification fails, only imported artifacts are rolled back.
create_fixture run4
verify_fail="$RESULT_ROOT/module-memcached/org/macb/run4"
printf 'status=invalid\nreason=older-attempt\n' \
  >"$verify_fail/session.status"
printf 'old-validation-marker\n' \
  >"$verify_fail/session-validation.env"
cp -p "$verify_fail/session.status" "$tmp/run4-session.status.before"
cp -p "$verify_fail/session-validation.env" \
  "$tmp/run4-session-validation.env.before"
sed -i \
  -e 's/actual_total_ops=200/actual_total_ops=201/' \
  -e 's/delta_cmd_set=20/delta_cmd_set=21/' \
  "$verify_fail/server/workload-validation.env"
write_result_manifest "$verify_fail/server"
server_before="$tmp/server-before.sha256"
(
  cd "$verify_fail/server"
  find . -type f -print0 | sort -z | xargs -0 sha256sum
) >"$server_before"
expect_reject_clean run4 "$tmp/verify-fail.log"
(
  cd "$verify_fail/server"
  find . -type f -print0 | sort -z | xargs -0 sha256sum
) >"$tmp/server-after.sha256"
cmp "$server_before" "$tmp/server-after.sha256"
cmp "$tmp/run4-session.status.before" "$verify_fail/session.status"
cmp "$tmp/run4-session-validation.env.before" \
  "$verify_fail/session-validation.env"

printf 'macb_client_import_tests=OK\n'
