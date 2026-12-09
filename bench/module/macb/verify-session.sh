#!/usr/bin/env bash
set -euo pipefail

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

need() {
  command -v "$1" >/dev/null 2>&1 ||
    die "필요한 명령이 없습니다: $1"
}

# session.status와 session-validation.env도 archive 대상 result tree를
# 변경하므로 일반 runner와 같은 shared archive lock을 전체 검증 동안 잡는다.
# shellcheck source=../../lib/common.sh
source "$(dirname "$0")/../../lib/common.sh"

kv_get() {
  local file="$1" key="$2"
  [ -f "$file" ] && [ ! -L "$file" ] ||
    die "KEY=VALUE 파일이 없거나 symlink입니다: $file"
  awk -v wanted="$key" '
    index($0, wanted "=") == 1 {
      count++
      value = substr($0, length(wanted) + 2)
    }
    END {
      if (count != 1) {
        exit 1
      }
      print value
    }
  ' "$file" ||
    die "KEY가 없거나 중복됐습니다: file=$file key=$key"
}

assert_kv() {
  local file="$1" key="$2" expected="$3" actual
  actual="$(kv_get "$file" "$key")"
  [ "$actual" = "$expected" ] ||
    die "설정이 일치하지 않습니다: file=$file key=$key actual=$actual expected=$expected"
}

assert_completed() {
  local file="$1"
  assert_kv "$file" status completed
}

manifest_digest() {
  local file="$1" label="$2"
  [ -f "$file" ] && [ ! -L "$file" ] ||
    die "dependency checksum manifest가 없거나 symlink입니다: $file"
  awk -v wanted="$label" '
    $1 ~ /^[0-9a-f]{64}$/ && $2 == wanted {
      count++
      digest = $1
    }
    END {
      if (count != 1) exit 1
      print digest
    }
  ' "$file" ||
    die "dependency checksum이 없거나 중복됐습니다: file=$file label=$label"
}

bench_verifier_digest() {
  local file="$1"
  local wanted="./module/macb/verify-session.sh"
  [ -f "$file" ] && [ ! -L "$file" ] ||
    die "bench checksum manifest가 없거나 symlink입니다: $file"
  awk -v wanted="$wanted" '
    $2 == wanted {
      count++
      digest = $1
      if (NF != 2 || $1 !~ /^[0-9a-f]{64}$/) {
        invalid = 1
      }
    }
    END {
      if (count != 1 || invalid) exit 1
      print digest
    }
  ' "$file" ||
    die "bench verifier checksum이 없거나 중복/잘못됐습니다: file=$file path=$wanted"
}

assert_safe_result_tree() {
  local dir="$1" special
  [ -d "$dir" ] && [ ! -L "$dir" ] ||
    die "result directory가 없거나 symlink입니다: $dir"
  special="$(find "$dir" -mindepth 1 ! -type f ! -type d -print -quit)"
  [ -z "$special" ] ||
    die "result 안에는 regular file과 directory만 허용합니다: $special"
}

verify_result_checksums() {
  local dir="$1" manifest
  local line digest rel path count=0
  declare -A listed=()
  manifest="$dir/result-files.sha256"

  [ -s "$manifest" ] && [ ! -L "$manifest" ] ||
    die "result checksum manifest가 없습니다: $manifest"
  while IFS= read -r line || [ -n "$line" ]; do
    [[ "$line" =~ ^([0-9a-f]{64})\ \ \./([-A-Za-z0-9._/]+)$ ]] ||
      die "안전하지 않거나 잘못된 checksum 행입니다: $manifest"
    digest="${BASH_REMATCH[1]}"
    rel="${BASH_REMATCH[2]}"
    case "/$rel/" in
      *"/../"*|*"/./"*) die "checksum 경로가 안전하지 않습니다: $rel" ;;
    esac
    case "$rel" in
      run.status|result-files.sha256)
        die "checksum manifest가 제외 대상 파일을 포함합니다: $rel"
        ;;
    esac
    [[ ! -v "listed[$rel]" ]] ||
      die "checksum manifest에 중복 경로가 있습니다: $rel"
    path="$dir/$rel"
    [ -f "$path" ] && [ ! -L "$path" ] ||
      die "checksum 대상이 없거나 regular file이 아닙니다: $path"
    listed["$rel"]="$digest"
    count=$((count + 1))
  done <"$manifest"
  [ "$count" -gt 0 ] || die "빈 checksum manifest입니다: $manifest"

  while IFS= read -r -d '' path; do
    rel="${path#"$dir"/}"
    case "$rel" in
      run.status|result-files.sha256) continue ;;
    esac
    [[ -v "listed[$rel]" ]] ||
      die "checksum manifest에서 빠진 result file입니다: $path"
  done < <(find "$dir" -type f -print0)

  (
    cd "$dir"
    sha256sum --status -c result-files.sha256
  ) || die "result checksum 검증 실패: $dir"
}

write_session_status() {
  local state="$1" detail_key="$2" detail_value="$3" tmp
  [ ! -e "$session/session.status" ] ||
    [ -f "$session/session.status" ] ||
    die "session.status가 regular file이 아닙니다: $session/session.status"
  tmp="$(mktemp "$session/.session.status.tmp.XXXXXX")" ||
    die "session status 임시 파일 생성 실패"
  {
    printf 'status=%s\n' "$state"
    printf 'checked_at=%s\n' "$(date --iso-8601=ns)"
    printf 'run_id=%s\n' "$run_id"
    printf '%s=%s\n' "$detail_key" "$detail_value"
  } >"$tmp"
  chmod 0644 "$tmp"
  mv -f -- "$tmp" "$session/session.status"
}

for cmd in awk basename chmod date dirname find mktemp mv python3 readlink \
  sha256sum stat xz; do
  need "$cmd"
done

verifier_path_start="$(readlink -f -- "${BASH_SOURCE[0]}")" ||
  die "실행 중인 MACB verifier canonical path를 확인할 수 없습니다."
[ -f "$verifier_path_start" ] && [ ! -L "$verifier_path_start" ] ||
  die "실행 중인 MACB verifier가 regular file이 아닙니다: $verifier_path_start"
verifier_identity_start="$(
  stat -Lc 'dev=%d inode=%i size=%s mtime_seconds=%Y mtime=%y' \
    -- "$verifier_path_start"
)" || die "실행 중인 MACB verifier stat을 읽을 수 없습니다."
verifier_sha_start="$(sha256sum -- "$verifier_path_start" | awk '{print $1}')" ||
  die "실행 중인 MACB verifier SHA-256을 계산할 수 없습니다."
[[ "$verifier_sha_start" =~ ^[0-9a-f]{64}$ ]] ||
  die "실행 중인 MACB verifier SHA-256 형식이 잘못됐습니다."
[ "$(
  stat -Lc 'dev=%d inode=%i size=%s mtime_seconds=%Y mtime=%y' \
    -- "$verifier_path_start"
)" = "$verifier_identity_start" ] ||
  die "초기 SHA-256 계산 중 MACB verifier identity가 변경됐습니다."

assert_verifier_unchanged() {
  local current_path current_identity current_sha final_identity
  current_path="$(readlink -f -- "${BASH_SOURCE[0]}")" ||
    die "MACB verifier canonical path를 다시 확인할 수 없습니다."
  [ "$current_path" = "$verifier_path_start" ] ||
    die "검증 중 MACB verifier canonical path가 변경됐습니다."
  current_identity="$(
    stat -Lc 'dev=%d inode=%i size=%s mtime_seconds=%Y mtime=%y' \
      -- "$current_path"
  )" || die "MACB verifier stat을 다시 읽을 수 없습니다."
  [ "$current_identity" = "$verifier_identity_start" ] ||
    die "검증 중 MACB verifier identity가 변경됐습니다."
  current_sha="$(sha256sum -- "$current_path" | awk '{print $1}')" ||
    die "MACB verifier SHA-256을 다시 계산할 수 없습니다."
  [ "$current_sha" = "$verifier_sha_start" ] ||
    die "검증 중 MACB verifier SHA-256이 변경됐습니다."
  final_identity="$(
    stat -Lc 'dev=%d inode=%i size=%s mtime_seconds=%Y mtime=%y' \
      -- "$current_path"
  )" || die "MACB verifier 최종 stat을 읽을 수 없습니다."
  [ "$final_identity" = "$verifier_identity_start" ] ||
    die "최종 SHA-256 계산 중 MACB verifier identity가 변경됐습니다."
}

[ "$#" -eq 1 ] || die "Usage: $0 <MACB session directory>"
input="$1"
[ -d "$input" ] && [ ! -L "$input" ] ||
  die "MACB session directory가 없거나 symlink입니다: $input"
session="$(readlink -f -- "$input")"
run_id="$(basename -- "$session")"
case "$run_id" in
  *[!A-Za-z0-9_.-]*|''|.|..|*..*)
    die "안전하지 않은 MACB run ID입니다: $run_id"
    ;;
esac
[ "$(basename -- "$(dirname -- "$session")")" = macb ] &&
  [ "$(basename -- "$(dirname -- "$(dirname -- "$(dirname -- "$session")")")")" = module-memcached ] ||
  die "예상한 result layout이 아닙니다: .../module-memcached/<variant>/macb/<run-id>"

server="$session/server"
client="$session/client"

acquire_result_writer_lock
status_armed=1
verified=0
summary_tmp=""
on_exit() {
  local rc=$?
  trap - EXIT
  if [ -n "$summary_tmp" ] && [ -e "$summary_tmp" ]; then
    rm -f -- "$summary_tmp"
  fi
  if [ "$verified" -ne 1 ] && [ "$status_armed" -eq 1 ]; then
    write_session_status invalid verifier_exit "$rc" >/dev/null 2>&1 || true
  fi
  exit "$rc"
}
trap on_exit EXIT
write_session_status verifying verifier_pid "$$"

assert_safe_result_tree "$server"
assert_safe_result_tree "$client"
assert_completed "$server/run.status"
assert_completed "$client/run.status"
assert_completed "$server/session.status"
verify_result_checksums "$server"
verify_result_checksums "$client"
server_verifier_sha="$(bench_verifier_digest "$server/bench-files.sha256")"
client_verifier_sha="$(bench_verifier_digest "$client/bench-files.sha256")"
[ "$server_verifier_sha" = "$verifier_sha_start" ] ||
  die "server bench verifier SHA-256이 실행 verifier와 다릅니다."
[ "$client_verifier_sha" = "$verifier_sha_start" ] ||
  die "client bench verifier SHA-256이 실행 verifier와 다릅니다."

server_session="$server/session.env"
server_metadata="$server/metadata.txt"
server_resolved="$server/resolved-config.env"
client_metadata="$client/metadata.txt"
client_resolved="$client/resolved-config.env"
workload="$server/workload-validation.env"

server_run_id="$(kv_get "$server_session" run_id)"
client_run_id="$(kv_get "$client_metadata" run_id)"
[ "$server_run_id" = "$run_id" ] && [ "$client_run_id" = "$run_id" ] ||
  die "directory/server/client run ID가 일치하지 않습니다."

server_variant="$(kv_get "$server_session" board_variant)"
client_variant="$(kv_get "$client_metadata" board_variant)"
case "$server_variant" in org|pts_mod) ;; *) die "잘못된 board variant입니다: $server_variant" ;; esac
[ "$client_variant" = "$server_variant" ] ||
  die "server/client variant가 다릅니다: server=$server_variant client=$client_variant"
layout_variant="$(basename -- "$(dirname -- "$(dirname -- "$session")")")"
[ "$layout_variant" = "$server_variant" ] ||
  die "result path와 기록된 variant가 다릅니다: path=$layout_variant recorded=$server_variant"

server_interface="$(kv_get "$server_session" interface)"
server_driver="$(kv_get "$server_session" driver)"
server_link_speed="$(kv_get "$server_session" link_speed_mbps)"
server_link_duplex="$(kv_get "$server_session" link_duplex)"
server_link_mtu="$(kv_get "$server_session" link_mtu)"
[[ "$server_interface" =~ ^[A-Za-z0-9_.:-]+$ &&
   "$server_driver" =~ ^[A-Za-z0-9_.+-]+$ ]] ||
  die "server MACB interface provenance 형식이 잘못됐습니다."
[ "$server_driver" = macb ] ||
  die "server interface driver가 macb가 아닙니다: $server_driver"
[ -n "$server_link_speed" ] && [ -n "$server_link_duplex" ] &&
  [ -n "$server_link_mtu" ] ||
  die "server negotiated link metadata가 비어 있습니다."

bind_ip="$(kv_get "$server_session" bind_ip)"
port="$(kv_get "$server_session" port)"
python3 - "$bind_ip" "$port" <<'PY' ||
import ipaddress
import sys

try:
    ipaddress.IPv4Address(sys.argv[1])
    port = int(sys.argv[2])
    assert str(port) == sys.argv[2] and 1 <= port <= 65535
except (AssertionError, ValueError):
    raise SystemExit("invalid server IPv4 address or port")
PY
  die "server IPv4 address 또는 port가 잘못됐습니다: $bind_ip:$port"
board_target="$bind_ip:$port"
assert_kv "$client_metadata" board_target "$board_target"

runs="$(kv_get "$server_session" runs)"
threads="$(kv_get "$server_session" memtier_threads)"
clients="$(kv_get "$server_session" memtier_clients_per_thread)"
requests="$(kv_get "$server_session" memtier_requests_per_client)"
ratio="$(kv_get "$server_session" memtier_ratio)"
data_size="$(kv_get "$server_session" memtier_data_size)"
for pair in \
  "runs:$runs" "threads:$threads" "clients:$clients" \
  "requests:$requests" "data_size:$data_size"; do
  name="${pair%%:*}"
  value="${pair#*:}"
  [[ "$value" =~ ^[1-9][0-9]*$ ]] ||
    die "$name 값이 양의 정수가 아닙니다: $value"
done
[[ "$ratio" =~ ^[0-9]+:[0-9]+$ ]] ||
  die "ratio가 SET:GET 정수 형식이 아닙니다: $ratio"

assert_kv "$client_metadata" runs "$runs"
assert_kv "$client_metadata" threads "$threads"
assert_kv "$client_metadata" clients_per_thread "$clients"
assert_kv "$client_metadata" requests_per_client "$requests"
assert_kv "$client_metadata" ratio "$ratio"
assert_kv "$client_metadata" data_size "$data_size"

client_hostname="$(kv_get "$client_metadata" client_hostname)"
client_interface="$(kv_get "$client_metadata" client_interface)"
client_driver="$(kv_get "$client_metadata" client_driver)"
client_uname="$(kv_get "$client_metadata" client_uname)"
client_git_memtier="$(kv_get "$client_metadata" git_memtier)"
client_memtier_sha="$(kv_get "$client_metadata" memtier_sha256)"
[[ "$client_memtier_sha" =~ ^[0-9a-f]{64}$ ]] ||
  die "client memtier SHA-256 형식이 잘못됐습니다."
server_git_memtier="$(kv_get "$server_metadata" git_memtier)"
[ "$server_git_memtier" = "$client_git_memtier" ] ||
  die "server/client memtier source commit이 다릅니다."
server_memcached_sha="$(
  manifest_digest "$server/dependency-binaries.sha256" macb-server-memcached
)"
client_manifest_memtier_sha="$(
  manifest_digest "$client/dependency-binaries.sha256" macb-client-memtier
)"
[[ "$server_memcached_sha" =~ ^[0-9a-f]{64}$ ]] ||
  die "server memcached SHA-256 형식이 잘못됐습니다."
[ "$client_manifest_memtier_sha" = "$client_memtier_sha" ] ||
  die "client metadata와 dependency manifest의 memtier SHA-256이 다릅니다."

client_platform="$client/client-platform.env"
[ -f "$client_platform" ] && [ ! -L "$client_platform" ] ||
  die "client platform provenance가 없거나 symlink입니다."
platform_policy_count="$(kv_get "$client_platform" cpufreq_policy_count)"
[[ "$platform_policy_count" =~ ^[0-9]+$ ]] ||
  die "client cpufreq policy count metadata가 숫자가 아닙니다."
assert_kv "$client_platform" nic_interface "$client_interface"
assert_kv "$client_platform" nic_driver "$client_driver"
platform_speed="$(kv_get "$client_platform" nic_speed_mbps)"
platform_duplex="$(kv_get "$client_platform" nic_duplex)"
platform_mtu="$(kv_get "$client_platform" nic_mtu)"
[ -n "$platform_speed" ] && [ -n "$platform_duplex" ] &&
  [ -n "$platform_mtu" ] ||
  die "client negotiated link metadata가 비어 있습니다."
client_platform_sha="$(sha256sum "$client_platform" | awk '{print $1}')"

assert_kv "$server_metadata" kernel_variant "$server_variant"
assert_kv "$server_resolved" KERNEL_VARIANT "$server_variant"
assert_kv "$server_resolved" RUNS "$runs"
assert_kv "$server_resolved" MEMCACHED_PORT "$port"
assert_kv "$server_resolved" MEMTIER_THREADS "$threads"
assert_kv "$server_resolved" MEMTIER_CLIENTS "$clients"
assert_kv "$server_resolved" MEMTIER_REQUESTS "$requests"
assert_kv "$server_resolved" MEMTIER_RATIO "$ratio"
assert_kv "$server_resolved" MEMTIER_DATA_SIZE "$data_size"
assert_kv "$client_resolved" RUNS "$runs"
assert_kv "$client_resolved" MEMCACHED_PORT "$port"
assert_kv "$client_resolved" MEMTIER_THREADS "$threads"
assert_kv "$client_resolved" MEMTIER_CLIENTS "$clients"
assert_kv "$client_resolved" MEMTIER_REQUESTS "$requests"
assert_kv "$client_resolved" MEMTIER_RATIO "$ratio"
assert_kv "$client_resolved" MEMTIER_DATA_SIZE "$data_size"

archive_name="client-$run_id.tar.xz"
archive="$session/$archive_name"
archive_checksum="$archive.sha256"
transfer_status="$session/client-transfer.status"
for file in "$archive" "$archive_checksum" "$transfer_status"; do
  [ -f "$file" ] && [ ! -L "$file" ] ||
    die "client transfer 증거가 없거나 symlink입니다: $file"
done
xz --format=xz -t -- "$archive" ||
  die "client archive xz 검증 실패: $archive"

mapfile -t checksum_lines <"$archive_checksum"
[ "${#checksum_lines[@]}" -eq 1 ] ||
  die "client archive checksum 파일은 정확히 한 행이어야 합니다."
[[ "${checksum_lines[0]}" =~ ^([0-9a-f]{64})\ \ (client-[A-Za-z0-9_.-]+\.tar\.xz)$ ]] ||
  die "client archive checksum 형식이 잘못됐습니다."
[ "${BASH_REMATCH[2]}" = "$archive_name" ] ||
  die "client archive checksum의 파일명이 run ID와 다릅니다."
archive_digest="${BASH_REMATCH[1]}"
(
  cd "$session"
  sha256sum --status -c "$archive_name.sha256"
) || die "client archive SHA-256 검증 실패"
[ "$(sha256sum "$archive" | awk '{print $1}')" = "$archive_digest" ] ||
  die "client archive digest가 checksum 파일과 다릅니다."
assert_completed "$transfer_status"
assert_kv "$transfer_status" archive "$archive_name"
assert_kv "$transfer_status" sha256 "$archive_digest"

python3 - "$archive" "$client" <<'PY' ||
import hashlib
import os
from pathlib import Path, PurePosixPath
import sys
import tarfile

archive = Path(sys.argv[1])
client = Path(sys.argv[2])
seen = set()
archive_files = {}
try:
    with tarfile.open(archive, mode="r:xz") as tf:
        for member in tf.getmembers():
            name = member.name.rstrip("/")
            path = PurePosixPath(name)
            if (
                not name
                or path.is_absolute()
                or any(part in ("", ".", "..") for part in path.parts)
                or path.parts[0] != "client"
                or name in seen
            ):
                raise ValueError(f"unsafe or duplicate archive member: {member.name!r}")
            seen.add(name)
            if member.isdir():
                continue
            if not member.isfile():
                raise ValueError(f"non-regular archive member: {member.name!r}")
            extracted = tf.extractfile(member)
            if extracted is None:
                raise ValueError(f"cannot read archive member: {member.name!r}")
            digest = hashlib.sha256()
            while chunk := extracted.read(1024 * 1024):
                digest.update(chunk)
            archive_files["/".join(path.parts[1:])] = (member.size, digest.hexdigest())
except (OSError, tarfile.TarError, ValueError) as error:
    raise SystemExit(f"client archive validation failed: {error}")

disk_files = {}
for root, dirs, files in os.walk(client, followlinks=False):
    root_path = Path(root)
    for entry in dirs:
        path = root_path / entry
        if path.is_symlink():
            raise SystemExit(f"symlink in extracted client tree: {path}")
    for entry in files:
        path = root_path / entry
        if path.is_symlink() or not path.is_file():
            raise SystemExit(f"non-regular file in extracted client tree: {path}")
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
        disk_files[path.relative_to(client).as_posix()] = (path.stat().st_size, digest.hexdigest())

if archive_files != disk_files:
    missing = sorted(set(disk_files) - set(archive_files))
    extra = sorted(set(archive_files) - set(disk_files))
    changed = sorted(
        name for name in set(archive_files) & set(disk_files)
        if archive_files[name] != disk_files[name]
    )
    raise SystemExit(
        f"archive/client tree mismatch: missing={missing} extra={extra} changed={changed}"
    )
PY
  die "client archive 내용과 합친 client result가 다릅니다."

json_totals="$(
  python3 - "$client" "$runs" "$threads" "$clients" "$requests" "$ratio" <<'PY'
import csv
import json
import math
from pathlib import Path
import sys

root = Path(sys.argv[1])
runs, threads, clients, requests = map(int, sys.argv[2:6])
set_ratio, get_ratio = map(int, sys.argv[6].split(":"))
if set_ratio + get_ratio <= 0:
    raise SystemExit("zero SET:GET ratio")
expected_per_run = threads * clients * requests
expected_names = {f"run-{run}.json" for run in range(1, runs + 1)}
actual_names = {path.name for path in root.glob("run-*.json")}
if actual_names != expected_names:
    raise SystemExit(
        f"unexpected memtier JSON set: missing={sorted(expected_names - actual_names)} "
        f"extra={sorted(actual_names - expected_names)}"
    )

def integer(value, label):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise SystemExit(f"{label} is not a non-negative integer: {value!r}")
    return value

def finite(value, label, positive=False):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SystemExit(f"{label} is not numeric: {value!r}")
    number = float(value)
    if not math.isfinite(number) or (positive and number <= 0):
        raise SystemExit(f"{label} is invalid: {value!r}")
    return number

records = []
sum_sets = sum_gets = sum_totals = 0
ratio_limit = threads * clients * (set_ratio + get_ratio)
for run in range(1, runs + 1):
    path = root / f"run-{run}.json"
    if path.is_symlink() or not path.is_file():
        raise SystemExit(f"invalid memtier JSON file: {path}")
    try:
        all_stats = json.loads(path.read_text(encoding="utf-8"))["ALL STATS"]
        set_stats = all_stats["Sets"]
        get_stats = all_stats["Gets"]
        sets = integer(set_stats["Count"], f"run {run} Sets.Count")
        gets = integer(get_stats["Count"], f"run {run} Gets.Count")
        totals = all_stats["Totals"]
        count = integer(totals["Count"], f"run {run} Totals.Count")
        errors = integer(totals["Connection Errors"], f"run {run} Connection Errors")
        set_ops = finite(
            set_stats["Ops/sec"], f"run {run} Sets.Ops/sec", positive=True
        )
        set_latency = finite(
            set_stats["Average Latency"],
            f"run {run} Sets.Average Latency",
            positive=True,
        )
        get_ops = finite(
            get_stats["Ops/sec"], f"run {run} Gets.Ops/sec", positive=True
        )
        get_latency = finite(
            get_stats["Average Latency"],
            f"run {run} Gets.Average Latency",
            positive=True,
        )
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        raise SystemExit(f"invalid memtier JSON {path}: {error}")
    if count != expected_per_run or sets + gets != count or errors != 0:
        raise SystemExit(
            f"invalid op counts in run {run}: sets={sets} gets={gets} "
            f"total={count} expected={expected_per_run} errors={errors}"
        )
    if abs(sets * get_ratio - gets * set_ratio) > ratio_limit:
        raise SystemExit(f"invalid SET:GET distribution in run {run}")
    records.append(
        (run, set_ops, set_latency, get_ops, get_latency)
    )
    sum_sets += sets
    sum_gets += gets
    sum_totals += count

summary = root / "summary.csv"
expected_header = [
    "run", "set_ops_sec", "set_latency_ms", "get_ops_sec", "get_latency_ms",
]
try:
    with summary.open(newline="", encoding="utf-8") as stream:
        rows = list(csv.reader(stream))
except OSError as error:
    raise SystemExit(f"cannot read summary.csv: {error}")
if not rows or rows[0] != expected_header or len(rows[1:]) != runs:
    raise SystemExit("summary.csv header or row count is invalid")
for expected, row in zip(records, rows[1:]):
    if len(row) != len(expected_header):
        raise SystemExit("summary.csv column count is invalid")
    try:
        observed_run = int(row[0])
        performance = [float(value) for value in row[1:]]
    except ValueError as error:
        raise SystemExit(f"summary.csv contains non-numeric data: {error}")
    if observed_run != expected[0]:
        raise SystemExit("summary.csv run number mismatch")
    if any(not math.isfinite(value) for value in performance):
        raise SystemExit("summary.csv contains invalid performance data")
    for label, observed_value, expected_value in zip(
        ("SET Ops/sec", "SET Latency", "GET Ops/sec", "GET Latency"),
        performance,
        expected[1:],
    ):
        if not math.isclose(
            observed_value,
            expected_value,
            rel_tol=1e-12,
            abs_tol=1e-12,
        ):
            raise SystemExit(
                f"summary.csv {label} mismatch: "
                f"observed={observed_value} expected={expected_value}"
            )

text_summary = root / "summary.txt"
if text_summary.is_symlink() or not text_summary.is_file():
    raise SystemExit("summary.txt is missing or not a regular file")
try:
    text_lines = text_summary.read_text(encoding="utf-8").splitlines()
except (OSError, UnicodeError) as error:
    raise SystemExit(f"cannot read summary.txt: {error}")
if (
    len(text_lines) != 4
    or text_lines[0]
    != f"Memcached SET/GET latency (mean of {runs} runs; lower is better)"
    or text_lines[1].split() != ["operation", "latency_ms"]
):
    raise SystemExit("summary.txt title, header, or row count is invalid")
text_values = {}
for row_number, line in enumerate(text_lines[2:], start=3):
    fields = line.split()
    if (
        len(fields) != 2
        or fields[0] not in {"SET", "GET"}
        or fields[0] in text_values
    ):
        raise SystemExit(f"summary.txt row {row_number} is invalid")
    try:
        latency = float(fields[1])
    except ValueError as error:
        raise SystemExit(
            f"summary.txt row {row_number} contains non-numeric data: {error}"
        )
    text_values[fields[0]] = finite(
        latency,
        f"summary.txt row {row_number} latency",
        positive=True,
    )
expected_text = {
    "SET": sum(record[2] for record in records) / runs,
    "GET": sum(record[4] for record in records) / runs,
}
if set(text_values) != set(expected_text):
    raise SystemExit("summary.txt operation set is invalid")
for operation, expected_value in expected_text.items():
    observed_value = text_values[operation]
    if not math.isclose(
        observed_value,
        expected_value,
        rel_tol=0,
        abs_tol=0.00051,
    ):
        raise SystemExit(
            f"summary.txt {operation} Latency mismatch: "
            f"observed={observed_value} expected={expected_value}"
        )

expected_total = runs * expected_per_run
ratio_delta = abs(sum_sets * get_ratio - sum_gets * set_ratio)
ratio_tolerance = runs * ratio_limit
print(
    sum_sets, sum_gets, sum_totals, expected_per_run, expected_total,
    ratio_delta, ratio_tolerance, sep="\t"
)
PY
)" || die "client memtier JSON/summary 검증 실패"
IFS=$'\t' read -r sum_sets sum_gets sum_totals expected_per_run \
  expected_total ratio_delta ratio_tolerance <<<"$json_totals"
client_ratio_delta="$ratio_delta"
client_ratio_tolerance="$ratio_tolerance"

before_cmd_get=""
before_cmd_set=""
after_cmd_get=""
after_cmd_set=""
delta_cmd_get=""
delta_cmd_set=""
actual_total_ops=""
expected_total_ops=""
ratio_cross_delta=""
ratio_tolerance=""
for key in before_cmd_get before_cmd_set after_cmd_get after_cmd_set \
  delta_cmd_get delta_cmd_set actual_total_ops expected_total_ops \
  ratio_cross_delta ratio_tolerance; do
  value="$(kv_get "$workload" "$key")"
  [[ "$value" =~ ^(0|[1-9][0-9]*)$ ]] ||
    die "server workload 값이 음이 아닌 정수가 아닙니다: key=$key value=$value"
  printf -v "$key" '%s' "$value"
done
assert_kv "$workload" ratio "$ratio"
[ "$delta_cmd_get" = "$sum_gets" ] &&
  [ "$delta_cmd_set" = "$sum_sets" ] &&
  [ "$actual_total_ops" = "$sum_totals" ] &&
  [ "$expected_total_ops" = "$expected_total" ] &&
  [ "$ratio_cross_delta" = "$client_ratio_delta" ] &&
  [ "$ratio_tolerance" = "$client_ratio_tolerance" ] ||
  die "client JSON 합계와 server workload-validation 값이 일치하지 않습니다."

python3 - "$before_cmd_get" "$before_cmd_set" "$after_cmd_get" \
  "$after_cmd_set" "$delta_cmd_get" "$delta_cmd_set" <<'PY' ||
import sys

before_get, before_set, after_get, after_set, delta_get, delta_set = map(int, sys.argv[1:])
if after_get - before_get != delta_get or after_set - before_set != delta_set:
    raise SystemExit("server before/after counters do not match recorded deltas")
PY
  die "server memcached before/after counter와 delta가 일치하지 않습니다."

# 검증 중 raw result 또는 전송 archive가 바뀐 경우 완료 marker를 만들지 않는다.
verify_result_checksums "$server"
verify_result_checksums "$client"
xz --format=xz -t -- "$archive" ||
  die "최종 확인 중 client archive xz 검증 실패"
[ "$(sha256sum "$archive" | awk '{print $1}')" = "$archive_digest" ] ||
  die "검증 중 client archive가 변경됐습니다."

server_manifest_sha="$(sha256sum "$server/result-files.sha256" | awk '{print $1}')"
client_manifest_sha="$(sha256sum "$client/result-files.sha256" | awk '{print $1}')"
assert_verifier_unchanged
summary_tmp="$(mktemp "$session/.session-validation.env.tmp.XXXXXX")" ||
  die "session validation 요약 임시 파일 생성 실패"
{
  printf 'status=completed\n'
  printf 'verified_at=%s\n' "$(date --iso-8601=ns)"
  printf 'run_id=%s\n' "$run_id"
  printf 'board_variant=%s\n' "$server_variant"
  printf 'board_target=%s\n' "$board_target"
  printf 'server_interface=%s\nserver_driver=%s\n' \
    "$server_interface" "$server_driver"
  printf 'server_link_speed_mbps=%s\n' "$server_link_speed"
  printf 'server_link_duplex=%s\nserver_link_mtu=%s\n' \
    "$server_link_duplex" "$server_link_mtu"
  printf 'runs=%s\nthreads=%s\nclients_per_thread=%s\nrequests_per_client=%s\n' \
    "$runs" "$threads" "$clients" "$requests"
  printf 'ratio=%s\ndata_size=%s\n' "$ratio" "$data_size"
  printf 'client_hostname=%s\nclient_interface=%s\nclient_driver=%s\n' \
    "$client_hostname" "$client_interface" "$client_driver"
  printf 'client_uname_sha256=%s\n' \
    "$(printf '%s' "$client_uname" | sha256sum | awk '{print $1}')"
  printf 'client_platform_sha256=%s\n' "$client_platform_sha"
  printf 'server_git_memtier=%s\nserver_memcached_sha256=%s\n' \
    "$server_git_memtier" "$server_memcached_sha"
  printf 'client_git_memtier=%s\nclient_memtier_sha256=%s\n' \
    "$client_git_memtier" "$client_memtier_sha"
  printf 'expected_ops_per_run=%s\nexpected_total_ops=%s\n' \
    "$expected_per_run" "$expected_total"
  printf 'client_set_ops=%s\nclient_get_ops=%s\nclient_total_ops=%s\n' \
    "$sum_sets" "$sum_gets" "$sum_totals"
  printf 'server_delta_cmd_set=%s\nserver_delta_cmd_get=%s\nserver_total_ops=%s\n' \
    "$delta_cmd_set" "$delta_cmd_get" "$actual_total_ops"
  printf 'ratio_cross_delta=%s\nratio_tolerance=%s\n' \
    "$client_ratio_delta" "$client_ratio_tolerance"
  printf 'archive=%s\narchive_sha256=%s\n' "$archive_name" "$archive_digest"
  printf 'server_result_manifest_sha256=%s\n' "$server_manifest_sha"
  printf 'client_result_manifest_sha256=%s\n' "$client_manifest_sha"
  printf 'verifier_sha256=%s\n' "$verifier_sha_start"
} >"$summary_tmp"
chmod 0644 "$summary_tmp"
mv -f -- "$summary_tmp" "$session/session-validation.env"
summary_tmp=""
summary_sha="$(sha256sum "$session/session-validation.env" | awk '{print $1}')"
assert_verifier_unchanged
write_session_status completed validation_sha256 "$summary_sha"
verified=1

printf '[bench] MACB paired session 검증 완료: %s\n' "$session"
