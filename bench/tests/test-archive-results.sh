#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
helper="$root/lib/archive_audit.py"
tmp="$(mktemp -d)"
cleanup() { rm -rf -- "$tmp"; }
trap cleanup EXIT

fixture="$tmp/bench"
results="$fixture/results"
run="$results/example/org/default/20260724-000000-000000001"
audit="$tmp/audit"
plan="$tmp/plan.json"
archive="$tmp/results.tar.xz"
mkdir -p "$run" "$fixture/archive" "$fixture/dependencies/src" \
  "$fixture/results-x86/example" \
  "$fixture/dependencies/build" "$fixture/lib/__pycache__" \
  "$fixture/bench_memclient/dependencies/src" \
  "$fixture/bench_memclient/dependencies/build" \
  "$fixture/bench_memclient/results/example" \
  "$fixture/bench_memclient/archive" "$audit"
printf '#!/usr/bin/env bash\nprintf fixture\\n\n' >"$fixture/run.sh"
chmod 0755 "$fixture/run.sh"
printf 'secret=excluded\n' >"$fixture/config.local.env"
printf 'excluded archive\n' >"$fixture/archive/old.txt"
printf 'separate x86 result\n' >"$fixture/results-x86/example/result.txt"
printf 'excluded dependency\n' >"$fixture/dependencies/src/source.txt"
printf 'excluded bytecode\n' >"$fixture/lib/__pycache__/fixture.pyc"
printf 'nested secret=excluded\n' \
  >"$fixture/bench_memclient/config.local.env"
printf 'nested dependency\n' \
  >"$fixture/bench_memclient/dependencies/src/source.txt"
printf 'nested build\n' \
  >"$fixture/bench_memclient/dependencies/build/output.txt"
printf 'nested result\n' \
  >"$fixture/bench_memclient/results/example/result.txt"
printf 'nested archive\n' >"$fixture/bench_memclient/archive/old.txt"
printf 'gitdir: /tmp/example-worktree\n' >"$fixture/bench_memclient/.git"
printf 'payload\n' >"$run/raw.txt"
{
  printf 'status=completed\n'
  printf 'started_at=2026-07-24T00:00:00+09:00\n'
  printf 'completed_at=2026-07-24T00:00:01+09:00\n'
  printf 'pid=1\n'
} >"$run/run.status"
(
  cd "$run"
  sha256sum ./raw.txt >result-files.sha256
)

python3 -B "$helper" prepare \
  --bench-root "$fixture" \
  --results-root "$results" \
  --audit-dir "$audit" \
  --plan "$plan"
printf '{"fixture":true}\n' >"$audit/matrix-status.json"
python3 -B "$helper" audit-manifest --audit-dir "$audit"
python3 -B "$helper" assert-unchanged --plan "$plan"
python3 -B "$helper" build \
  --plan "$plan" --audit-dir "$audit" --output "$archive"
python3 -B "$helper" assert-unchanged --plan "$plan"
python3 -B "$helper" verify \
  --plan "$plan" --audit-dir "$audit" --archive "$archive"
python3 - "$archive" <<'PY'
import sys
import tarfile

with tarfile.open(sys.argv[1], "r:xz") as archive:
    names = set(archive.getnames())
required = {
    "results/example/org/default/20260724-000000-000000001/raw.txt",
    "bench-source/run.sh",
    "archive-audit/result-tree.sha256",
    "archive-audit/source-tree.sha256",
    "archive-audit/result-contracts.json",
    "archive-audit/audit-evidence.sha256",
}
missing = required - names
if missing:
    raise SystemExit(f"archive fixture missing members: {sorted(missing)}")
for excluded in (
    "bench-source/config.local.env",
    "bench-source/archive/old.txt",
    "bench-source/results-x86/example/result.txt",
    "bench-source/dependencies/src/source.txt",
    "bench-source/lib/__pycache__/fixture.pyc",
    "bench-source/bench_memclient/config.local.env",
    "bench-source/bench_memclient/dependencies/src/source.txt",
    "bench-source/bench_memclient/dependencies/build/output.txt",
    "bench-source/bench_memclient/results/example/result.txt",
    "bench-source/bench_memclient/archive/old.txt",
    "bench-source/bench_memclient/.git",
):
    if excluded in names:
        raise SystemExit(f"excluded source leaked into archive: {excluded}")
PY

printf 'mutated\n' >"$run/raw.txt"
if python3 -B "$helper" assert-unchanged --plan "$plan" \
    >/dev/null 2>&1; then
  printf 'TOCTOU mutation was not detected\n' >&2
  exit 1
fi
if python3 -B "$helper" prepare \
    --bench-root "$fixture" \
    --results-root "$results" \
    --audit-dir "$tmp" \
    --plan "$tmp/mismatch-plan.json" >/dev/null 2>&1; then
  printf 'result checksum mismatch was accepted\n' >&2
  exit 1
fi

(
  cd "$run"
  sha256sum ./raw.txt >result-files.sha256
)
mkfifo "$run/special.fifo"
if python3 -B "$helper" prepare \
    --bench-root "$fixture" \
    --results-root "$results" \
    --audit-dir "$tmp" \
    --plan "$tmp/special-plan.json" >/dev/null 2>&1; then
  printf 'special result node was accepted\n' >&2
  exit 1
fi
rm -f -- "$run/special.fifo"
ln -s run.sh "$fixture/source-link"
if python3 -B "$helper" prepare \
    --bench-root "$fixture" \
    --results-root "$results" \
    --audit-dir "$tmp" \
    --plan "$tmp/symlink-plan.json" >/dev/null 2>&1; then
  printf 'source symlink was accepted\n' >&2
  exit 1
fi

matrix="$tmp/matrix.json"
python3 - "$matrix" <<'PY'
import json
import sys

cells = [
    {
        "status": "MISSING",
        "selected": "-",
        "ignored_incomplete": 0,
        "ignored_invalid": 0,
    }
    for _ in range(25)
]
payload = {
    "complete": False,
    "passed": 0,
    "required": 25,
    "counts": {
        "PASS": 0,
        "MISSING": 25,
        "INCOMPLETE": 0,
        "INVALID": 0,
        "MIXED": 0,
    },
    "cells": cells,
}
with open(sys.argv[1], "w", encoding="utf-8") as stream:
    json.dump(payload, stream)
PY
python3 -B "$helper" check-matrix \
  --matrix-json "$matrix" --mode incremental
if python3 -B "$helper" check-matrix \
    --matrix-json "$matrix" --mode require-complete >/dev/null 2>&1; then
  printf 'incomplete matrix was accepted in --require-complete mode\n' >&2
  exit 1
fi
python3 - "$matrix" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    payload = json.load(stream)
payload["cells"][0]["status"] = "INVALID"
payload["counts"]["MISSING"] = 24
payload["counts"]["INVALID"] = 1
with open(sys.argv[1], "w", encoding="utf-8") as stream:
    json.dump(payload, stream)
PY
if python3 -B "$helper" check-matrix \
    --matrix-json "$matrix" --mode incremental >/dev/null 2>&1; then
  printf 'invalid matrix cell was accepted in incremental mode\n' >&2
  exit 1
fi
python3 -B "$helper" check-matrix \
  --matrix-json "$matrix" --mode forensic

forensic_fixture="$tmp/forensic-bench"
forensic_run="$forensic_fixture/results/example/org/default/20260724-000000-000000002"
forensic_audit="$tmp/forensic-audit"
mkdir -p "$forensic_run" "$forensic_audit"
printf 'partial payload\n' >"$forensic_run/raw.partial"
printf 'partial checksum state\n' \
  >"$forensic_run/result-files.sha256.tmp.1"
{
  printf 'status=incomplete\n'
  printf 'started_at=2026-07-24T00:00:00+09:00\n'
  printf 'pid=1\n'
} >"$forensic_run/run.status"
if python3 -B "$helper" prepare \
    --bench-root "$forensic_fixture" \
    --results-root "$forensic_fixture/results" \
    --audit-dir "$forensic_audit" \
    --plan "$tmp/forensic-strict-plan.json" >/dev/null 2>&1; then
  printf 'incomplete result was accepted in strict archive mode\n' >&2
  exit 1
fi
python3 -B "$helper" prepare \
  --bench-root "$forensic_fixture" \
  --results-root "$forensic_fixture/results" \
  --audit-dir "$forensic_audit" \
  --plan "$tmp/forensic-plan.json" \
  --allow-failures
grep -Fq '"status": "incomplete"' \
  "$forensic_audit/result-contracts.json"

# The external MACB client runs without sudo. Its default lock must therefore
# be creatable in a fresh ordinary-user bench checkout, not under /run/lock.
default_lock_bench="$tmp/default-lock-bench"
mkdir -p "$default_lock_bench/lib"
cp "$root/config.env" "$default_lock_bench/config.env"
cp "$root/lib/common.sh" "$default_lock_bench/lib/common.sh"
env -u BENCH_RESULT_LOCK_FILE \
  bash -c '
    source "$1"
    acquire_result_writer_lock
    expected="$BENCH_ROOT/.pts-bench-results.lock"
    [ -f "$expected" ] && [ ! -L "$expected" ]
    [ "$(stat -Lc "%a" -- "$expected")" = 666 ]
    release_result_lock
  ' default-lock-test "$default_lock_bench/lib/common.sh"

# A writer's shared lock must exclude the archive lock until the parent shell
# releases it. Dynamic descriptors avoid the eBPF/MACB fd 8/9 locks.
# shellcheck source=../lib/common.sh
source "$root/lib/common.sh"
BENCH_RESULT_LOCK_FILE="$tmp/result.lock"
acquire_result_writer_lock
[[ "$BENCH_RESULT_LOCK_FD" =~ ^[0-9]+$ ]] &&
  [ "$BENCH_RESULT_LOCK_FD" -ne 8 ] &&
  [ "$BENCH_RESULT_LOCK_FD" -ne 9 ]
if BENCH_RESULT_LOCK_FILE="$BENCH_RESULT_LOCK_FILE" \
    bash -c 'source "$1"; acquire_result_archive_lock' \
    archive-lock-test "$root/lib/common.sh" >/dev/null 2>&1; then
  printf 'exclusive archive lock was acquired while a writer was active\n' >&2
  exit 1
fi
release_result_lock
BENCH_RESULT_LOCK_FILE="$BENCH_RESULT_LOCK_FILE" \
  bash -c 'source "$1"; acquire_result_archive_lock' \
  archive-lock-test "$root/lib/common.sh"

quarantine_results="$tmp/quarantine-results"
quarantine_attempt="$quarantine_results/example/org/default/20260724-000000-000000003"
mkdir -p "$quarantine_attempt"
{
  printf 'status=incomplete\n'
  printf 'started_at=2026-07-24T00:00:00+09:00\n'
  printf 'pid=1\n'
} >"$quarantine_attempt/run.status"
quarantine_output="$(
  RESULT_ROOT="$quarantine_results" \
  BENCH_RESULT_LOCK_FILE="$tmp/quarantine.lock" \
    "$root/quarantine-result.sh" "$quarantine_attempt"
)"
[ ! -e "$quarantine_attempt" ]
quarantined_path="$(awk -F= '$1 == "quarantined" {print substr($0, index($0, "=") + 1)}' <<<"$quarantine_output")"
record_path="$(awk -F= '$1 == "record" {print substr($0, index($0, "=") + 1)}' <<<"$quarantine_output")"
[ -d "$quarantined_path" ] && [ -f "$record_path" ]
grep -Fq "original=$quarantine_attempt" "$record_path"

printf 'archive_results_tests=OK\n'
