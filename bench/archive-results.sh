#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib/common.sh"

usage() {
  cat >&2 <<EOF
Usage: $0 [--require-complete|--forensic]

기본 mode는 현재까지의 유효한 결과만 보존하는 incremental archive입니다.
MISSING matrix cell은 허용하지만 incomplete/invalid/mixed result는 거부합니다.
--require-complete는 25/25 PASS일 때만 archive를 만듭니다.
--forensic은 실패/incomplete attempt도 삭제 없이 보존하는 조사용 archive이며,
completed result의 checksum 계약과 전체 tree 안전성은 그대로 검증합니다.
EOF
}

mode=incremental
case "$#" in
  0) ;;
  1)
    case "$1" in
      --require-complete) mode=require-complete ;;
      --forensic) mode=forensic ;;
      *)
        usage
        exit 2
        ;;
    esac
    ;;
  *)
    usage
    exit 2
    ;;
esac

need python3
need xz
need sha256sum
need flock
need findmnt

root="$BENCH_ROOT"
results="$RESULT_ROOT"
archive_dir="$root/archive"
audit_helper="$root/lib/archive_audit.py"
matrix_checker="$root/matrix-status.py"

[[ "$results" = /* ]] || die "RESULT_ROOT는 절대경로여야 합니다: $results"
[ -d "$results" ] && [ ! -L "$results" ] ||
  die "results root가 없거나 실제 directory가 아닙니다: $results"
[ -f "$audit_helper" ] && [ ! -L "$audit_helper" ] ||
  die "archive audit helper가 없거나 symlink입니다: $audit_helper"
[ -f "$matrix_checker" ] && [ ! -L "$matrix_checker" ] ||
  die "matrix checker가 없거나 symlink입니다: $matrix_checker"
mkdir -p "$archive_dir"
[ -d "$archive_dir" ] && [ ! -L "$archive_dir" ] ||
  die "archive directory가 실제 directory가 아닙니다: $archive_dir"
require_local_path "$results"
require_local_path "$archive_dir"

# 모든 result writer가 전체 workload 동안 shared lock을 잡는다. 여기서는
# non-blocking exclusive lock을 잡아 실행 중 측정과 섞인 snapshot을 거부한다.
acquire_result_archive_lock

stamp="$(date +%Y%m%d-%H%M%S-%N)"
out="$archive_dir/results-$stamp.tar.xz"
checksum="$out.sha256"
[ ! -e "$out" ] && [ ! -L "$out" ] &&
  [ ! -e "$checksum" ] && [ ! -L "$checksum" ] ||
  die "기존 archive/checksum을 덮어쓰지 않습니다: $out"

work="$(mktemp -d "$archive_dir/.archive-results.$stamp.XXXXXX")" ||
  die "archive staging directory 생성 실패"
case "$work" in
  "$archive_dir"/.archive-results."$stamp".*) ;;
  *) die "안전하지 않은 archive staging path입니다: $work" ;;
esac
audit="$work/archive-audit"
plan="$work/archive-plan.json"
tmp_archive="$work/results-$stamp.tar.xz"
tmp_checksum="$work/results-$stamp.tar.xz.sha256"
mkdir "$audit"

success=0
published_archive=0
published_checksum=0
archive_identity=""
checksum_identity=""
cleanup() {
  local rc=$?
  if [ "$success" -ne 1 ]; then
    if [ "$published_checksum" -eq 1 ] &&
       [ -f "$checksum" ] && [ ! -L "$checksum" ] &&
       [ "$(stat -Lc '%d:%i' -- "$checksum" 2>/dev/null || true)" = "$checksum_identity" ]; then
      rm -f -- "$checksum"
    fi
    if [ "$published_archive" -eq 1 ] &&
       [ -f "$out" ] && [ ! -L "$out" ] &&
       [ "$(stat -Lc '%d:%i' -- "$out" 2>/dev/null || true)" = "$archive_identity" ]; then
      rm -f -- "$out"
    fi
  fi
  case "$work" in
    "$archive_dir"/.archive-results."$stamp".*)
      rm -rf -- "$work"
      ;;
  esac
  return "$rc"
}
trap cleanup EXIT

prepare_args=()
[ "$mode" != forensic ] || prepare_args+=(--allow-failures)
python3 -B "$audit_helper" prepare \
  --bench-root "$root" \
  --results-root "$results" \
  --audit-dir "$audit" \
  --plan "$plan" \
  "${prepare_args[@]}"

set +e
python3 -B "$matrix_checker" --results-root "$results" --json \
  >"$audit/matrix-status.json"
matrix_json_rc=$?
python3 -B "$matrix_checker" --results-root "$results" \
  >"$audit/matrix-status.txt"
matrix_text_rc=$?
set -e
[ "$matrix_json_rc" -eq "$matrix_text_rc" ] ||
  die "matrix JSON/text 실행 상태가 다릅니다: json=$matrix_json_rc text=$matrix_text_rc"
case "$matrix_json_rc" in
  0|1) ;;
  *) die "matrix checker 실행 자체가 실패했습니다: status=$matrix_json_rc" ;;
esac
python3 -B "$audit_helper" check-matrix \
  --matrix-json "$audit/matrix-status.json" \
  --mode "$mode"

matrix_complete="$(
  python3 - "$audit/matrix-status.json" <<'PY'
import json
import sys
payload = json.load(open(sys.argv[1], encoding="utf-8"))
print("yes" if payload["complete"] else "no")
PY
)"
if [ "$matrix_complete" = yes ]; then
  [ "$matrix_json_rc" -eq 0 ] ||
    die "complete matrix인데 checker exit가 0이 아닙니다."
else
  [ "$matrix_json_rc" -eq 1 ] ||
    die "incomplete matrix인데 checker exit가 1이 아닙니다."
fi

created_at="$(date --iso-8601=ns)"
python3 - "$audit/matrix-status.json" "$audit/archive-status.json" \
  "$mode" "$created_at" "$matrix_json_rc" "$results" \
  "${BENCH_RESULT_LOCK_FILE:-$root/.pts-bench-results.lock}" <<'PY'
import json
import sys

matrix_path, output, mode, created_at, matrix_exit, results_root, lock = sys.argv[1:]
with open(matrix_path, encoding="utf-8") as stream:
    matrix = json.load(stream)
payload = {
    "format": "pts-bench-results-archive-v2",
    "mode": mode,
    "created_at": created_at,
    "matrix_exit_code": int(matrix_exit),
    "matrix_complete": matrix["complete"],
    "matrix_passed": matrix["passed"],
    "matrix_required": matrix["required"],
    "matrix_counts": matrix["counts"],
    "source_snapshot": "bench-source/",
    "results_snapshot": "results/",
    "result_sha_manifest": "archive-audit/result-tree.sha256",
    "source_sha_manifest": "archive-audit/source-tree.sha256",
    "result_contract_audit": "archive-audit/result-contracts.json",
    "matrix_json": "archive-audit/matrix-status.json",
    "matrix_text": "archive-audit/matrix-status.txt",
    "original_results_root": results_root,
    "result_lock": lock,
    "result_lock_mode": "exclusive",
}
with open(output, "x", encoding="utf-8") as stream:
    json.dump(payload, stream, ensure_ascii=False, indent=2)
    stream.write("\n")
PY

# Matrix 검사와 audit metadata 작성 동안 source/result가 바뀌지 않았는지
# 다시 확인한다. writer lock을 따르지 않는 수동 변경도 hash/identity로 잡는다.
python3 -B "$audit_helper" assert-unchanged --plan "$plan"
python3 -B "$audit_helper" audit-manifest --audit-dir "$audit"
python3 -B "$audit_helper" build \
  --plan "$plan" \
  --audit-dir "$audit" \
  --output "$tmp_archive"
python3 -B "$audit_helper" assert-unchanged --plan "$plan"
xz --format=xz -t -- "$tmp_archive"
python3 -B "$audit_helper" verify \
  --plan "$plan" \
  --audit-dir "$audit" \
  --archive "$tmp_archive"

archive_digest="$(sha256sum "$tmp_archive" | awk '{print $1}')"
printf '%s  %s\n' "$archive_digest" "$(basename "$out")" >"$tmp_checksum"
(
  cd "$work"
  sha256sum -c "$(basename "$tmp_checksum")"
)

# Hard-link publication is atomic and fails instead of overwriting a path that
# appeared after the initial check. Both temporary files are on archive_dir FS.
archive_identity="$(stat -Lc '%d:%i' -- "$tmp_archive")"
checksum_identity="$(stat -Lc '%d:%i' -- "$tmp_checksum")"
ln -- "$tmp_archive" "$out" ||
  die "archive output이 동시에 생성되어 덮어쓰지 않습니다: $out"
published_archive=1
ln -- "$tmp_checksum" "$checksum" ||
  die "archive checksum이 동시에 생성되어 덮어쓰지 않습니다: $checksum"
published_checksum=1
(
  cd "$archive_dir"
  sha256sum -c "$(basename "$checksum")"
)

success=1
printf 'archive=%s\nchecksum=%s\nmode=%s\nmatrix=%s\n' \
  "$out" "$checksum" "$mode" \
  "$(
    python3 - "$audit/matrix-status.json" <<'PY'
import json
import sys
payload = json.load(open(sys.argv[1], encoding="utf-8"))
print(f'{payload["passed"]}/{payload["required"]}')
PY
  )"
