#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/../../lib/common.sh"

need_root
for command_name in awk cp flock mktemp mv python3 rm xz; do
  need "$command_name"
done

[ "$#" -eq 3 ] ||
  die "Usage: $0 <org|pts_mod> <run-id> <absolute-stage-directory>"
board_variant="$1"
run_id="$2"
stage="$3"
case "$board_variant" in
  org|pts_mod) ;;
  *) die "board variant는 org 또는 pts_mod여야 합니다: $board_variant" ;;
esac
case "$run_id" in
  *[!A-Za-z0-9_.-]*|''|.|..|*..*)
    die "MACB_RUN_ID에는 영문, 숫자, _, ., -만 사용할 수 있고 . 또는 ..를 포함할 수 없습니다."
    ;;
esac
[[ "$stage" = /* ]] || die "stage directory는 절대경로여야 합니다: $stage"

helper="$(dirname "$0")/import-client-helper.py"
verifier="$(dirname "$0")/verify-session.sh"
[ -x "$helper" ] || die "MACB import helper가 실행 가능하지 않습니다: $helper"
[ -x "$verifier" ] || die "MACB session verifier가 실행 가능하지 않습니다: $verifier"

acquire_result_writer_lock
macb_lock="${BENCH_MACB_LOCK_FILE:-/run/lock/pts-bench-macb.lock}"
[[ "$macb_lock" = /* ]] || die "MACB lock path는 절대경로여야 합니다: $macb_lock"
exec 9>"$macb_lock"
flock -n 9 || die "다른 MACB server/import가 실행 중입니다."

session="$RESULT_ROOT/module-memcached/$board_variant/macb/$run_id"
server="$session/server"
"$helper" check-dirs --path "$session" --path "$server" --path "$stage"
require_local_path "$session"

require_completed_status() {
  local file="$1" count status
  [ -f "$file" ] && [ ! -L "$file" ] ||
    die "완료 status가 없거나 regular file이 아닙니다: $file"
  count="$(awk -F= '$1 == "status" {count++} END {print count + 0}' "$file")"
  status="$(awk -F= '$1 == "status" {print $2}' "$file")"
  [ "$count" -eq 1 ] && [ "$status" = completed ] ||
    die "status가 정확히 completed가 아닙니다: $file"
}

require_completed_status "$server/run.status"
require_completed_status "$server/session.status"

archive_name="client-$run_id.tar.xz"
for target in \
  "$session/client" \
  "$session/$archive_name" \
  "$session/$archive_name.sha256" \
  "$session/client-transfer.status"; do
  [ ! -e "$target" ] && [ ! -L "$target" ] ||
    die "기존 MACB client/import target을 덮어쓰지 않습니다: $target"
done

work="$(mktemp -d "$session/.client-import.$run_id.XXXXXXXX")" ||
  die "MACB import work directory 생성 실패"
case "$work" in
  "$session"/.client-import."$run_id".????????) ;;
  *) die "안전하지 않은 MACB import work directory입니다: $work" ;;
esac

success=0
verifier_started=0
rollback_ok=1

backup_parent_file() {
  local name="$1" target
  target="$session/$name"
  if [ -e "$target" ] || [ -L "$target" ]; then
    [ -f "$target" ] && [ ! -L "$target" ] ||
      die "기존 parent marker가 regular file이 아닙니다: $target"
    cp -p --no-dereference -- "$target" "$work/parent-before-$name"
    printf 'present\n' >"$work/parent-before-$name.state"
  else
    printf 'absent\n' >"$work/parent-before-$name.state"
  fi
}

restore_parent_file() {
  local name="$1" target state temporary
  target="$session/$name"
  state="$(cat "$work/parent-before-$name.state")"
  case "$state" in
    present)
      temporary="$(mktemp "$session/.restore-$name.XXXXXXXX")"
      cp -p --no-dereference -- "$work/parent-before-$name" "$temporary"
      mv -f -- "$temporary" "$target"
      ;;
    absent)
      if [ -e "$target" ] || [ -L "$target" ]; then
        [ -f "$target" ] && [ ! -L "$target" ] ||
          die "verifier가 만든 parent marker type이 예상과 다릅니다: $target"
        rm -f -- "$target"
      fi
      ;;
    *) die "parent marker backup state가 잘못됐습니다: $name" ;;
  esac
}

cleanup() {
  local rc=$?
  trap - EXIT
  if [ "$success" -ne 1 ]; then
    if ! "$helper" rollback \
      --work "$work" --session "$session" --run-id "$run_id"; then
      printf 'ERROR: MACB import rollback에 실패해 work directory를 보존합니다: %s\n' \
        "$work" >&2
      rollback_ok=0
    fi
    if [ "$verifier_started" -eq 1 ]; then
      restore_parent_file session.status || rollback_ok=0
      restore_parent_file session-validation.env || rollback_ok=0
    fi
  fi
  if [ "$rollback_ok" -eq 1 ]; then
    case "$work" in
      "$session"/.client-import."$run_id".????????)
        rm -rf -- "$work"
        ;;
    esac
  fi
  if [ "$rc" -eq 0 ] && [ "$success" -ne 1 ]; then
    rc=1
  fi
  exit "$rc"
}
trap cleanup EXIT

"$helper" prepare --stage "$stage" --work "$work" --run-id "$run_id"
xz --format=xz -t -- "$work/$archive_name"
backup_parent_file session.status
backup_parent_file session-validation.env
"$helper" publish --work "$work" --session "$session" --run-id "$run_id"

verifier_started=1
"$verifier" "$session"

success=1
trap - EXIT
case "$work" in
  "$session"/.client-import."$run_id".????????)
    rm -rf -- "$work"
    ;;
esac
note "MACB client import와 paired-session 검증 완료: $session"
printf '\n'
cat "$session/client/summary.txt"
