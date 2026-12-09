#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib/common.sh"

[ "$#" -eq 1 ] || {
  printf 'Usage: %s <exact result attempt directory>\n' "$0" >&2
  exit 2
}
need readlink
need realpath
need flock
need findmnt
need stat
need mv

[ -d "$RESULT_ROOT" ] && [ ! -L "$RESULT_ROOT" ] ||
  die "results root가 없거나 실제 directory가 아닙니다: $RESULT_ROOT"
root="$(readlink -f -- "$RESULT_ROOT")"
lexical="$(realpath -s -- "$1")"
target="$(readlink -f -- "$1")" ||
  die "quarantine할 result directory를 찾지 못했습니다: $1"
[ "$lexical" = "$target" ] ||
  die "symlink를 경유한 result path는 quarantine하지 않습니다: $1"
[ -d "$target" ] && [ ! -L "$target" ] ||
  die "quarantine 대상이 실제 directory가 아닙니다: $target"
case "$target/" in
  "$root"/*/) ;;
  *) die "대상이 RESULT_ROOT 내부가 아닙니다: $target" ;;
esac
rel="${target#"$root"/}"
IFS=/ read -r -a parts <<<"$rel"
[ "${#parts[@]}" -eq 4 ] ||
  die "개별 result attempt/session directory만 quarantine할 수 있습니다: $rel"
for part in "${parts[@]}"; do
  case "$part" in
    ''|.|..|*[!A-Za-z0-9_.:-]*)
      die "안전하지 않은 result path component입니다: $part"
      ;;
  esac
done

if [ -f "$target/run.status" ] && [ ! -L "$target/run.status" ]; then
  :
elif [ "${parts[0]}" = module-memcached ] &&
     { [ "${parts[1]}" = org ] || [ "${parts[1]}" = pts_mod ]; } &&
     [ "${parts[2]}" = macb ] &&
     { [ -d "$target/server" ] || [ -d "$target/client" ]; }; then
  :
else
  die "run.status가 있는 attempt 또는 MACB paired session만 quarantine할 수 있습니다: $rel"
fi

acquire_result_archive_lock
quarantine_root="$RESULT_ROOT.quarantine"
mkdir -p "$quarantine_root"
[ -d "$quarantine_root" ] && [ ! -L "$quarantine_root" ] ||
  die "quarantine root가 실제 directory가 아닙니다: $quarantine_root"
require_local_path "$root"
require_local_path "$quarantine_root"
[ "$(stat -Lc '%d' -- "$target")" = "$(stat -Lc '%d' -- "$quarantine_root")" ] ||
  die "원자적 move를 위해 results와 quarantine은 같은 filesystem이어야 합니다."

stamp="$(date +%Y%m%d-%H%M%S-%N)"
stamp_root="$quarantine_root/$stamp"
mkdir "$stamp_root" ||
  die "기존 quarantine stamp를 덮어쓰지 않습니다: $stamp_root"
destination="$stamp_root/$rel"
record="$stamp_root/quarantine-record.txt"
mkdir -p "$(dirname -- "$destination")"
[ ! -e "$destination" ] && [ ! -L "$destination" ] ||
  die "기존 quarantine destination을 덮어쓰지 않습니다: $destination"
mv -T -- "$target" "$destination"
[ ! -e "$target" ] && [ -d "$destination" ] ||
  die "quarantine move 완료를 확인하지 못했습니다."
{
  printf 'moved_at=%s\n' "$(date --iso-8601=ns)"
  printf 'original=%s\n' "$target"
  printf 'destination=%s\n' "$destination"
} >"$record"
printf 'quarantined=%s\nrecord=%s\n' "$destination" "$record"
