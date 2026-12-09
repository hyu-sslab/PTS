#!/usr/bin/env bash
set -Eeuo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
runner="$here/run.sh"
entry=/usr/local/sbin/ekc-real-bench
legacy_current=/usr/local/sbin/ekc-real-bench.legacy-current
mode=install

usage() {
  cat <<'EOF'
Usage:
  sudo ./ekc/install-launcher.sh
  sudo ./ekc/install-launcher.sh --restore-legacy

Point ekc-real-bench at the shared runner. The launcher present at install
time is saved dynamically as ekc-real-bench.legacy-current. No EKC bundle
name, version, hash, or implementation string is assumed.
EOF
}

case "${1:-}" in
  '') ;;
  --restore-legacy) mode=restore ;;
  -h|--help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || { usage >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "ERROR: sudo로 실행하세요." >&2; exit 1; }

for command_name in findmnt ln mount mv readlink rm sync; do
  command -v "$command_name" >/dev/null 2>&1 || {
    echo "ERROR: missing command: $command_name" >&2
    exit 1
  }
done
[ -f "$runner" ] && [ -x "$runner" ] || {
  echo "ERROR: shared runner가 없습니다: $runner" >&2
  exit 1
}

root_options="$(findmnt -n -o OPTIONS /)"
remounted_rw=0
entry_tmp="${entry}.new.$$"
legacy_tmp="${legacy_current}.new.$$"

cleanup() {
  local status=$?
  trap - EXIT
  rm -f -- "$entry_tmp" "$legacy_tmp"
  if [ "$remounted_rw" -eq 1 ]; then
    mount -o remount,ro / || status=1
  fi
  exit "$status"
}
trap cleanup EXIT

case ",$root_options," in
  *,ro,*)
    mount -o remount,rw /
    remounted_rw=1
    ;;
esac

case "$mode" in
  install)
    current="$(readlink -f -- "$entry" 2>/dev/null || true)"
    if [ "$current" = "$runner" ]; then
      printf 'EKC launcher already installed: %s -> %s\n' "$entry" "$runner"
      exit 0
    fi
    if [ -e "$entry" ] && [ ! -L "$entry" ]; then
      echo "ERROR: 기존 launcher가 symlink가 아니므로 덮어쓰지 않습니다: $entry" >&2
      exit 1
    fi
    if [ -L "$entry" ]; then
      old_target="$(readlink -- "$entry")"
      if [ -e "$legacy_current" ] && [ ! -L "$legacy_current" ]; then
        echo "ERROR: dynamic legacy 위치가 symlink가 아닙니다: $legacy_current" >&2
        exit 1
      fi
      ln -s -- "$old_target" "$legacy_tmp"
      mv -T -- "$legacy_tmp" "$legacy_current"
    fi
    ln -s -- "$runner" "$entry_tmp"
    mv -T -- "$entry_tmp" "$entry"
    ;;
  restore)
    [ -L "$legacy_current" ] || {
      echo "ERROR: 동적으로 보존한 launcher가 없습니다: $legacy_current" >&2
      exit 1
    }
    [ ! -e "$entry" ] || [ -L "$entry" ] || {
      echo "ERROR: 현재 launcher가 symlink가 아니므로 덮어쓰지 않습니다: $entry" >&2
      exit 1
    }
    old_target="$(readlink -- "$legacy_current")"
    ln -s -- "$old_target" "$entry_tmp"
    mv -T -- "$entry_tmp" "$entry"
    ;;
esac

sync
printf 'EKC launcher %s: %s -> %s\n' \
  "$mode" "$entry" "$(readlink -f -- "$entry")"
if [ "$mode" = install ] && [ -L "$legacy_current" ]; then
  printf 'Previous launcher saved dynamically: %s -> %s\n' \
    "$legacy_current" \
    "$(readlink -f -- "$legacy_current" 2>/dev/null || readlink -- "$legacy_current")"
fi
