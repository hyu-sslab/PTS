#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../lib/common.sh
source "$root/lib/common.sh"

force=0
case "${1:-}" in
  '') ;;
  --force) force=1 ;;
  -h|--help)
    printf 'Usage: %s [--force]\n' "$0"
    printf 'Create $SPEC_ROOT/config/$SPEC_CONFIG.cfg from the licensed suite ARM GCC example.\n'
    exit 0
    ;;
  *)
    printf 'Usage: %s [--force]\n' "$0" >&2
    exit 2
    ;;
esac
[ "$#" -le 1 ] || { printf 'Usage: %s [--force]\n' "$0" >&2; exit 2; }

[[ "$SPEC_ROOT" = /* ]] || die "SPEC_ROOT는 절대경로여야 합니다: $SPEC_ROOT"
source_config="$SPEC_ROOT/config/Example-gcc-linux-aarch64.cfg"
target_config="$SPEC_ROOT/config/$SPEC_CONFIG.cfg"
[ -f "$source_config" ] ||
  die "SPEC ARM GCC example config가 없습니다: $source_config"

if [ -e "$target_config" ] && [ "$force" -eq 0 ]; then
  printf '[spec] 기존 config를 유지합니다: %s\n' "$target_config"
  exit 0
fi
[ ! -L "$target_config" ] || die "SPEC config symlink는 덮어쓰지 않습니다: $target_config"

temporary="$(mktemp "$SPEC_ROOT/config/.${SPEC_CONFIG}.cfg.XXXXXX")"
cleanup() { rm -f -- "$temporary"; }
trap cleanup EXIT

sed \
  -e 's#%   define  gcc_dir        "/opt/rh/devtoolset-9/root/usr"#%   define  gcc_dir        "/usr"#' \
  -e 's/^#%define GCCge10/%define GCCge10/' \
  "$source_config" >"$temporary"

grep -Fq '%   define  gcc_dir        "/usr"' "$temporary" ||
  die "SPEC gcc_dir=/usr 설정 생성에 실패했습니다."
grep -Fq '%define GCCge10' "$temporary" ||
  die "SPEC GCCge10 설정 생성에 실패했습니다."

chmod --reference="$source_config" "$temporary"
mv -f -- "$temporary" "$target_config"
trap - EXIT
printf '[spec] ARM GCC config 생성: %s\n' "$target_config"
