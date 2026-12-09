#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")" && pwd)"
mode="${1:-all}"
case "$mode" in
  all|--scripts-only) ;;
  *) printf 'Usage: %s [--scripts-only]\n' "$0" >&2; exit 2 ;;
esac

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

for file in \
  "$root/config.env" \
  "$root/dependencies/versions.env" \
  "$root/patches/memtier-clock-monotonic.patch" \
  "$root/lib/common.sh" \
  "$root/lib/memtier.sh"; do
  [ -f "$file" ] || die "필요한 client 파일이 없습니다: $file"
done

for script in \
  "$root/setup.sh" \
  "$root/check.sh" \
  "$root/run.sh" \
  "$root/tests/test-run.sh"; do
  [ -f "$script" ] || die "필요한 client script가 없습니다: $script"
  bash -n "$script" || die "shell 문법 검사 실패: $script"
done

if [ "$mode" = --scripts-only ]; then
  printf '[check] MACB client script 구성 OK\n'
  exit 0
fi

for command in git jq nc grep sha256sum flock findmnt find sort xargs awk \
  cmp sed date uname hostname; do
  command -v "$command" >/dev/null 2>&1 || die "필요한 명령이 없습니다: $command"
done

# shellcheck source=dependencies/versions.env
source "$root/dependencies/versions.env"
repo="$root/dependencies/src/memtier_benchmark"
binary="$repo/memtier_benchmark"
patch="$root/patches/memtier-clock-monotonic.patch"
[ -d "$repo/.git" ] || die "memtier git checkout이 없습니다. 먼저 ./setup.sh를 실행하세요."
[ -x "$binary" ] || die "memtier 실행 파일이 없습니다. 먼저 ./setup.sh를 실행하세요."

actual_commit="$(
  git -c "safe.directory=$repo" -C "$repo" rev-parse HEAD 2>/dev/null
)" || die "memtier commit을 확인하지 못했습니다."
[ "$actual_commit" = "$MEMTIER_COMMIT" ] ||
  die "memtier commit이 다릅니다: actual=$actual_commit expected=$MEMTIER_COMMIT"
current_diff="$(mktemp)"
trap 'rm -f -- "$current_diff"' EXIT
git -c "safe.directory=$repo" -C "$repo" \
  diff HEAD --no-ext-diff --binary |
  sed '/^index [0-9a-f][0-9a-f]*\.\.[0-9a-f][0-9a-f]*/d' \
    >"$current_diff"
cmp -s "$current_diff" "$patch" ||
  die "memtier source가 배포된 monotonic clock patch와 다릅니다: $repo"
git -c "safe.directory=$repo" -C "$repo" apply -R --check "$patch" ||
  die "memtier monotonic clock patch 적용 상태를 확인하지 못했습니다: $repo"
"$binary" --version >/dev/null 2>&1 ||
  die "memtier가 이 PC에서 실행되지 않습니다. 이 PC에서 ./setup.sh로 다시 빌드하세요."

printf '[check] MACB client 준비 상태 OK\n'
