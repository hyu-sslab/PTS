#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=dependencies/versions.env
source "$root/dependencies/versions.env"

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

if ! command -v apt-get >/dev/null 2>&1; then
  die "이 설치 스크립트는 Ubuntu/Debian 계열 client용입니다. README의 필수 패키지를 직접 설치하세요."
fi

if [ "$(id -u)" -eq 0 ]; then
  apt_prefix=()
else
  command -v sudo >/dev/null 2>&1 || die "패키지 설치에 sudo가 필요합니다."
  apt_prefix=(sudo)
fi

printf '[setup] MACB client용 패키지를 설치합니다.\n'
"${apt_prefix[@]}" apt-get update
"${apt_prefix[@]}" apt-get install -y \
  build-essential autoconf automake libtool pkg-config \
  libevent-dev zlib1g-dev libssl-dev \
  git ca-certificates jq netcat-openbsd grep \
  util-linux findutils coreutils hostname

src_root="$root/dependencies/src"
repo="$src_root/memtier_benchmark"
patch="$root/patches/memtier-clock-monotonic.patch"
mkdir -p "$src_root"
[ -f "$patch" ] || die "memtier monotonic clock patch가 없습니다: $patch"

if [ -e "$repo" ] && [ ! -d "$repo/.git" ]; then
  die "기존 경로가 memtier git checkout이 아닙니다: $repo"
fi

if [ ! -d "$repo/.git" ]; then
  printf '[setup] memtier_benchmark를 clone합니다.\n'
  git clone --recursive "$MEMTIER_REPO" "$repo"
fi

# 이전 setup이 적용한 정확한 patch만 되돌린 뒤 고정 commit을 다시 준비한다.
# 그 밖의 사용자 변경은 자동으로 덮어쓰지 않는다.
if ! git -c "safe.directory=$repo" -C "$repo" diff --quiet HEAD --; then
  current_diff="$(mktemp)"
  git -c "safe.directory=$repo" -C "$repo" \
    diff HEAD --no-ext-diff --binary |
    sed '/^index [0-9a-f][0-9a-f]*\.\.[0-9a-f][0-9a-f]*/d' \
      >"$current_diff"
  if cmp -s "$current_diff" "$patch"; then
    git -c "safe.directory=$repo" -C "$repo" apply -R "$patch"
  else
    rm -f -- "$current_diff"
    die "memtier source에 monotonic patch 이외의 tracked 변경이 있습니다. 자동 삭제하지 않습니다: $repo"
  fi
  rm -f -- "$current_diff"
fi

git -c "safe.directory=$repo" -C "$repo" fetch --tags origin
git -c "safe.directory=$repo" -C "$repo" checkout --detach "$MEMTIER_COMMIT"
git -c "safe.directory=$repo" -C "$repo" submodule update --init --recursive
git -c "safe.directory=$repo" -C "$repo" apply --check "$patch" ||
  die "고정 memtier commit에 monotonic clock patch를 적용할 수 없습니다."
git -c "safe.directory=$repo" -C "$repo" apply "$patch"

current_diff="$(mktemp)"
git -c "safe.directory=$repo" -C "$repo" \
  diff HEAD --no-ext-diff --binary |
  sed '/^index [0-9a-f][0-9a-f]*\.\.[0-9a-f][0-9a-f]*/d' \
    >"$current_diff"
cmp -s "$current_diff" "$patch" || {
  rm -f -- "$current_diff"
  die "적용된 memtier patch가 배포본과 다릅니다."
}
rm -f -- "$current_diff"

printf '[setup] CLOCK_MONOTONIC patch를 적용하고 이 PC architecture에 맞게 빌드합니다.\n'
(
  cd "$repo"
  autoreconf -ivf
  ./configure
  make -j"${JOBS:-$(nproc)}"
)

"$root/check.sh"
printf '\n[setup] 준비 완료. 이 디렉터리는 일반 사용자로 실행하세요: %s\n' "$root"
