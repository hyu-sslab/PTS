#!/usr/bin/env bash
set -euo pipefail

deps="$(cd "$(dirname "$0")" && pwd)"
source "$deps/versions.env"
failed=0

git_repo() {
  local path="$1"
  shift
  git -c "safe.directory=$path" -C "$path" "$@"
}

check_repo() {
  local name="$1" expected="$2" dir actual submodule_bad dirty expected_dirty
  dir="$deps/src/$name"
  if [ ! -d "$dir/.git" ]; then
    printf 'MISSING repo=%s path=%s\n' "$name" "$dir"
    failed=1
    return
  fi
  actual="$(git_repo "$dir" rev-parse HEAD)"
  if [ "$actual" = "$expected" ]; then
    printf 'OK repo=%s commit=%s\n' "$name" "$actual"
  else
    printf 'MISMATCH repo=%s expected=%s actual=%s\n' "$name" "$expected" "$actual"
    failed=1
  fi
  submodule_bad="$(git_repo "$dir" submodule status --recursive 2>/dev/null |
    awk '$1 ~ /^[-+U]/ {print}')"
  if [ -n "$submodule_bad" ]; then
    printf 'MISMATCH repo=%s submodule_state=%s\n' "$name" "$submodule_bad"
    failed=1
  fi
  dirty="$(git_repo "$dir" status --porcelain --untracked-files=no --ignore-submodules=untracked)"
  expected_dirty=""
  [ "$name" != lmbench ] || expected_dirty=" M src/memsize.c"
  if [ "$dirty" != "$expected_dirty" ]; then
    printf 'MISMATCH repo=%s unexpected_tracked_changes=%q\n' "$name" "$dirty"
    failed=1
  fi
}

check_exec() {
  local path="$1"
  if [ -x "$path" ]; then printf 'OK executable=%s\n' "$path"
  else printf 'MISSING executable=%s\n' "$path"; failed=1
  fi
}

check_repo phoronix-test-suite "$PHORONIX_COMMIT"
check_repo xdp-tools "$XDP_TOOLS_COMMIT"
check_repo libbpf-bootstrap "$LIBBPF_BOOTSTRAP_COMMIT"
check_repo lmbench "$LMBENCH_COMMIT"
check_repo memtier_benchmark "$MEMTIER_COMMIT"

if git_repo "$deps/src/lmbench" apply --reverse --check "$deps/patches/lmbench-memsize-timeout.patch" 2>/dev/null; then
  printf 'OK patch=lmbench-memsize-timeout.patch\n'
else
  printf 'MISSING patch=lmbench-memsize-timeout.patch\n'
  failed=1
fi

check_exec "$deps/src/phoronix-test-suite/phoronix-test-suite"
check_exec "$deps/src/xdp-tools/xdp-filter/xdp-filter"
check_exec "$deps/src/xdp-tools/xdp-forward/xdp-forward"
check_exec "$deps/src/xdp-tools/xdp-loader/xdp-loader"
check_exec "$deps/src/libbpf-bootstrap/examples/c/sockfilter"
check_exec "$deps/src/memtier_benchmark/memtier_benchmark"
if [ -d "$deps/src/lmbench/src" ]; then
  lmbench_os="$(cd "$deps/src/lmbench/src" && ../scripts/os)"
  check_exec "$deps/src/lmbench/bin/$lmbench_os/lat_syscall"
  check_exec "$deps/src/lmbench/bin/$lmbench_os/bw_mem"
else
  printf 'MISSING directory=%s\n' "$deps/src/lmbench/src"
  failed=1
fi

bcc_version="$(dpkg-query -W -f='${Version}' python3-bpfcc 2>/dev/null || true)"
if [ -n "$bcc_version" ]; then
  printf 'OK package=python3-bpfcc version=%s\n' "$bcc_version"
else
  printf 'MISSING package=python3-bpfcc\n'
  failed=1
fi

exit "$failed"
