#!/usr/bin/env bash
set -euo pipefail

deps="$(cd "$(dirname "$0")" && pwd)"
src="$deps/src"
jobs="${JOBS:-$(nproc)}"
# shellcheck source=versions.env
source "$deps/versions.env"
mkdir -p "$src"

git_repo() {
  local path="$1"
  shift
  git -c "safe.directory=$path" -C "$path" "$@"
}

clone_at() {
  local name="$1" repo="$2" commit="$3" dir
  dir="$src/$name"
  if [ ! -d "$dir/.git" ]; then
    git clone --recursive "$repo" "$dir"
  fi
  git_repo "$dir" fetch --tags origin
  git_repo "$dir" checkout --detach "$commit"
  git_repo "$dir" submodule update --init --recursive
}

install_packages() {
  sudo apt-get update
  sudo apt-get install -y \
    build-essential git make gcc gfortran clang llvm cmake pkg-config meson ninja-build \
    autoconf automake libtool libelf-dev zlib1g-dev libpcap-dev libcap-dev \
    libssl-dev libevent-dev libpcre3-dev libzstd-dev libmnl-dev libtirpc-dev \
    python3 python3-bpfcc bpfcc-tools bpftool bpftrace jq \
    fio netperf memcached dmsetup kmod iproute2 nfs-common net-tools rpcbind \
    util-linux gzip xz-utils bzip2 unzip netcat-openbsd ethtool shellcheck \
    openssl ca-certificates device-tree-compiler busybox-static \
    php-cli php-xml php-curl php-zip
}

install_lmbench() {
  clone_at lmbench "$LMBENCH_REPO" "$LMBENCH_COMMIT"
  if git_repo "$src/lmbench" apply --reverse --check \
    "$deps/patches/lmbench-memsize-timeout.patch" 2>/dev/null; then
    printf 'LMBench patch already applied\n'
  elif git_repo "$src/lmbench" apply --check \
    "$deps/patches/lmbench-memsize-timeout.patch" 2>/dev/null; then
    git_repo "$src/lmbench" apply "$deps/patches/lmbench-memsize-timeout.patch"
  else
    printf 'ERROR: LMBench patch를 안전하게 적용할 수 없습니다.\n' >&2
    return 1
  fi
  make -C "$src/lmbench/src" -j"$jobs"
}

install_xdp_tools() {
  clone_at xdp-tools "$XDP_TOOLS_REPO" "$XDP_TOOLS_COMMIT"
  make -C "$src/xdp-tools" -j"$jobs"
}

install_libbpf_bootstrap() {
  clone_at libbpf-bootstrap "$LIBBPF_BOOTSTRAP_REPO" "$LIBBPF_BOOTSTRAP_COMMIT"
  make -C "$src/libbpf-bootstrap/examples/c" -j"$jobs" sockfilter
}

install_phoronix() {
  clone_at phoronix-test-suite "$PHORONIX_REPO" "$PHORONIX_COMMIT"
}

install_pts_nginx() {
  local pts="$src/phoronix-test-suite/phoronix-test-suite" run_user run_home install_json
  [ -x "$pts" ] || {
    printf 'ERROR: 먼저 ./dependencies/install.sh phoronix 를 실행하세요.\n' >&2
    return 1
  }
  if [ "$(id -u)" -eq 0 ]; then
    run_user="${SUDO_USER:-}"
    [ -n "$run_user" ] || {
      printf 'ERROR: root home이 아닌 benchmark 사용자로 실행해야 합니다.\n' >&2
      return 1
    }
    sudo -u "$run_user" -H "$pts" batch-install pts/nginx-3.0.1
  else
    run_user="$(id -un)"
    "$pts" batch-install pts/nginx-3.0.1
  fi
  run_home="$(getent passwd "$run_user" | cut -d: -f6)"
  install_json="$run_home/.phoronix-test-suite/installed-tests/pts/nginx-3.0.1/pts-install.json"
  [ -f "$install_json" ] &&
    jq -e '.test_installation.status == "INSTALLED"' "$install_json" >/dev/null || {
      printf 'ERROR: pts/nginx-3.0.1 설치 성공을 확인하지 못했습니다: %s\n' "$install_json" >&2
      return 1
    }
}

install_memtier() {
  clone_at memtier_benchmark "$MEMTIER_REPO" "$MEMTIER_COMMIT"
  (
    cd "$src/memtier_benchmark"
    autoreconf -ivf
    ./configure
    make -j"$jobs"
  )
}

target="${1:-}"
case "$target" in
  packages) install_packages ;;
  lmbench) install_lmbench ;;
  xdp-tools) install_xdp_tools ;;
  libbpf-bootstrap) install_libbpf_bootstrap ;;
  phoronix) install_phoronix ;;
  pts-nginx) install_pts_nginx ;;
  memtier) install_memtier ;;
  sources)
    install_lmbench
    install_xdp_tools
    install_libbpf_bootstrap
    install_phoronix
    install_memtier
    ;;
  all) install_packages; "$0" sources; "$0" pts-nginx ;;
  *) echo "Usage: $0 {packages|sources|all|lmbench|xdp-tools|libbpf-bootstrap|phoronix|pts-nginx|memtier}" >&2; exit 2 ;;
esac
