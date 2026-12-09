#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/lib/common.sh"

target="${1:-all}"
need findmnt

usage() {
  die "Usage: $0 {all|public|module-load|module|module-memcached|module-macb|ebpf-micro|ebpf-macro|lmbench|spec2017|pts-primitive}"
}

require_variant() {
  local current allowed
  current="$(variant)"
  for allowed in "$@"; do
    if [ "$current" = "$allowed" ]; then
      require_kernel_variant_contract
      return 0
    fi
  done
  die "$target 실행 kernel이 아닙니다: detected=$current allowed=$*"
}

check_executable() {
  [ -x "$1" ] || die "실행 파일 없음: $1"
}

check_local_module() {
  require_local_module_file "$1"
}

check_pts_nginx() {
  local run_user run_uid run_home install_dir profile_dir install_json path
  [ "$PTS_PROFILE" = pts/nginx-3.0.1 ] ||
    die "논문 Macro profile은 pts/nginx-3.0.1로 고정해야 합니다: $PTS_PROFILE"
  run_user="${PTS_USER:-${SUDO_USER:-$(id -un)}}"
  run_uid="$(id -u "$run_user" 2>/dev/null || true)"
  [[ "$run_uid" =~ ^[0-9]+$ ]] && [ "$run_uid" -gt 0 ] ||
    die "PTS nginx Macro는 root가 아닌 일반 benchmark 사용자가 필요합니다: PTS_USER=$run_user"
  run_home="$(getent passwd "$run_user" | cut -d: -f6 || true)"
  [ -n "$run_home" ] || die "PTS 실행 사용자 home을 찾지 못했습니다: $run_user"
  install_dir="$run_home/.phoronix-test-suite/installed-tests/pts/nginx-3.0.1"
  profile_dir="$run_home/.phoronix-test-suite/test-profiles/pts/nginx-3.0.1"
  install_json="$install_dir/pts-install.json"
  [ -f "$install_json" ] && [ ! -L "$install_json" ] ||
    die "Nginx profile이 사전 설치되지 않았습니다: ./dependencies/install.sh pts-nginx"
  jq -e '.test_installation.status == "INSTALLED"' "$install_json" >/dev/null ||
    die "PTS Nginx install status가 INSTALLED가 아닙니다: $install_json"
  for path in \
    "$install_dir/nginx" \
    "$install_dir/nginx_/sbin/nginx" \
    "$install_dir/wrk-4.2.0/wrk"; do
    check_executable "$path"
  done
  for path in \
    "$profile_dir/pre.sh" \
    "$profile_dir/post.sh" \
    "$profile_dir/test-definition.xml" \
    "$install_dir/nginx_/conf/nginx.conf" \
    "$install_dir/nginx_/conf/mime.types" \
    "$install_dir/nginx_/html/test.html" \
    "$install_dir/localhost.cert" \
    "$install_dir/localhost.key"; do
    [ -f "$path" ] && [ ! -L "$path" ] ||
      die "Nginx profile artifact가 없거나 symlink입니다: $path"
  done
}

check_lmbench() {
  local os
  for command_name in make python3 netstat ifconfig; do need "$command_name"; done
  [ -d "$LMBENCH_ROOT/src" ] || die "LMBench tree 없음: $LMBENCH_ROOT"
  os="$(cd "$LMBENCH_ROOT/src" && ../scripts/os)"
  check_executable "$LMBENCH_ROOT/bin/$os/lat_syscall"
  check_executable "$LMBENCH_ROOT/bin/$os/bw_mem"
}

check_lmbench_rpc() {
  need rpcinfo
  rpcinfo -p 127.0.0.1 >/dev/null 2>&1 ||
    die "LMBench RPC 항목에 필요한 rpcbind가 응답하지 않습니다: sudo systemctl start rpcbind"
}

case "$target" in
  all|public)
    # 설치 검사는 실험 kernel을 부팅하지 않은 host에서도 가능해야 한다.
    printf 'scope=global\nuname=%s\n' "$(uname -r)"
    ;;
  module-load|module|module-memcached|module-macb|ebpf-micro|ebpf-macro|lmbench|spec2017|pts-primitive)
    printf 'scope=current-kernel\ndetected_variant=%s\nuname=%s\n' \
      "$(variant)" "$(uname -r)"
    ;;
  *)
    usage
    ;;
esac
case "$target" in
  module-load)
    require_variant org pts_mod
    for x in modprobe modinfo python3 readlink findmnt; do need "$x"; done
    # 경로 lookup/stat만 수행해 첫 load 전에 .ko 내용을 page cache에 올리지
    # 않는다. MACB interface/IP/traffic은 load-only timing의 전제조건이 아니다.
    for module in veth null_blk dm-zero macb; do
      check_local_module "$module"
    done
    require_local_path "$RESULT_ROOT"
    ;;
  module)
    require_variant org pts_mod
    for x in fio jq dmsetup modprobe modinfo python3; do need "$x"; done
    # `modinfo <name>`은 .ko 내용을 읽어 module-load 첫 sample의 page cache를
    # 데울 수 있다. 경로만 얻는 check_local_module로 존재/로컬 FS를 확인한다.
    check_local_module dm-zero
    check_local_module null_blk
    fio --enghelp 2>/dev/null | tr -s '[:space:]' '\n' | grep -Fxq libaio ||
      die "fio libaio ioengine을 사용할 수 없습니다."
    require_local_path "$RESULT_ROOT"
    ;;
  module-memcached)
    require_variant org pts_mod
    for x in ip memcached jq nc modinfo modprobe; do need "$x"; done
    check_local_module veth
    require_local_path "$RESULT_ROOT"
    check_executable "$MEMTIER_BIN"
    ;;
  module-macb)
    require_variant org pts_mod ekc
    for x in ip memcached nc ethtool flock modprobe modinfo findmnt lsmod; do need "$x"; done
    check_local_module macb
    require_local_path "$RESULT_ROOT"
    if lsmod | awk '$1 == "macb" { found = 1 } END { exit !found }'; then
      [ -e "/sys/class/net/$MACB_IFACE" ] ||
        die "macb가 로드됐지만 MACB interface가 없습니다: $MACB_IFACE"
      macb_ip="$MACB_BIND_IP"
      if [ -z "$macb_ip" ]; then
        macb_ip="$(
          ip -4 -o address show dev "$MACB_IFACE" scope global 2>/dev/null |
            awk 'NR == 1 { split($4, address, "/"); print address[1] }' ||
            true
        )"
      fi
      [ -n "$macb_ip" ] ||
        die "$MACB_IFACE has no global IPv4 address. See the MACB setup in bench/README.md."
      macb_speed="$(cat "/sys/class/net/$MACB_IFACE/speed" 2>/dev/null || true)"
      macb_duplex="$(
        tr '[:upper:]' '[:lower:]' \
          <"/sys/class/net/$MACB_IFACE/duplex" 2>/dev/null || true
      )"
      macb_mtu="$(cat "/sys/class/net/$MACB_IFACE/mtu" 2>/dev/null || true)"
      note "$MACB_IFACE negotiated link(기록 전용): speed=${macb_speed:-unknown}Mbps duplex=${macb_duplex:-unknown} mtu=${macb_mtu:-unknown}"
    else
      note "macb는 현재 unloaded 상태입니다. server runner가 먼저 load한 뒤 interface를 검증합니다."
    fi
    ;;
  ebpf-micro)
    require_variant org pts_bpf ekc
    if [ "$(variant)" != ekc ]; then
      require_kernel_config_y /proc/config.gz \
        CONFIG_KPROBES CONFIG_KRETPROBES CONFIG_PERF_EVENTS \
        CONFIG_FTRACE CONFIG_KPROBE_EVENTS CONFIG_BPF_EVENTS CONFIG_IKHEADERS
    fi
    for x in bpftool jq ip netperf netserver nc dd python3 flock; do need "$x"; done
    [ -r /proc/sys/kernel/bpf_stats_enabled ] ||
      die "bpf_stats_enabled sysctl을 읽을 수 없습니다."
    python3 -c 'import bcc' || die "Python BCC module 없음"
    check_executable "$XDP_FILTER_BIN"
    check_executable "$XDP_FORWARD_BIN"
    check_executable "$XDP_LOADER_BIN"
    check_executable "$SOCKFILTER_BIN"
    if nc -z -w 1 "$NET_PEER" 12865; then
      note "기존 netserver 사용: $NET_PEER:12865"
    elif [ "$NET_PEER" = 127.0.0.1 ]; then
      note "netserver가 없으므로 micro runner가 loopback daemon을 자동 시작합니다."
    else
      die "외부 netserver에 연결할 수 없습니다: $NET_PEER:12865"
    fi
    ;;
  ebpf-macro)
    require_variant org pts_bpf ekc
    for x in bpftool jq sudo getent python3 flock; do need "$x"; done
    [ -r /proc/sys/kernel/bpf_stats_enabled ] ||
      die "bpf_stats_enabled sysctl을 읽을 수 없습니다."
    check_executable "$PTS_BIN"
    check_executable "$XDP_FILTER_BIN"
    check_executable "$XDP_FORWARD_BIN"
    check_executable "$XDP_LOADER_BIN"
    check_executable "$SOCKFILTER_BIN"
    check_pts_nginx
    ;;
  lmbench)
    require_variant org pts
    check_lmbench
    check_lmbench_rpc
    ;;
  spec2017)
    require_variant org pts
    need python3
    [[ "$SPEC_ROOT" = /* ]] ||
      die "SPEC_ROOT는 절대경로여야 합니다: $SPEC_ROOT"
    [ -f "$SPEC_ROOT/shrc" ] || die "SPEC shrc 없음: $SPEC_ROOT"
    [ -f "$SPEC_ROOT/config/$SPEC_CONFIG.cfg" ] ||
      die "SPEC config 없음: $SPEC_ROOT/config/$SPEC_CONFIG.cfg"
    [ -d "$SPEC_ROOT/result" ] && [ -w "$SPEC_ROOT/result" ] ||
      die "SPEC result directory에 쓸 수 없습니다. sudo로 preflight하세요: $SPEC_ROOT/result"
    (
      set +u
      cd "$SPEC_ROOT"
      source ./shrc
      command -v runcpu >/dev/null
    ) || die "SPEC shrc 이후 runcpu를 찾지 못했습니다."
    ;;
  pts-primitive)
    require_variant pts
    need python3
    [ -w /sys/kernel/pts_test/pts_overhead ] ||
      die "쓰기 가능한 /sys/kernel/pts_test/pts_overhead가 없습니다. sudo로 확인하세요."
    ;;
  all)
    for x in fio bpftool jq ip netperf netserver nc dd python3 dmsetup modprobe \
      modinfo memcached sudo ethtool flock getent; do
      need "$x"
    done
    python3 -c 'import bcc' || die "Python BCC module 없음"
    for path in "$PTS_BIN" "$XDP_FILTER_BIN" "$XDP_FORWARD_BIN" \
      "$XDP_LOADER_BIN" "$SOCKFILTER_BIN" "$MEMTIER_BIN"; do
      check_executable "$path"
    done
    check_lmbench
    check_lmbench_rpc
    check_pts_nginx
    [ -f "$SPEC_ROOT/shrc" ] || die "SPEC 설치 없음: $SPEC_ROOT"
    [ -f "$SPEC_ROOT/config/$SPEC_CONFIG.cfg" ] ||
      die "SPEC config 없음: $SPEC_ROOT/config/$SPEC_CONFIG.cfg"
    ;;
  public)
    for x in fio bpftool jq ip netperf netserver nc dd python3 dmsetup modprobe \
      modinfo memcached sudo ethtool flock getent; do
      need "$x"
    done
    python3 -c 'import bcc' || die "Python BCC module 없음"
    for path in "$PTS_BIN" "$XDP_FILTER_BIN" "$XDP_FORWARD_BIN" \
      "$XDP_LOADER_BIN" "$SOCKFILTER_BIN" "$MEMTIER_BIN"; do
      check_executable "$path"
    done
    check_lmbench
    check_lmbench_rpc
    check_pts_nginx
    ;;
  *)
    usage
    ;;
esac
printf 'preflight=OK\n'
