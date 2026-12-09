#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/../lib/common.sh"
# shellcheck source=../lib/provenance.sh
source "$(dirname "$0")/../lib/provenance.sh"

need_root
need bpftool
need jq
need python3
need flock
need timeout
need cmp
[ -x "$PTS_BIN" ] || die "Phoronix Test Suite 없음: $PTS_BIN"
[ "$PTS_PROFILE" = pts/nginx-3.0.1 ] ||
  die "논문 Macro profile은 pts/nginx-3.0.1로 고정합니다: $PTS_PROFILE"
case "$PTS_RUNS" in
  1|3) ;;
  *) die "eBPF Macro 반복 수는 PTS_RUNS=1 또는 3이어야 합니다: $PTS_RUNS" ;;
esac
[ "$NET_IFACE" = lo ] && [ "$FORWARD_IFACES" = lo ] &&
  [ "$XDP_MODE" = skb ] ||
  die "논문 eBPF Macro 설정 불일치: iface=$NET_IFACE forward=$FORWARD_IFACES mode=$XDP_MODE"
[ "$MACRO_COOLDOWN_SECONDS" = 60 ] ||
  die "논문 Macro cooldown은 정확히 60초여야 합니다: $MACRO_COOLDOWN_SECONDS"

condition="${1:-}"
case "$condition" in
  baseline|xdp-filter|xdp-forward|sockfilter) ;;
  *) die "Usage: $0 {baseline|xdp-filter|xdp-forward|sockfilter}" ;;
esac
case "$(variant)" in
  org|pts_bpf|ekc) ;;
  *) die "eBPF Macro는 org, pts_bpf 또는 ekc에서 실행합니다." ;;
esac
require_kernel_variant_contract
acquire_result_writer_lock
exec 8>/run/lock/pts-bench-ebpf.lock
flock -n 8 || die "다른 eBPF micro/macro run이 실행 중입니다."

connections=()
for connection in $PTS_NGINX_CONNECTIONS; do
  connections+=("$connection")
done
case "${connections[*]}" in
  "20 100 200 500 1000"|"100 200 500 1000") ;;
  *) die "Macro connection은 20 100 200 500 1000 또는 100 200 500 1000이어야 합니다: $PTS_NGINX_CONNECTIONS" ;;
esac
connections_csv="$(IFS=,; printf '%s' "${connections[*]}")"
preset="nginx.concurrent=$connections_csv"

out="$(new_result_dir ebpf-macro "$condition")"
capture_metadata "$out"
result_name="paper-$(variant)-$condition-$(date +%Y%m%d-%H%M%S-%N)"
bench_user="$PTS_USER"
[ -n "$bench_user" ] ||
  die "PTS_USER가 비어 있습니다. direct root 실행이면 일반 benchmark 사용자를 지정하세요."
bench_home="$(getent passwd "$bench_user" | cut -d: -f6)"
[ -n "$bench_home" ] || die "사용자 home을 찾지 못했습니다: $bench_user"
pts_state="$bench_home/.phoronix-test-suite"
pts_results="$pts_state/test-results"
pts_install="$pts_state/installed-tests/pts/nginx-3.0.1"
pts_profile_dir="$pts_state/test-profiles/pts/nginx-3.0.1"
nginx_guard="$BENCH_ROOT/ebpf-macro/nginx-guard.py"
nginx_guard_python="$(resolve_command_executable python3)"
nginx_guard_prefix="$nginx_guard_python -B $nginx_guard --"
nginx_wrapper="$(readlink -f "$pts_install/nginx")"
nginx_executable="$(readlink -f "$pts_install/nginx_/sbin/nginx")"
nginx_pid_file="$pts_install/nginx_/logs/nginx.pid"
nginx_failure_status="$pts_install/test-exit-status"
nginx_config="$pts_install/nginx_/conf/nginx.conf"
nginx_mime_types="$pts_install/nginx_/conf/mime.types"
nginx_test_body="$pts_install/nginx_/html/test.html"
nginx_tls_cert="$pts_install/localhost.cert"
nginx_tls_key="$pts_install/localhost.key"
bench_uid="$(id -u "$bench_user")"
[ "$bench_uid" -gt 0 ] ||
  die "PTS nginx Macro는 root가 아닌 일반 benchmark 사용자로 실행해야 합니다: PTS_USER=$bench_user"
[ -f "$pts_install/pts-install.json" ] ||
  die "측정 전에 profile을 설치하세요: sudo -u $bench_user -H $PTS_BIN batch-install $PTS_PROFILE"
jq -e '.test_installation.status == "INSTALLED"' "$pts_install/pts-install.json" >/dev/null ||
  die "PTS nginx 설치가 성공 상태가 아닙니다: $pts_install/pts-install.json"
for profile_file in pre.sh post.sh test-definition.xml; do
  [ -f "$pts_profile_dir/$profile_file" ] && [ ! -L "$pts_profile_dir/$profile_file" ] ||
    die "PTS nginx profile file이 없습니다: $pts_profile_dir/$profile_file"
done
[ -x "$nginx_guard" ] ||
  die "PTS nginx execution guard가 없거나 실행 가능하지 않습니다: $nginx_guard"
[[ "$nginx_guard" =~ ^/[A-Za-z0-9._/+:-]+$ ]] ||
  die "PTS raw EXECUTE_BINARY_PREPEND에 안전하지 않은 guard path입니다: $nginx_guard"
[[ "$nginx_guard_python" =~ ^/[A-Za-z0-9._/+:-]+$ ]] ||
  die "PTS raw EXECUTE_BINARY_PREPEND에 안전하지 않은 Python path입니다: $nginx_guard_python"
sudo -u "$bench_user" -H mkdir -p "$pts_results"
append_executable_checksum "$out" phoronix-test-suite "$PTS_BIN"
append_executable_checksum "$out" bpftool "$(resolve_command_executable bpftool)"
append_executable_checksum "$out" pts-nginx-guard "$nginx_guard"
append_executable_checksum \
  "$out" pts-nginx-guard-python3 "$nginx_guard_python"
append_executable_checksum \
  "$out" pts-nginx-wrapper "$nginx_wrapper"
append_executable_checksum \
  "$out" pts-nginx-server "$pts_install/nginx_/sbin/nginx"
append_executable_checksum \
  "$out" pts-nginx-wrk "$pts_install/wrk-4.2.0/wrk"
append_regular_checksum \
  "$out" pts-nginx-profile-pre "$pts_profile_dir/pre.sh"
append_regular_checksum \
  "$out" pts-nginx-profile-post "$pts_profile_dir/post.sh"
append_regular_checksum \
  "$out" pts-nginx-test-definition "$pts_profile_dir/test-definition.xml"
append_regular_checksum "$out" pts-nginx-config "$nginx_config"
append_regular_checksum "$out" pts-nginx-mime-types "$nginx_mime_types"
append_regular_checksum "$out" pts-nginx-test-body "$nginx_test_body"
append_regular_checksum "$out" pts-nginx-tls-cert "$nginx_tls_cert"
append_regular_checksum "$out" pts-nginx-tls-key "$nginx_tls_key"
case "$condition" in
  xdp-filter)
    append_executable_checksum "$out" xdp-filter "$XDP_FILTER_BIN"
    append_executable_checksum "$out" xdp-loader "$XDP_LOADER_BIN"
    ;;
  xdp-forward)
    append_executable_checksum "$out" xdp-forward "$XDP_FORWARD_BIN"
    append_executable_checksum "$out" xdp-loader "$XDP_LOADER_BIN"
    ;;
  sockfilter)
    append_executable_checksum "$out" sockfilter "$SOCKFILTER_BIN"
    ;;
esac
cp "$pts_install/pts-install.json" "$out/pts-install.json"
cp "$pts_profile_dir/pre.sh" "$out/nginx-profile-pre.sh"
cp "$pts_profile_dir/post.sh" "$out/nginx-profile-post.sh"
cp "$pts_profile_dir/test-definition.xml" "$out/nginx-test-definition.xml"
cp "$nginx_config" "$out/nginx.conf"
cp "$nginx_mime_types" "$out/nginx-mime.types"
cp "$nginx_test_body" "$out/nginx-test.html"
cp "$nginx_tls_cert" "$out/nginx-localhost.cert"
chmod 0444 \
  "$out/nginx.conf" \
  "$out/nginx-mime.types" \
  "$out/nginx-test.html" \
  "$out/nginx-localhost.cert"

loader_pid=""
suite_may_own_nginx=0
xdp_filter_loaded=0
xdp_forward_loaded=0
export_tmp=""
nginx_guard_dir=""
nginx_guard_state=""
nginx_guard_lock=""
old_stats="$(cat /proc/sys/kernel/bpf_stats_enabled)"

validate_nginx_guard_state() {
  local state="$1"
  "$nginx_guard_python" -B "$nginx_guard" --validate-state \
    --state "$state" \
    --nginx-executable "$nginx_executable" \
    --nginx-pid-file "$nginx_pid_file" \
    --uid "$bench_uid" \
    --wrapper "$nginx_wrapper" \
    --connections "$connections_csv" \
    --runs-per-connection "$PTS_RUNS"
}

verify_nginx_source_files_unchanged() {
  local source copy
  while IFS='|' read -r source copy; do
    cmp -s -- "$source" "$out/$copy" ||
      die "PTS nginx source file이 측정 중 바뀌었습니다: $source"
  done <<EOF
$pts_profile_dir/pre.sh|nginx-profile-pre.sh
$pts_profile_dir/post.sh|nginx-profile-post.sh
$pts_profile_dir/test-definition.xml|nginx-test-definition.xml
$nginx_config|nginx.conf
$nginx_mime_types|nginx-mime.types
$nginx_test_body|nginx-test.html
$nginx_tls_cert|nginx-localhost.cert
EOF
}

verify_nginx_dependency_unchanged() {
  local label="$1" path="$2" mode="$3"
  local canonical expected_path expected_digest
  local identity_before identity_after actual_digest
  case "$mode" in
    executable) canonical="$(canonical_executable_file "$path")" ;;
    regular) canonical="$(canonical_regular_file "$path")" ;;
    *) die "알 수 없는 nginx dependency mode입니다: $mode" ;;
  esac
  expected_path="$(
    awk -F '\t' -v wanted="$label" '
      $1 == wanted { count++; value = $2 }
      END {
        if (count != 1) exit 1
        print value
      }
    ' "$out/dependency-files.tsv"
  )" || die "nginx dependency path provenance가 정확히 하나가 아닙니다: $label"
  [ "$canonical" = "$expected_path" ] ||
    die "nginx dependency canonical path가 측정 중 바뀌었습니다: label=$label"
  expected_digest="$(
    awk -v wanted="$label" '
      $2 == wanted { count++; value = $1 }
      END {
        if (count != 1) exit 1
        print value
      }
    ' "$out/dependency-binaries.sha256"
  )" || die "nginx dependency hash provenance가 정확히 하나가 아닙니다: $label"
  identity_before="$(regular_file_stat_identity "$canonical")"
  actual_digest="$(sha256sum -- "$canonical" | awk '{print $1}')"
  identity_after="$(regular_file_stat_identity "$canonical")"
  [ "$identity_after" = "$identity_before" ] ||
    die "nginx dependency를 종료 후 검증하는 동안 바뀌었습니다: label=$label"
  [ "$actual_digest" = "$expected_digest" ] ||
    die "nginx dependency 내용이 측정 중 바뀌었습니다: label=$label"
}

verify_nginx_dependencies_unchanged() {
  verify_nginx_dependency_unchanged \
    pts-nginx-guard "$nginx_guard" executable
  verify_nginx_dependency_unchanged \
    pts-nginx-guard-python3 "$nginx_guard_python" executable
  verify_nginx_dependency_unchanged \
    pts-nginx-wrapper "$nginx_wrapper" executable
  verify_nginx_dependency_unchanged \
    pts-nginx-server "$nginx_executable" executable
  verify_nginx_dependency_unchanged \
    pts-nginx-wrk "$pts_install/wrk-4.2.0/wrk" executable
  # localhost.key는 secret이므로 result에 복사하지 않고, 측정 전후
  # canonical path와 SHA-256이 같다는 사실만 provenance에 남긴다.
  verify_nginx_dependency_unchanged \
    pts-nginx-tls-key "$nginx_tls_key" regular
}

cleanup_nginx_guard_runtime_state() {
  local preserve="${1:-yes}"
  [ -n "$nginx_guard_dir" ] || return 0
  case "$nginx_guard_dir" in
    "$pts_state"/pts-nginx-guard.*) ;;
    *)
      note "경고: 예상 밖 nginx guard directory를 삭제하지 않습니다: $nginx_guard_dir"
      return 0
      ;;
  esac
  [ "$nginx_guard_state" = "$nginx_guard_dir/state.json" ] &&
    [ "$nginx_guard_lock" = "$nginx_guard_state.lock" ] || {
      note "경고: nginx guard runtime path 조합이 잘못되어 삭제하지 않습니다."
      return 0
    }
  if [ "$preserve" = yes ] &&
      [ -f "$nginx_guard_state" ] && [ ! -L "$nginx_guard_state" ] &&
      [ -s "$nginx_guard_state" ] &&
      [ ! -e "$out/nginx-guard-state.partial.json" ]; then
    if cp -- "$nginx_guard_state" "$out/nginx-guard-state.partial.json" \
        >/dev/null 2>&1; then
      chmod 0444 "$out/nginx-guard-state.partial.json" \
        >/dev/null 2>&1 || true
    fi
  fi
  sudo -u "$bench_user" -H rm -f -- \
    "$nginx_guard_state" "$nginx_guard_lock" >/dev/null 2>&1 || true
  sudo -u "$bench_user" -H rmdir -- "$nginx_guard_dir" \
    >/dev/null 2>&1 || true
  nginx_guard_dir=""
  nginx_guard_state=""
  nginx_guard_lock=""
}

publish_nginx_guard_state() {
  local published="$out/nginx-guard-state.json"
  [ -f "$nginx_guard_state" ] && [ ! -L "$nginx_guard_state" ] ||
    die "PTS nginx guard state가 없거나 regular file이 아닙니다: $nginx_guard_state"
  cp -- "$nginx_guard_state" "$published"
  validate_nginx_guard_state "$published" \
    >"$out/nginx-guard-validation.txt"
  chmod 0444 "$published"
  cleanup_nginx_guard_runtime_state no
}

cleanup_nginx_failure_status() {
  local uid
  [ -e "$nginx_failure_status" ] || return 0
  if [ ! -f "$nginx_failure_status" ] || [ -L "$nginx_failure_status" ]; then
    note "경고: 예상 밖 PTS test-exit-status를 삭제하지 않습니다: $nginx_failure_status"
    return 0
  fi
  uid="$(stat -c '%u' "$nginx_failure_status" 2>/dev/null || true)"
  if [ "$uid" != "$bench_uid" ]; then
    note "경고: 다른 UID의 PTS test-exit-status를 삭제하지 않습니다: uid=$uid"
    return 0
  fi
  sudo -u "$bench_user" -H rm -f -- "$nginx_failure_status" \
    >/dev/null 2>&1 || true
}

exact_pts_nginx_pids() {
  local proc pid uid executable
  for proc in /proc/[1-9]*; do
    [ -d "$proc" ] || continue
    pid="${proc##*/}"
    uid="$(stat -c '%u' "$proc" 2>/dev/null || true)"
    [ "$uid" = "$bench_uid" ] || continue
    executable="$(readlink -f "$proc/exe" 2>/dev/null || true)"
    [ "$executable" = "$nginx_executable" ] || continue
    printf '%s\n' "$pid"
  done | sort -n
}

read_pts_nginx_master_pid() {
  local pid
  [ -e "$nginx_pid_file" ] || return 1
  [ -f "$nginx_pid_file" ] && [ ! -L "$nginx_pid_file" ] ||
    die "PTS nginx pidfile이 regular file이 아닙니다: $nginx_pid_file"
  pid="$(cat "$nginx_pid_file")"
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  printf '%s\n' "$pid"
}

signal_exact_pts_nginx() {
  local pid="$1" signal="$2" executable uid cmdline
  executable="$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)"
  uid="$(stat -c '%u' "/proc/$pid" 2>/dev/null || true)"
  [ "$executable" = "$nginx_executable" ] && [ "$uid" = "$bench_uid" ] ||
    return 1
  cmdline="$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null || true)"
  case "$cmdline" in
    *"nginx: master process"*) ;;
    *) return 1 ;;
  esac
  kill "-$signal" "$pid"
}

pts_nginx_quiescent() {
  local -a pids=()
  tcp_port_listening 8089 && return 1
  mapfile -t pids < <(exact_pts_nginx_pids)
  [ "${#pids[@]}" -eq 0 ]
}

wait_pts_nginx_quiescent() {
  local attempts="${1:-100}"
  local _
  for ((_=0; _ < attempts; _++)); do
    pts_nginx_quiescent && return 0
    sleep 0.1
  done
  return 1
}

assert_pts_nginx_quiescent() {
  local phase="$1"
  local -a pids=()
  if tcp_port_listening 8089; then
    die "$phase: TCP 8089 listener가 이미 존재하거나 종료되지 않았습니다."
  fi
  mapfile -t pids < <(exact_pts_nginx_pids)
  if [ "${#pids[@]}" -ne 0 ]; then
    die "$phase: PTS nginx process가 남아 있습니다: pids=${pids[*]}"
  fi
}

cleanup_pts_nginx_generated_files() {
  local file uid
  local -a generated=()
  assert_pts_nginx_quiescent "PTS nginx generated log 정리"
  shopt -s nullglob
  generated=("$pts_install/nginx_/logs/"*)
  shopt -u nullglob
  for file in "${generated[@]}"; do
    [ -f "$file" ] && [ ! -L "$file" ] ||
      die "PTS nginx logs에 예상 밖 entry가 있습니다: $file"
    uid="$(stat -c '%u' "$file" 2>/dev/null || true)"
    [ "$uid" = "$bench_uid" ] ||
      die "PTS nginx generated file owner가 benchmark 사용자와 다릅니다: $file uid=$uid"
  done
  if [ "${#generated[@]}" -gt 0 ]; then
    sudo -u "$bench_user" -H rm -f -- "${generated[@]}"
  fi
  printf '%s\n' "${#generated[@]}"
}

assert_pts_nginx_logs_empty() {
  local phase="$1" remaining
  remaining="$(
    find "$pts_install/nginx_/logs" -mindepth 1 -maxdepth 1 \
      -print -quit
  )"
  [ -z "$remaining" ] ||
    die "$phase: PTS profile post가 nginx logs를 비우지 않았습니다: $remaining"
}

cleanup_owned_pts_nginx() {
  local pid master
  local -a pids=()
  [ "$suite_may_own_nginx" -eq 1 ] || return 0
  master="$(read_pts_nginx_master_pid 2>/dev/null || true)"
  if [ -n "$master" ]; then
    signal_exact_pts_nginx "$master" QUIT >/dev/null 2>&1 || true
  fi
  wait_pts_nginx_quiescent 100 && return 0
  mapfile -t pids < <(exact_pts_nginx_pids)
  for pid in "${pids[@]}"; do
    kill -TERM "$pid" >/dev/null 2>&1 || true
  done
  wait_pts_nginx_quiescent 20 && return 0
  mapfile -t pids < <(exact_pts_nginx_pids)
  for pid in "${pids[@]}"; do
    kill -KILL "$pid" >/dev/null 2>&1 || true
  done
  if ! wait_pts_nginx_quiescent 20; then
    note "경고: 강제 종료 뒤에도 PTS nginx listener/process가 남아 있습니다."
  fi
}

probe_pts_nginx() {
  local listener owner_pids executable endpoints master pid uid
  local started_at stopped_at identity logs_removed
  local -a pids=()
  assert_pts_nginx_quiescent "PTS nginx 사전 probe"
  if [ -e "$nginx_pid_file" ]; then
    [ -f "$nginx_pid_file" ] && [ ! -L "$nginx_pid_file" ] ||
      die "PTS nginx stale pidfile이 regular file이 아닙니다: $nginx_pid_file"
    cp "$nginx_pid_file" "$out/nginx-pid-before.txt"
  fi
  suite_may_own_nginx=1
  started_at="$(date --iso-8601=ns)"
  if ! sudo -u "$bench_user" -H timeout --signal=TERM --kill-after=2s 10s \
      "$nginx_executable" -g "worker_processes auto;" \
      >"$out/nginx-probe.log" 2>&1; then
    die "PTS nginx 사전 probe start 실패: $out/nginx-probe.log"
  fi
  for _ in {1..50}; do
    tcp_port_listening 8089 && break
    sleep 0.1
  done
  tcp_port_listening 8089 ||
    die "PTS nginx 사전 probe가 TCP 8089를 열지 못했습니다: $out/nginx-probe.log"
  listener="$(resolve_tcp_listener 8089)" ||
    die "PTS nginx 사전 probe listener owner를 확인하지 못했습니다."
  IFS=$'\t' read -r owner_pids executable endpoints <<<"$listener"
  [ "$executable" = "$nginx_executable" ] ||
    die "PTS nginx probe listener executable 불일치: $executable"
  master="$(read_pts_nginx_master_pid)" ||
    die "PTS nginx probe master pidfile이 유효하지 않습니다."
  case ",$owner_pids," in
    *",$master,"*) ;;
    *) die "PTS nginx master PID가 8089 owner가 아닙니다: master=$master owners=$owner_pids" ;;
  esac
  IFS=, read -r -a pids <<<"$owner_pids"
  for pid in "${pids[@]}"; do
    uid="$(stat -c '%u' "/proc/$pid" 2>/dev/null || true)"
    [ "$uid" = "$bench_uid" ] ||
      die "PTS nginx listener owner UID 불일치: pid=$pid uid=$uid expected=$bench_uid"
  done
  identity="$(regular_file_stat_identity "$nginx_executable")"
  signal_exact_pts_nginx "$master" QUIT ||
    die "PTS nginx probe master identity/role이 signal 직전에 바뀌었습니다: pid=$master"
  wait_pts_nginx_quiescent 100 || true
  assert_pts_nginx_quiescent "PTS nginx 사전 probe 종료"
  logs_removed="$(cleanup_pts_nginx_generated_files)"
  stopped_at="$(date --iso-8601=ns)"
  suite_may_own_nginx=0
  {
    printf 'port=8089\ncanonical_path=%s\n' "$nginx_executable"
    printf 'owner_pids=%s\nmaster_pid=%s\nuid=%s\n' \
      "$owner_pids" "$master" "$bench_uid"
    printf 'endpoints=%s\npre_identity=%s\n' "$endpoints" "$identity"
    printf 'generated_files_removed=%s\nlogs_clean=yes\n' "$logs_removed"
    printf 'started_at=%s\nstopped_at=%s\nstopped=yes\n' \
      "$started_at" "$stopped_at"
  } >"$out/nginx-probe.env"
}

cleanup() {
  cleanup_owned_pts_nginx
  cleanup_nginx_guard_runtime_state yes
  cleanup_nginx_failure_status
  if [ -n "$loader_pid" ]; then
    kill "$loader_pid" >/dev/null 2>&1 || true
    wait "$loader_pid" >/dev/null 2>&1 || true
  fi
  case "$condition" in
    xdp-filter)
      if [ "$xdp_filter_loaded" -eq 1 ]; then
        "$XDP_FILTER_BIN" unload "$NET_IFACE" >/dev/null 2>&1 || true
      fi
      ;;
    xdp-forward)
      if [ "$xdp_forward_loaded" -eq 1 ]; then
        "$XDP_FORWARD_BIN" unload "${forward_ifaces[@]}" >/dev/null 2>&1 || true
      fi
      ;;
  esac
  if [ -n "$export_tmp" ]; then
    case "$export_tmp" in
      "$pts_state"/pts-export.*.csv)
        sudo -u "$bench_user" -H rm -f "$export_tmp" >/dev/null 2>&1 || true
        ;;
      esac
  fi
  printf '%s\n' "$old_stats" >/proc/sys/kernel/bpf_stats_enabled 2>/dev/null || true
  if pts_nginx_quiescent; then
    cleanup_pts_nginx_generated_files >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
probe_pts_nginx

{
  printf 'seconds=%s\n' "$MACRO_COOLDOWN_SECONDS"
  printf 'started_at=%s\n' "$(date --iso-8601=ns)"
} >"$out/cooldown.env"
note "Macro 조건 전 cooldown: ${MACRO_COOLDOWN_SECONDS}s"
sleep "$MACRO_COOLDOWN_SECONDS"
printf 'completed_at=%s\n' "$(date --iso-8601=ns)" >>"$out/cooldown.env"

printf 'before=%s\nmeasurement=0\nlock=/run/lock/pts-bench-ebpf.lock\n' \
  "$old_stats" >"$out/bpf-stats.env"
printf '0\n' >/proc/sys/kernel/bpf_stats_enabled
bpftool -j prog show >"$out/bpf-before.json"
all_bench_prog_names=(
  xdpfilt_alw_all
  xdp_fwd_fib_full
  socket_handler
  vfs_do_entry
  vfs_do_exit
)
assert_bpf_program_names_absent "$out/bpf-before.json" \
  "${all_bench_prog_names[@]}"
expected_prog=""
case "$condition" in
  baseline)
    assert_no_xdp_attachment "$NET_IFACE"
    ;;
  xdp-filter)
    [ -x "$XDP_FILTER_BIN" ] || die "xdp-filter 없음: $XDP_FILTER_BIN"
    assert_no_xdp_attachment "$NET_IFACE"
    LIBXDP_SKIP_DISPATCHER=1 \
      "$XDP_FILTER_BIN" load -m "$XDP_MODE" "$NET_IFACE"
    xdp_filter_loaded=1
    expected_prog=xdpfilt_alw_all
    ;;
  xdp-forward)
    [ -x "$XDP_FORWARD_BIN" ] || die "xdp-forward 없음: $XDP_FORWARD_BIN"
    read -r -a forward_ifaces <<<"$FORWARD_IFACES"
    [ "${#forward_ifaces[@]}" -gt 0 ] || die "FORWARD_IFACES가 비어 있습니다."
    for iface in "${forward_ifaces[@]}"; do
      assert_no_xdp_attachment "$iface"
    done
    LIBXDP_SKIP_DISPATCHER=1 \
      "$XDP_FORWARD_BIN" load -m "$XDP_MODE" "${forward_ifaces[@]}"
    xdp_forward_loaded=1
    expected_prog=xdp_fwd_fib_full
    ;;
  sockfilter)
    [ -x "$SOCKFILTER_BIN" ] || die "sockfilter binary 없음: $SOCKFILTER_BIN"
    assert_no_xdp_attachment "$NET_IFACE"
    "$SOCKFILTER_BIN" -i "$NET_IFACE" >/dev/null 2>"$out/loader.log" &
    loader_pid=$!
    expected_prog=socket_handler
    ;;
esac
sleep 2
[ -z "$loader_pid" ] || kill -0 "$loader_pid" 2>/dev/null ||
  die "BPF loader가 종료됐습니다: $out/loader.log"
bpftool -j prog show >"$out/bpf-attached.json"
printf 'prog_name,prog_id\n' >"$out/targets.csv"
if [ -n "$expected_prog" ]; then
  mapfile -t target_ids < <(
    jq -nr --arg n "$expected_prog" \
      --slurpfile old "$out/bpf-before.json" \
      --slurpfile new "$out/bpf-attached.json" '
      ($old[0] | map(.id)) as $old_ids |
      $new[0][] |
      select(.name == $n and
        (.id as $candidate | ($old_ids | index($candidate)) == null)) |
      .id
    '
  )
  [ "${#target_ids[@]}" -eq 1 ] ||
    die "새 target BPF program이 정확히 하나가 아닙니다: name=$expected_prog ids=${target_ids[*]:-none}"
  printf '%s,%s\n' "$expected_prog" "${target_ids[0]}" >>"$out/targets.csv"
fi

find "$pts_results" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' |
  sort >"$out/results-before.txt"
{
  printf 'profile=%s\nmode=%s\npreset=%s\nforce_times_to_run=%s\n' \
    "$PTS_PROFILE" "$PTS_COMMAND" "$preset" "$PTS_RUNS"
  printf 'result_name=%s\nresult_identifier=%s\n' \
    "$result_name" "$(variant)-$condition"
} >"$out/pts-run.env"

cleanup_nginx_failure_status
[ ! -e "$nginx_failure_status" ] ||
  die "기존 PTS test-exit-status를 안전하게 정리하지 못했습니다: $nginx_failure_status"
nginx_guard_dir="$(
  sudo -u "$bench_user" -H mktemp -d \
    "$pts_state/pts-nginx-guard.XXXXXX"
)"
case "$nginx_guard_dir" in
  "$pts_state"/pts-nginx-guard.*) ;;
  *) die "예상 밖 PTS nginx guard directory입니다: $nginx_guard_dir" ;;
esac
sudo -u "$bench_user" -H chmod 0700 "$nginx_guard_dir"
[ -d "$nginx_guard_dir" ] && [ ! -L "$nginx_guard_dir" ] &&
  [ "$(stat -c '%u:%a' "$nginx_guard_dir")" = "$bench_uid:700" ] ||
  die "PTS nginx guard directory identity가 잘못됐습니다: $nginx_guard_dir"
nginx_guard_state="$nginx_guard_dir/state.json"
nginx_guard_lock="$nginx_guard_state.lock"
sudo -u "$bench_user" -H touch "$nginx_guard_state"
sudo -u "$bench_user" -H chmod 0600 "$nginx_guard_state"
[ -f "$nginx_guard_state" ] && [ ! -L "$nginx_guard_state" ] &&
  [ "$(stat -c '%u:%a' "$nginx_guard_state")" = "$bench_uid:600" ] ||
  die "PTS nginx guard initial state identity가 잘못됐습니다: $nginx_guard_state"

common_env=(
  "FORCE_TIMES_TO_RUN=$PTS_RUNS"
  "TEST_RESULTS_NAME=$result_name"
  "TEST_RESULTS_IDENTIFIER=$(variant)-$condition"
  "TEST_RESULTS_DESCRIPTION=PTS paper nginx macro; $preset; runs=$PTS_RUNS"
  "EXECUTE_BINARY_PREPEND=$nginx_guard_prefix"
  "PTS_NGINX_GUARD_STATE=$nginx_guard_state"
  "PTS_NGINX_GUARD_NGINX_EXECUTABLE=$nginx_executable"
  "PTS_NGINX_GUARD_PID_FILE=$nginx_pid_file"
  "PTS_NGINX_GUARD_UID=$bench_uid"
  "PTS_NGINX_GUARD_WRAPPER=$nginx_wrapper"
  "PTS_NGINX_GUARD_CONNECTIONS=$connections_csv"
  "PTS_NGINX_GUARD_RUNS=$PTS_RUNS"
  "PTS_NGINX_GUARD_FAILURE_STATUS=$nginx_failure_status"
)
unset_env=(
  -u TOTAL_LOOP_COUNT
  -u TOTAL_LOOP_TIME
  -u FORCE_MIN_TIMES_TO_RUN
  -u FORCE_ABSOLUTE_MIN_TIMES_TO_RUN
  -u FORCE_TIMES_TO_RUN_MULTIPLE
  -u PRESET_OPTIONS
  -u PRESET_OPTIONS_VALUES
  -u TEST_EXEC_PREPEND
  -u EXECUTE_BINARY_PREPEND
  -u PTS_NGINX_GUARD_STATE
  -u PTS_NGINX_GUARD_NGINX_EXECUTABLE
  -u PTS_NGINX_GUARD_PID_FILE
  -u PTS_NGINX_GUARD_UID
  -u PTS_NGINX_GUARD_WRAPPER
  -u PTS_NGINX_GUARD_CONNECTIONS
  -u PTS_NGINX_GUARD_RUNS
  -u PTS_NGINX_GUARD_FAILURE_STATUS
)

assert_pts_nginx_quiescent "PTS nginx benchmark 시작"
suite_may_own_nginx=1
case "$PTS_COMMAND" in
  deterministic)
    printf '%q ' sudo -u "$bench_user" -H env "${unset_env[@]}" \
      "PRESET_OPTIONS_VALUES=$preset" "${common_env[@]}" \
      "$PTS_BIN" run "$PTS_PROFILE" >"$out/pts.command"
    printf '\n' >>"$out/pts.command"
    # TEST_RESULTS_* removes save prompts; these answers decline optional post-run view/upload.
    printf 'n\nn\n' |
      sudo -u "$bench_user" -H env "${unset_env[@]}" \
        "PRESET_OPTIONS_VALUES=$preset" "${common_env[@]}" \
        "$PTS_BIN" run "$PTS_PROFILE" 2>&1 |
      tee "$out/pts.log"
    ;;
  interactive)
    note "Nginx 선택 화면에서 기존 조건과 같이 2,3,4,5,6을 선택하세요."
    printf '%q ' sudo -u "$bench_user" -H env "${unset_env[@]}" \
      "${common_env[@]}" "$PTS_BIN" run "$PTS_PROFILE" >"$out/pts.command"
    printf '\n' >>"$out/pts.command"
    sudo -u "$bench_user" -H env "${unset_env[@]}" \
      "${common_env[@]}" "$PTS_BIN" run "$PTS_PROFILE" 2>&1 |
      tee "$out/pts.log"
    ;;
  *) die "PTS_COMMAND는 deterministic 또는 interactive여야 합니다." ;;
esac

if grep -Eiq \
    'nginx: \[(emerg|alert)\].*(bind|still could not bind|invalid PID|failed)' \
    "$out/pts.log"; then
  die "PTS nginx start/stop 오류가 benchmark log에 있습니다: $out/pts.log"
fi
wait_pts_nginx_quiescent 100 || true
assert_pts_nginx_quiescent "PTS nginx benchmark 종료"
assert_pts_nginx_logs_empty "PTS nginx benchmark 종료"
verify_nginx_source_files_unchanged
verify_nginx_dependencies_unchanged
{
  printf 'post_pts_quiescent=yes\n'
  printf 'logs_empty=yes\n'
  printf 'checked_at=%s\n' "$(date --iso-8601=ns)"
} >"$out/nginx-post.env"
suite_may_own_nginx=0
[ ! -e "$nginx_failure_status" ] ||
  die "PTS가 test-exit-status를 소비하지 않았습니다: $nginx_failure_status"
publish_nginx_guard_state

if [ -n "$loader_pid" ] && ! kill -0 "$loader_pid" 2>/dev/null; then
  loader_status=0
  wait "$loader_pid" 2>/dev/null || loader_status=$?
  loader_pid=""
  die "PTS 실행 중 BPF loader가 종료됐습니다(status=$loader_status): $out/loader.log"
fi
[ "$(cat /proc/sys/kernel/bpf_stats_enabled)" = 0 ] ||
  die "Macro 측정 중 bpf_stats_enabled가 변경됐습니다."
bpftool -j prog show >"$out/bpf-measurement-end.json"
assert_recorded_bpf_programs_exact \
  "$out/bpf-measurement-end.json" "$out/targets.csv" \
  "${all_bench_prog_names[@]}"
case "$condition" in
  xdp-filter)
    "$XDP_LOADER_BIN" status "$NET_IFACE" \
      >"$out/xdp-loader-measurement-end.txt"
    assert_xdp_program_attached "$NET_IFACE" \
      "$(awk -F, '$1 == "xdpfilt_alw_all" { print $2 }' "$out/targets.csv")" \
      xdpfilt_alw_all
    ;;
  xdp-forward)
    xdp_id="$(awk -F, '$1 == "xdp_fwd_fib_full" { print $2 }' "$out/targets.csv")"
    : >"$out/xdp-loader-measurement-end.txt"
    for iface in "${forward_ifaces[@]}"; do
      printf '=== %s ===\n' "$iface" >>"$out/xdp-loader-measurement-end.txt"
      "$XDP_LOADER_BIN" status "$iface" \
        >>"$out/xdp-loader-measurement-end.txt"
      assert_xdp_program_attached "$iface" "$xdp_id" xdp_fwd_fib_full
    done
    ;;
esac

find "$pts_results" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' |
  sort >"$out/results-after.txt"
comm -13 "$out/results-before.txt" "$out/results-after.txt" >"$out/new-result-names.txt"
[ "$(sed '/^$/d' "$out/new-result-names.txt" | wc -l)" -eq 1 ] ||
  die "새 PTS result가 정확히 하나가 아닙니다: $out/new-result-names.txt"

while IFS= read -r name; do
  [ -n "$name" ] || continue
  cp -a "$pts_results/$name" "$out/pts-result-$name"
  export_tmp="$(sudo -u "$bench_user" -H mktemp "$pts_state/pts-export.XXXXXX.csv")"
  # Redirect는 sudo 대상이 아니라 root runner가 소유한 result directory에 쓴다.
  # shellcheck disable=SC2024
  sudo -u "$bench_user" -H env OUTPUT_FILE="$export_tmp" \
    "$PTS_BIN" result-file-to-csv "$name" \
    >"$out/export-$name.log" 2>"$out/export-$name.stderr"
  [ -s "$export_tmp" ] || die "PTS CSV export가 비어 있습니다: $export_tmp"
  cp "$export_tmp" "$out/result-$name.csv"
  chmod 0444 "$out/result-$name.csv"
  sudo -u "$bench_user" -H rm -f "$export_tmp"
  export_tmp=""
  python3 "$(dirname "$0")/validate-result.py" \
    "$out/pts-result-$name/composite.xml" "$out/result-$name.csv" \
    "$PTS_RUNS" "${connections[@]}" \
    >"$out/result-validation.txt"
  {
    printf 'eBPF Macro PTS Nginx (%s; mean of %s runs; higher is better)\n' \
      "$condition" "$PTS_RUNS"
    printf '%-24s %18s\n' benchmark requests_per_sec
    python3 "$(dirname "$0")/validate-result.py" \
      "$out/pts-result-$name/composite.xml" "$out/result-$name.csv" \
      "$PTS_RUNS" "${connections[@]}" --summary |
      awk -v condition="$condition" 'NR > 1 {
        printf "%-24s %18s\n", condition " - " $1, $2
      }'
  } >"$out/summary.txt"
done <"$out/new-result-names.txt"

finish_cleanup() {
  local name id
  if [ -n "$loader_pid" ]; then
    kill "$loader_pid"
    wait "$loader_pid" >/dev/null 2>&1 || true
    loader_pid=""
  fi
  case "$condition" in
    xdp-filter)
      "$XDP_FILTER_BIN" unload "$NET_IFACE"
      xdp_filter_loaded=0
      assert_no_xdp_attachment "$NET_IFACE"
      ;;
    xdp-forward)
      "$XDP_FORWARD_BIN" unload "${forward_ifaces[@]}"
      xdp_forward_loaded=0
      for iface in "${forward_ifaces[@]}"; do
        assert_no_xdp_attachment "$iface"
      done
      ;;
  esac
  printf '%s\n' "$old_stats" >/proc/sys/kernel/bpf_stats_enabled
  [ "$(cat /proc/sys/kernel/bpf_stats_enabled)" = "$old_stats" ] ||
    die "bpf_stats_enabled 복원에 실패했습니다."
  if ! wait_recorded_bpf_programs_absent \
    "$out/bpf-cleaned.json" "$out/targets.csv"; then
    while IFS=, read -r name id; do
      [ "$name" != prog_name ] || continue
      if jq -e --argjson id "$id" 'any(.[]; .id == $id)' \
        "$out/bpf-cleaned.json" >/dev/null; then
        die "cleanup 후에도 target BPF program이 남았습니다: name=$name id=$id"
      fi
    done <"$out/targets.csv"
    die "cleanup 후 target BPF program 확인에 실패했습니다."
  fi
}

finish_cleanup
trap - EXIT
mark_result_complete "$out"
printf '\n'
cat "$out/summary.txt"
note "완료: $out"
