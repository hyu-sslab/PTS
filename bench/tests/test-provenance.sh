#!/usr/bin/env bash
set -euo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "$here/../lib/common.sh"
# shellcheck source=../lib/provenance.sh
source "$here/../lib/provenance.sh"

tmp="$(mktemp -d)"
listener_pid=""
cleanup() {
  if [ -n "$listener_pid" ]; then
    kill "$listener_pid" >/dev/null 2>&1 || true
    wait "$listener_pid" >/dev/null 2>&1 || true
  fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
out="$tmp/result"
mkdir "$out"

printf '#!/usr/bin/env sh\nexit 0\n' >"$tmp/tool-a"
printf '#!/usr/bin/env sh\nexit 0\n# distinct\n' >"$tmp/tool-b"
printf 'profile fixture\n' >"$tmp/profile.xml"
chmod 0755 "$tmp/tool-a" "$tmp/tool-b"

append_executable_checksum "$out" fixture-tool "$tmp/tool-a"
append_executable_checksum "$out" fixture-tool "$tmp/tool-a"
[ "$(awk '$2 == "fixture-tool" {count++} END {print count + 0}' \
  "$out/dependency-binaries.sha256")" -eq 1 ]
[ "$(awk -F '\t' '$1 == "fixture-tool" {count++} END {print count + 0}' \
  "$out/dependency-files.tsv")" -eq 1 ]

if (append_executable_checksum "$out" fixture-tool "$tmp/tool-b") \
  >"$tmp/changed-path.log" 2>&1; then
  printf 'changed executable path was accepted\n' >&2
  exit 1
fi
grep -Fq '기존 dependency hash가 실제 executable과 다릅니다:' \
  "$tmp/changed-path.log"

append_regular_checksum "$out" fixture-profile "$tmp/profile.xml"
grep -Eq '^[0-9a-f]{64}  fixture-profile$' \
  "$out/dependency-binaries.sha256"

captured="$tmp/captured-result"
mkdir "$captured"
PTS_BIN="$tmp/tool-a"
XDP_FILTER_BIN="$tmp/missing-xdp-filter"
XDP_FORWARD_BIN="$tmp/missing-xdp-forward"
XDP_LOADER_BIN="$tmp/missing-xdp-loader"
SOCKFILTER_BIN="$tmp/missing-sockfilter"
MEMTIER_BIN="$tmp/missing-memtier"
LMBENCH_ROOT="$tmp/missing-lmbench"
capture_dependency_binary_checksums "$captured"
grep -Eq '^[0-9a-f]{64}  phoronix-test-suite$' \
  "$captured/dependency-binaries.sha256"
grep -Fxq \
  $'phoronix-test-suite\t'"$(readlink -f "$tmp/tool-a")" \
  "$captured/dependency-files.tsv"

record_deferred_executable_pre "$out" deferred-env env
if awk '$2 == "deferred-env" {found=1} END {exit !found}' \
  "$out/dependency-binaries.sha256"; then
  printf 'deferred executable was hashed before the measurement boundary\n' >&2
  exit 1
fi
record_deferred_executable_post "$out" deferred-env env
grep -Eq '^[0-9a-f]{64}  deferred-env$' \
  "$out/dependency-binaries.sha256"
grep -Fxq 'identity_match=yes' \
  "$out/executables/deferred-env.file-identity.env"

if (append_executable_checksum "$out" '../unsafe' "$tmp/tool-a") \
  >"$tmp/unsafe-label.log" 2>&1; then
  printf 'unsafe provenance label was accepted\n' >&2
  exit 1
fi
grep -Fq '안전하지 않은 provenance label입니다:' "$tmp/unsafe-label.log"

python3 - "$tmp/listener.port" 2>"$tmp/listener.stderr" <<'PY' &
import signal
import socket
import sys

listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", 0))
listener.listen()
with open(sys.argv[1], "w", encoding="ascii") as handle:
    handle.write(f"{listener.getsockname()[1]}\n")
signal.pause()
PY
listener_pid=$!
for _ in {1..50}; do
  [ -s "$tmp/listener.port" ] && break
  if ! kill -0 "$listener_pid" 2>/dev/null; then
    break
  fi
  sleep 0.02
done
if [ ! -s "$tmp/listener.port" ]; then
  wait "$listener_pid" >/dev/null 2>&1 || true
  listener_pid=""
  if grep -Fq 'Operation not permitted' "$tmp/listener.stderr"; then
    printf 'tcp_listener_test=SKIP (sandbox network disabled)\n'
  else
    printf 'fixture listener failed: ' >&2
    cat "$tmp/listener.stderr" >&2
    exit 1
  fi
else
  listener_port="$(cat "$tmp/listener.port")"
  tcp_port_listening "$listener_port"
  listener_record="$(resolve_tcp_listener "$listener_port")"
  case "$listener_record" in
    "$listener_pid"$'\t'*) ;;
    *) printf 'listener owner mismatch: %s\n' "$listener_record" >&2; exit 1 ;;
  esac
  kill "$listener_pid"
  wait "$listener_pid"
  listener_pid=""
  if tcp_port_listening "$listener_port"; then
    printf 'closed listener was still reported as LISTEN\n' >&2
    exit 1
  fi
fi

printf 'provenance_tests=OK\n'
