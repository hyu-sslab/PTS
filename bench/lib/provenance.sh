#!/usr/bin/env bash

# This library is sourced after lib/common.sh.  It deliberately keeps
# executable hashing separate from generic metadata capture so a runner can
# place the hash on the scientifically correct side of its measurement
# boundary.

provenance_label_is_safe() {
  [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._/+:-]*$ ]]
}

canonical_regular_file() {
  local path="$1" canonical
  need readlink
  canonical="$(readlink -f -- "$path")" ||
    die "canonical path를 얻지 못했습니다: $path"
  [ -f "$canonical" ] && [ ! -L "$canonical" ] ||
    die "regular file이 아닙니다: $canonical"
  case "$canonical" in
    *$'\n'*|*$'\t'*)
      die "provenance path에 newline/tab을 허용하지 않습니다: $canonical"
      ;;
  esac
  require_local_path "$canonical"
  printf '%s\n' "$canonical"
}

canonical_executable_file() {
  local canonical
  canonical="$(canonical_regular_file "$1")"
  [ -x "$canonical" ] || die "실행 가능한 regular file이 아닙니다: $canonical"
  printf '%s\n' "$canonical"
}

resolve_command_executable() {
  local command="$1" path
  path="$(command -v -- "$command" 2>/dev/null || true)"
  [ -n "$path" ] || die "실행 명령을 찾지 못했습니다: $command"
  case "$path" in
    /*) ;;
    *) die "외부 executable이 아닌 command는 provenance 대상으로 사용할 수 없습니다: command=$command resolved=$path" ;;
  esac
  canonical_executable_file "$path"
}

regular_file_stat_identity() {
  local path="$1"
  need stat
  stat -Lc 'dev=%d inode=%i size=%s mtime_seconds=%Y mtime=%y' -- "$path" ||
    die "file stat identity를 얻지 못했습니다: $path"
}

regular_file_numeric_identity() {
  local path="$1" dev inode size seconds timestamp fraction mtime_ns
  need stat
  dev="$(stat -Lc '%d' -- "$path")"
  inode="$(stat -Lc '%i' -- "$path")"
  size="$(stat -Lc '%s' -- "$path")"
  seconds="$(stat -Lc '%Y' -- "$path")"
  timestamp="$(stat -Lc '%y' -- "$path")"
  fraction="${timestamp#*.}"
  fraction="${fraction%% *}"
  [[ "$dev" =~ ^[0-9]+$ && "$inode" =~ ^[0-9]+$ &&
     "$size" =~ ^[0-9]+$ && "$seconds" =~ ^[0-9]+$ &&
     "$fraction" =~ ^[0-9]{9}$ ]] ||
    die "numeric file identity를 얻지 못했습니다: $path"
  mtime_ns=$((10#$seconds * 1000000000 + 10#$fraction))
  printf '%s:%s:%s:%s\n' "$dev" "$inode" "$size" "$mtime_ns"
}

append_dependency_checksum() {
  local out="$1" label="$2" path="$3" mode="${4:-executable}"
  local canonical digest manifest paths existing path_count
  local identity_before identity_after
  [ -d "$out" ] || die "result directory가 없습니다: $out"
  provenance_label_is_safe "$label" ||
    die "안전하지 않은 provenance label입니다: $label"
  case "$mode" in
    executable) canonical="$(canonical_executable_file "$path")" ;;
    regular) canonical="$(canonical_regular_file "$path")" ;;
    *) die "잘못된 provenance file mode입니다: $mode" ;;
  esac
  need sha256sum
  identity_before="$(regular_file_stat_identity "$canonical")"
  digest="$(sha256sum -- "$canonical" | awk '{print $1}')"
  identity_after="$(regular_file_stat_identity "$canonical")"
  [ "$identity_after" = "$identity_before" ] ||
    die "SHA-256 계산 중 dependency file이 바뀌었습니다: label=$label path=$canonical"
  [[ "$digest" =~ ^[0-9a-f]{64}$ ]] ||
    die "SHA-256 계산 결과가 잘못됐습니다: $canonical"
  manifest="$out/dependency-binaries.sha256"
  paths="$out/dependency-files.tsv"
  touch "$manifest" "$paths"
  existing="$(
    awk -v wanted="$label" '
      $2 == wanted {
        count++
        digest = $1
      }
      END {
        if (count > 1) exit 2
        if (count == 1) print digest
      }
    ' "$manifest"
  )" || die "dependency manifest에 label이 중복됐습니다: $label"
  if [ -n "$existing" ]; then
    [ "$existing" = "$digest" ] ||
      die "기존 dependency hash가 실제 executable과 다릅니다: label=$label"
  else
    printf '%s  %s\n' "$digest" "$label" >>"$manifest"
  fi
  path_count="$(awk -F '\t' -v wanted="$label" '$1 == wanted { count++ } END { print count + 0 }' "$paths")"
  case "$path_count" in
    0)
      printf '%s\t%s\n' "$label" "$canonical" >>"$paths"
      ;;
    1)
      existing="$(
        awk -F '\t' -v wanted="$label" '$1 == wanted { print $2 }' "$paths"
      )"
      [ "$existing" = "$canonical" ] ||
        die "같은 provenance label의 canonical path가 바뀌었습니다: label=$label before=$existing after=$canonical"
      ;;
    *)
      die "dependency path manifest에 label이 중복됐습니다: $label"
      ;;
  esac
}

append_executable_checksum() {
  append_dependency_checksum "$1" "$2" "$3" executable
}

append_regular_checksum() {
  append_dependency_checksum "$1" "$2" "$3" regular
}

record_deferred_executable_pre() {
  local out="$1" label="$2" command="$3" canonical identity record
  provenance_label_is_safe "$label" ||
    die "안전하지 않은 provenance label입니다: $label"
  canonical="$(resolve_command_executable "$command")"
  identity="$(regular_file_stat_identity "$canonical")"
  mkdir -p "$out/executables"
  record="$out/executables/$label.file-identity.env"
  [ ! -e "$record" ] || die "deferred executable identity가 이미 있습니다: $record"
  {
    printf 'label=%s\n' "$label"
    printf 'command=%s\n' "$command"
    printf 'canonical_path=%s\n' "$canonical"
    printf 'pre_identity=%s\n' "$identity"
  } >"$record"
}

record_deferred_executable_post() {
  local out="$1" label="$2" command="$3" record canonical before_path
  local before_identity after_identity
  record="$out/executables/$label.file-identity.env"
  [ -f "$record" ] && [ ! -L "$record" ] ||
    die "deferred executable pre identity가 없습니다: $record"
  before_path="$(awk -F= '$1 == "canonical_path" {print substr($0, index($0, "=") + 1)}' "$record")"
  before_identity="$(awk -F= '$1 == "pre_identity" {print substr($0, index($0, "=") + 1)}' "$record")"
  [ -n "$before_path" ] && [ -n "$before_identity" ] ||
    die "deferred executable pre identity가 불완전합니다: $record"
  canonical="$(resolve_command_executable "$command")"
  [ "$canonical" = "$before_path" ] ||
    die "측정 중 executable path가 바뀌었습니다: label=$label before=$before_path after=$canonical"
  after_identity="$(regular_file_stat_identity "$canonical")"
  [ "$after_identity" = "$before_identity" ] ||
    die "측정 중 executable file이 바뀌었습니다: label=$label"

  # Hashing reads the whole executable and therefore belongs after every
  # module load/unload timing sample.
  append_executable_checksum "$out" "$label" "$canonical"
  {
    printf 'post_identity=%s\n' "$after_identity"
    printf 'identity_match=yes\n'
  } >>"$record"
}

resolve_tcp_listener() {
  local port="$1"
  [[ "$port" =~ ^[0-9]+$ ]] && ((10#$port >= 1 && 10#$port <= 65535)) ||
    die "listener port가 잘못됐습니다: $port"
  need python3
  python3 - "$port" <<'PY'
import os
from pathlib import Path
import re
import stat
import sys

port = int(sys.argv[1])
inodes = set()
endpoints = set()
for table in ("/proc/net/tcp", "/proc/net/tcp6"):
    try:
        lines = Path(table).read_text().splitlines()[1:]
    except OSError:
        continue
    for line in lines:
        fields = line.split()
        if len(fields) < 10 or fields[3] != "0A":
            continue
        address, port_hex = fields[1].rsplit(":", 1)
        if int(port_hex, 16) != port:
            continue
        inode = fields[9]
        if not inode.isdigit():
            continue
        inodes.add(inode)
        endpoints.add(f"{address}:{port_hex}")
if not inodes:
    raise SystemExit(f"no TCP listener inode for port {port}")

owners = set()
socket_re = re.compile(r"^socket:\[([0-9]+)\]$")
for proc in Path("/proc").iterdir():
    if not proc.name.isdigit():
        continue
    fd_dir = proc / "fd"
    try:
        fds = list(fd_dir.iterdir())
    except OSError:
        continue
    owns = False
    for fd in fds:
        try:
            target = os.readlink(fd)
        except OSError:
            continue
        match = socket_re.match(target)
        if match and match.group(1) in inodes:
            owns = True
            break
    if not owns:
        continue
    try:
        executable = (proc / "exe").resolve(strict=True)
        info = executable.stat()
    except OSError:
        continue
    if not stat.S_ISREG(info.st_mode) or not os.access(executable, os.X_OK):
        continue
    owners.add((int(proc.name), str(executable)))

paths = {path for _, path in owners}
if not owners or len(paths) != 1:
    rendered = ",".join(f"{pid}:{path}" for pid, path in sorted(owners))
    raise SystemExit(
        f"expected listener owners with one executable for port {port}, "
        f"found {len(owners)} owners and {len(paths)} executables "
        f"({rendered or 'none'})"
    )
pids = ",".join(str(pid) for pid, _ in sorted(owners))
executable = next(iter(paths))
print(f"{pids}\t{executable}\t{','.join(sorted(endpoints))}")
PY
}

tcp_port_listening() {
  local port="$1"
  [[ "$port" =~ ^[0-9]+$ ]] && ((10#$port >= 1 && 10#$port <= 65535)) ||
    die "listener port가 잘못됐습니다: $port"
  python3 - "$port" <<'PY'
from pathlib import Path
import sys

port = int(sys.argv[1])
for table in ("/proc/net/tcp", "/proc/net/tcp6"):
    try:
        lines = Path(table).read_text().splitlines()[1:]
    except OSError:
        continue
    for line in lines:
        fields = line.split()
        if len(fields) < 4 or fields[3] != "0A":
            continue
        if int(fields[1].rsplit(":", 1)[1], 16) == port:
            raise SystemExit(0)
raise SystemExit(1)
PY
}

capture_tcp_listener_provenance() {
  local out="$1" label="$2" port="$3"
  local listener pid executable endpoints identity
  listener="$(resolve_tcp_listener "$port")" ||
    die "TCP listener executable을 확인하지 못했습니다: port=$port"
  IFS=$'\t' read -r pid executable endpoints <<<"$listener"
  [[ "$pid" =~ ^[1-9][0-9]*(,[1-9][0-9]*)*$ ]] && [ -n "$endpoints" ] ||
    die "TCP listener 정보 형식이 잘못됐습니다: $listener"
  executable="$(canonical_executable_file "$executable")"
  identity="$(regular_file_stat_identity "$executable")"
  append_executable_checksum "$out" "$label" "$executable"
  {
    printf 'label=%s\nowner_pids=%s\nport=%s\n' "$label" "$pid" "$port"
    printf 'canonical_path=%s\nendpoints=%s\npre_identity=%s\n' \
      "$executable" "$endpoints" "$identity"
  } >"$out/tcp-listener.env"
}

verify_tcp_listener_provenance() {
  local out="$1" label="$2" port="$3"
  local record="$out/tcp-listener.env" listener pid executable endpoints
  local expected_pid expected_path expected_identity current_identity
  [ -f "$record" ] && [ ! -L "$record" ] ||
    die "TCP listener provenance가 없습니다: $record"
  expected_pid="$(awk -F= '$1 == "owner_pids" {print $2}' "$record")"
  expected_path="$(awk -F= '$1 == "canonical_path" {print substr($0, index($0, "=") + 1)}' "$record")"
  expected_identity="$(awk -F= '$1 == "pre_identity" {print substr($0, index($0, "=") + 1)}' "$record")"
  listener="$(resolve_tcp_listener "$port")" ||
    die "측정 후 TCP listener executable을 확인하지 못했습니다: port=$port"
  IFS=$'\t' read -r pid executable endpoints <<<"$listener"
  executable="$(canonical_executable_file "$executable")"
  current_identity="$(regular_file_stat_identity "$executable")"
  [ "$executable" = "$expected_path" ] &&
    [ "$current_identity" = "$expected_identity" ] &&
    awk -v before="$expected_pid" -v after="$pid" '
      BEGIN {
        n = split(before, old, ",")
        m = split(after, new, ",")
        for (i = 1; i <= n; i++)
          for (j = 1; j <= m; j++)
            if (old[i] == new[j])
              exit 0
        exit 1
      }
    ' ||
    die "측정 중 TCP listener process/executable이 바뀌었습니다: before=$expected_pid:$expected_path after=$pid:$executable"
  {
    printf 'post_endpoints=%s\npost_identity=%s\nidentity_match=yes\n' \
      "$endpoints" "$current_identity"
  } >>"$record"
  # The label is checked here as well, catching manifest tampering before
  # completion.
  append_executable_checksum "$out" "$label" "$executable"
}
