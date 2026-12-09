#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"

assert_once() {
  local text="$1" pattern="$2" count
  count="$(grep -Fc "$pattern" <<<"$text")"
  [ "$count" -eq 1 ] || {
    printf 'expected once: %s (actual=%s)\n' "$pattern" "$count" >&2
    exit 1
  }
}

assert_order() {
  local text="$1"
  shift
  local pattern line previous=0
  for pattern in "$@"; do
    line="$(grep -Fn "$pattern" <<<"$text" | head -n 1 | cut -d: -f1)"
    [ -n "$line" ] && [ "$line" -gt "$previous" ] || {
      printf 'wrong or missing order: %s\n' "$pattern" >&2
      exit 1
    }
    previous="$line"
  done
}

org="$("$root/run-kernel.sh" --dry-run org)"
assert_once "$org" "$root/prepare-board.sh"
grep -Fq '[커널 벤치 13/13]' <<<"$org"
grep -Fq 'export KERNEL_VARIANT=org' <<<"$org"
assert_order "$org" \
  "$root/prepare-board.sh" \
  "$root/module/run.sh" \
  "$root/module/run-memcached.sh" \
  "$root/module/macb/run-server.sh" \
  "$root/ebpf-micro/run.sh xdp-filter" \
  "$root/ebpf-micro/run.sh xdp-forward" \
  "$root/ebpf-micro/run.sh sockfilter" \
  "$root/ebpf-micro/run.sh vfs" \
  "$root/ebpf-macro/run.sh xdp-filter" \
  "$root/ebpf-macro/run.sh xdp-forward" \
  "$root/ebpf-macro/run.sh sockfilter" \
  "$root/lmbench/run.sh" \
  "$root/spec2017/run.sh mixed --exclude-631"
! grep -Fq "$root/module/run-load.sh" <<<"$org"
! grep -Fq "$root/module/macb/import-client.sh" <<<"$org"
! grep -Fq "$root/ebpf-macro/run.sh baseline" <<<"$org"
grep -Fq 'PTS_NGINX_CONNECTIONS=100\ 200\ 500\ 1000' <<<"$org"

pts="$("$root/run-kernel.sh" --dry-run pts)"
assert_once "$pts" "$root/prepare-board.sh"
grep -Fq '[커널 벤치 4/4]' <<<"$pts"
assert_order "$pts" \
  "$root/prepare-board.sh" \
  "$root/lmbench/run.sh" \
  "$root/spec2017/run.sh mixed --exclude-631" \
  "$root/pts-primitive/run.sh 1000"

pts_mod="$("$root/run-kernel.sh" --dry-run pts_mod)"
assert_once "$pts_mod" "$root/prepare-board.sh"
grep -Fq '[커널 벤치 4/4]' <<<"$pts_mod"
assert_order "$pts_mod" \
  "$root/prepare-board.sh" \
  "$root/module/run.sh" \
  "$root/module/run-memcached.sh" \
  "$root/module/macb/run-server.sh"
! grep -Fq "$root/module/macb/import-client.sh" <<<"$pts_mod"

pts_bpf="$("$root/run-kernel.sh" --dry-run pts_bpf)"
assert_once "$pts_bpf" "$root/prepare-board.sh"
grep -Fq '[커널 벤치 8/8]' <<<"$pts_bpf"
assert_order "$pts_bpf" \
  "$root/prepare-board.sh" \
  "$root/ebpf-micro/run.sh xdp-filter" \
  "$root/ebpf-micro/run.sh xdp-forward" \
  "$root/ebpf-micro/run.sh sockfilter" \
  "$root/ebpf-micro/run.sh vfs" \
  "$root/ebpf-macro/run.sh xdp-filter" \
  "$root/ebpf-macro/run.sh xdp-forward" \
  "$root/ebpf-macro/run.sh sockfilter"
! grep -Fq "$root/ebpf-macro/run.sh baseline" <<<"$pts_bpf"

fio_once="$("$root/run-kernel.sh" --dry-run run=1 fio org)"
assert_once "$fio_once" "$root/prepare-board.sh"
assert_once "$fio_once" "$root/module/run.sh"
grep -Fq '[커널 벤치 2/2] 시작: Module fio: dm-zero + null_blk' <<<"$fio_once"
grep -Fq 'export RUNS=1' <<<"$fio_once"
grep -Fq 'export PTS_RUNS=1' <<<"$fio_once"
! grep -Fq "$root/module/run-memcached.sh" <<<"$fio_once"
! grep -Fq "$root/module/macb/run-server.sh" <<<"$fio_once"
! grep -Fq "$root/ebpf-micro/run.sh" <<<"$fio_once"
! grep -Fq "$root/ebpf-macro/run.sh" <<<"$fio_once"

veth_once="$("$root/run-kernel.sh" --dry-run pts_mod veth run=1)"
assert_once "$veth_once" "$root/prepare-board.sh"
assert_once "$veth_once" "$root/module/run-memcached.sh"
grep -Fq '[커널 벤치 2/2] 시작: Module memcached: veth' <<<"$veth_once"
! grep -Fq "$root/module/run.sh" <<<"$veth_once"
! grep -Fq "$root/module/macb/run-server.sh" <<<"$veth_once"

micro_once="$("$root/run-kernel.sh" --dry-run ebmi run=1 pts_bpf)"
assert_once "$micro_once" "$root/prepare-board.sh"
grep -Fq '[커널 벤치 5/5] 시작: eBPF Micro: vfs' <<<"$micro_once"
assert_order "$micro_once" \
  "$root/ebpf-micro/run.sh xdp-filter" \
  "$root/ebpf-micro/run.sh xdp-forward" \
  "$root/ebpf-micro/run.sh sockfilter" \
  "$root/ebpf-micro/run.sh vfs"
! grep -Fq "$root/ebpf-macro/run.sh" <<<"$micro_once"

micro_100="$("$root/run-kernel.sh" --dry-run ebmi run=100 pts_bpf)"
assert_once "$micro_100" "$root/prepare-board.sh"
grep -Fxq '  export RUNS=100' <<<"$micro_100"
grep -Fq 'export TRAFFIC_SECONDS=30' <<<"$micro_100"
! grep -Fq 'export PTS_RUNS=100' <<<"$micro_100"
assert_order "$micro_100" \
  "$root/ebpf-micro/run.sh xdp-filter" \
  "$root/ebpf-micro/run.sh xdp-forward" \
  "$root/ebpf-micro/run.sh sockfilter" \
  "$root/ebpf-micro/run.sh vfs"
if "$root/run-kernel.sh" --dry-run run=100 fio org >/dev/null 2>&1; then
  printf 'run=100 was accepted for fio\n' >&2
  exit 1
fi

micro_5s="$(TRAFFIC_SECONDS=10 "$root/run-kernel.sh" --dry-run seconds=5 ebmi run=1000 pts_bpf)"
grep -Fxq '  export RUNS=1000' <<<"$micro_5s"
grep -Fxq '  export TRAFFIC_SECONDS=5' <<<"$micro_5s"
! grep -Fq 'export PTS_RUNS=' <<<"$micro_5s"
if "$root/run-kernel.sh" --dry-run run=1000 fio org >/dev/null 2>&1; then
  printf 'run=1000 was accepted for fio\n' >&2
  exit 1
fi
for args in 'ebmi seconds=0' 'ebmi seconds=1.5' 'fio seconds=5' 'ebmi seconds=5 seconds=10'; do
  read -r -a options <<<"$args"
  if "$root/run-kernel.sh" --dry-run org "${options[@]}" >/dev/null 2>&1; then
    printf 'accepted invalid duration options: %s\n' "$args" >&2
    exit 1
  fi
done

macro_once="$("$root/run-kernel.sh" --dry-run run=1 pts_bpf ebma)"
assert_once "$macro_once" "$root/prepare-board.sh"
grep -Fq '[커널 벤치 4/4] 시작: eBPF Macro: sockfilter' <<<"$macro_once"
assert_order "$macro_once" \
  "$root/ebpf-macro/run.sh xdp-filter" \
  "$root/ebpf-macro/run.sh xdp-forward" \
  "$root/ebpf-macro/run.sh sockfilter"
grep -Fq 'PTS_NGINX_CONNECTIONS=100\ 200\ 500\ 1000' <<<"$macro_once"
! grep -Fq "$root/ebpf-micro/run.sh" <<<"$macro_once"

primitive_only="$("$root/run-kernel.sh" --dry-run prim pts)"
assert_once "$primitive_only" "$root/prepare-board.sh"
assert_once "$primitive_only" "$root/pts-primitive/run.sh 1000"
grep -Fq '[커널 벤치 2/2] 시작: PTS Primitive: 1000회' \
  <<<"$primitive_only"
! grep -Fq "$root/lmbench/run.sh" <<<"$primitive_only"
! grep -Fq "$root/spec2017/run.sh" <<<"$primitive_only"
! grep -Fq "$root/module/run.sh" <<<"$primitive_only"
! grep -Fq "$root/ebpf-micro/run.sh" <<<"$primitive_only"
! grep -Fq "$root/ebpf-macro/run.sh" <<<"$primitive_only"

org_once="$("$root/run-kernel.sh" --dry-run run=1 --skip-spec org)"
grep -Fq 'env RUNS=3' <<<"$org_once"

org_without_macb="$("$root/run-kernel.sh" --dry-run --skip-macb org)"
grep -Fq '[커널 벤치 12/12]' <<<"$org_without_macb"
! grep -Fq "$root/module/macb/run-server.sh" <<<"$org_without_macb"
! grep -Fq "$root/module/macb/import-client.sh" <<<"$org_without_macb"

org_without_spec_or_macb="$(
  "$root/run-kernel.sh" --dry-run --skip-spec --skip-macb org
)"
grep -Fq '[커널 벤치 11/11]' <<<"$org_without_spec_or_macb"
grep -Fq "$root/lmbench/run.sh" <<<"$org_without_spec_or_macb"
! grep -Fq "$root/spec2017/run.sh" <<<"$org_without_spec_or_macb"
! grep -Fq "$root/module/macb/run-server.sh" <<<"$org_without_spec_or_macb"

pts_without_spec="$("$root/run-kernel.sh" --dry-run --skip-spec pts)"
grep -Fq '[커널 벤치 3/3]' <<<"$pts_without_spec"
assert_order "$pts_without_spec" \
  "$root/prepare-board.sh" \
  "$root/lmbench/run.sh" \
  "$root/pts-primitive/run.sh 1000"
! grep -Fq "$root/spec2017/run.sh" <<<"$pts_without_spec"

org_only_macb="$("$root/run-kernel.sh" --dry-run --only-macb org)"
assert_once "$org_only_macb" "$root/prepare-board.sh"
grep -Fq '[커널 벤치 2/2]' <<<"$org_only_macb"
grep -Fq "$root/module/macb/run-server.sh" <<<"$org_only_macb"
grep -Fq 'In the external client copy of bench_memclient, run ./run.sh BOARD_IP' <<<"$org_only_macb"
! grep -Fq "$root/module/macb/import-client.sh" <<<"$org_only_macb"
! grep -Fq "$root/module/run.sh" <<<"$org_only_macb"
! grep -Fq "$root/ebpf-micro/run.sh" <<<"$org_only_macb"

org_only_spec="$("$root/run-kernel.sh" --dry-run --only-spec org)"
assert_once "$org_only_spec" "$root/prepare-board.sh"
grep -Fq '[커널 벤치 2/2] 시작: SPEC CPU2017: integer 19종 mixed (631 제외)' \
  <<<"$org_only_spec"
grep -Fq "$root/spec2017/run.sh mixed --exclude-631" <<<"$org_only_spec"
! grep -Fq "$root/lmbench/run.sh" <<<"$org_only_spec"
! grep -Fq "$root/ebpf-micro/run.sh" <<<"$org_only_spec"
! grep -Fq "$root/module/run.sh" <<<"$org_only_spec"

pts_only_spec_test="$(
  "$root/run-kernel.sh" --dry-run --only-spec --spec-size test pts
)"
grep -Fq '[커널 벤치 2/2] 시작: SPEC CPU2017: integer 19종 test (631 제외)' \
  <<<"$pts_only_spec_test"
grep -Fq "$root/spec2017/run.sh test --exclude-631" <<<"$pts_only_spec_test"

python3 - "$root/run-kernel.sh" <<'PY'
from pathlib import Path
import re
import sys

text = Path(sys.argv[1]).read_text()
outer = re.search(
    r'if \[ "\$dry_run" -eq 0 \]; then(?P<body>.*?)\nfi\n\ncurrent_step=',
    text,
    flags=re.DOTALL,
)
if outer is None:
    raise SystemExit("non-dry-run precheck block was not found")
body = outer.group("body")
guarded = re.search(
    r'if \{ \[ -z "\$bench_selector" \] &&\s*'
    r'\[ "\$only_macb" -eq 0 \] && '
    r'\[ "\$only_spec" -eq 0 \]; \} \|\|\s*'
    r'\[ "\$bench_selector" = ebmi \]; then\s*'
    r'case "\$selected_variant" in.*?'
    r'require_kernel_config_y /proc/config\.gz.*?'
    r'esac\s*fi',
    body,
    flags=re.DOTALL,
)
if guarded is None:
    raise SystemExit(
        "VFS tracing config gate is not guarded from only-mode runs"
    )
if "require_kernel_config_y" in body[:guarded.start()]:
    raise SystemExit("an unguarded tracing config gate precedes only-mode runs")
PY

if "$root/run-kernel.sh" --dry-run --only-macb pts >/dev/null 2>&1; then
  printf 'pts accepted --only-macb\n' >&2
  exit 1
fi
if "$root/run-kernel.sh" --dry-run --skip-macb --only-macb org \
    >/dev/null 2>&1; then
  printf 'conflicting MACB options were accepted\n' >&2
  exit 1
fi
if "$root/run-kernel.sh" --dry-run --only-spec pts_mod >/dev/null 2>&1; then
  printf 'pts_mod accepted --only-spec\n' >&2
  exit 1
fi
if "$root/run-kernel.sh" --dry-run --skip-spec --only-spec org \
    >/dev/null 2>&1; then
  printf 'conflicting SPEC options were accepted\n' >&2
  exit 1
fi
if "$root/run-kernel.sh" --dry-run --only-spec --only-macb org \
    >/dev/null 2>&1; then
  printf 'conflicting only options were accepted\n' >&2
  exit 1
fi
if "$root/run-kernel.sh" --dry-run --spec-size huge org \
    >/dev/null 2>&1; then
  printf 'invalid SPEC size was accepted\n' >&2
  exit 1
fi
if "$root/run-kernel.sh" --dry-run run=2 fio org >/dev/null 2>&1; then
  printf 'invalid run count was accepted\n' >&2
  exit 1
fi
if "$root/run-kernel.sh" --dry-run mem org >/dev/null 2>&1; then
  printf 'removed mem selector was accepted\n' >&2
  exit 1
fi
if "$root/run-kernel.sh" --dry-run fio pts_bpf >/dev/null 2>&1; then
  printf 'pts_bpf accepted fio selector\n' >&2
  exit 1
fi
if "$root/run-kernel.sh" --dry-run ebmi pts_mod >/dev/null 2>&1; then
  printf 'pts_mod accepted ebmi selector\n' >&2
  exit 1
fi
if "$root/run-kernel.sh" --dry-run prim org >/dev/null 2>&1; then
  printf 'org accepted prim selector\n' >&2
  exit 1
fi
if "$root/run-kernel.sh" --dry-run fio --skip-spec org >/dev/null 2>&1; then
  printf 'selector accepted skip/only option\n' >&2
  exit 1
fi
if "$root/run-kernel.sh" --dry-run run=1 --only-macb org \
    >/dev/null 2>&1; then
  printf 'run override was accepted for MACB-only mode\n' >&2
  exit 1
fi

printf 'run-kernel-dry-run=OK\n'
