#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib/common.sh"

usage() {
  cat <<'EOF'
Usage: sudo ./run-kernel.sh [--dry-run] [--skip-spec|--only-spec] [--spec-size test|train|ref|mixed] [--skip-macb|--only-macb] [run=1|run=3|run=100|run=1000] [seconds=N] [fio|veth|ebmi|ebma|prim] [org|pts|pts_mod|pts_bpf]

현재 부팅한 kernel에 해당하는 논문 매트릭스 벤치를 순서대로 실행한다.
variant를 생략하면 uname -r의 org/pts/pts_mod/pts_bpf suffix를 사용한다.

  --dry-run    실행하지 않고 순서와 명령만 출력
  --skip-spec  오래 걸리는 SPEC CPU2017 단계만 건너뜀
  --only-spec  org/pts에서 준비와 SPEC CPU2017만 실행
  --spec-size  SPEC workload size 선택(기본: mixed)
  --skip-macb  외부 client가 필요한 MACB 단계만 건너뜀
  --only-macb  org/pts_mod에서 준비와 MACB 단계만 실행
  run=1        fio/veth/eBPF micro/eBPF macro를 1회만 측정(기본: 3회)
  run=100, run=1000   ebmi에서 조건별 workload 평균과 표본 표준편차 출력
  seconds=N    ebmi에서 네트워크 workload 1회 시간(초, 기본: 30)
  fio          dm-zero + null_blk fio만 실행(org/pts_mod)
  veth         local veth memcached만 실행(org/pts_mod)
  ebmi         eBPF micro 4개 조건만 실행(org/pts_bpf)
  ebma         eBPF macro 3개 조건만 실행(org/pts_bpf)
  prim         PTS Primitive 1000회만 실행(pts)
EOF
}

dry_run=0
skip_spec=0
only_spec=0
spec_size=mixed
skip_macb=0
only_macb=0
requested_variant=""
run_override=""
traffic_override=""
bench_selector=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run)
      dry_run=1
      ;;
    --skip-spec)
      skip_spec=1
      ;;
    --only-spec)
      only_spec=1
      ;;
    --spec-size)
      [ "$#" -ge 2 ] || die "--spec-size에 test, train, ref, mixed 중 하나가 필요합니다."
      spec_size="$2"
      case "$spec_size" in
        test|train|ref|mixed) ;;
        *) die "--spec-size는 test, train, ref, mixed 중 하나여야 합니다: $spec_size" ;;
      esac
      shift
      ;;
    --skip-macb)
      skip_macb=1
      ;;
    --only-macb)
      only_macb=1
      ;;
    run=1|run=3|run=100|run=1000)
      [ -z "$run_override" ] || die "run= option은 하나만 지정하세요."
      run_override="${1#run=}"
      ;;
    run=*)
      die "run= option은 run=1, run=3, run=100, run=1000 중 하나여야 합니다: $1"
      ;;
    seconds=*)
      [ -z "$traffic_override" ] || die "seconds= option은 하나만 지정하세요."
      traffic_override="${1#seconds=}"
      require_micro_traffic_seconds "$traffic_override"
      ;;
    fio|veth|ebmi|ebma|prim)
      [ -z "$bench_selector" ] ||
        die "개별 benchmark는 하나만 지정하세요."
      bench_selector="$1"
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    org|pts|pts_mod|pts_bpf)
      [ -z "$requested_variant" ] ||
        die "kernel variant는 하나만 지정하세요."
      requested_variant="$1"
      ;;
    *)
      usage >&2
      die "알 수 없는 인자: $1"
      ;;
  esac
  shift
done

[ "$skip_macb" -eq 0 ] || [ "$only_macb" -eq 0 ] ||
  die "--skip-macb와 --only-macb를 함께 사용할 수 없습니다."
[ "$skip_spec" -eq 0 ] || [ "$only_spec" -eq 0 ] ||
  die "--skip-spec과 --only-spec을 함께 사용할 수 없습니다."
if [ "$only_spec" -eq 1 ]; then
  [ "$skip_macb" -eq 0 ] && [ "$only_macb" -eq 0 ] ||
    die "--only-spec은 MACB 선택 option과 함께 사용할 수 없습니다."
fi
if [ -n "$bench_selector" ]; then
  [ "$skip_spec" -eq 0 ] && [ "$only_spec" -eq 0 ] &&
    [ "$skip_macb" -eq 0 ] && [ "$only_macb" -eq 0 ] ||
    die "fio/veth/ebmi/ebma/prim selector는 skip/only option과 함께 사용할 수 없습니다."
fi
if [ -n "$run_override" ] &&
   { [ "$only_spec" -eq 1 ] || [ "$only_macb" -eq 1 ]; }; then
  die "run= option은 --only-spec/--only-macb에 적용되지 않습니다."
fi

micro_stats=0
case "$run_override" in
  100|1000)
    [ "$bench_selector" = ebmi ] ||
      die "run=$run_override 옵션은 ebmi selector와 함께 사용하세요."
    micro_stats=1
    ;;
esac
[ -z "$traffic_override" ] || [ "$bench_selector" = ebmi ] ||
  die "seconds= option은 ebmi selector와 함께 사용하세요."
if [ "$bench_selector" = ebmi ]; then
  export TRAFFIC_SECONDS="${traffic_override:-$TRAFFIC_SECONDS}"
  require_micro_traffic_seconds "$TRAFFIC_SECONDS"
fi

if [ -n "$run_override" ]; then
  export RUNS="$run_override"
  if [ "$micro_stats" -eq 0 ]; then
    export PTS_RUNS="$run_override"
  fi
fi

if [ -n "$requested_variant" ]; then
  selected_variant="$requested_variant"
  KERNEL_VARIANT="$selected_variant"
  export KERNEL_VARIANT
  if [ "$dry_run" -eq 0 ]; then
    # uname suffix가 있는 kernel에서 잘못 지정한 variant만 여기서 잡는다.
    selected_variant="$(variant)"
  fi
else
  selected_variant="$(variant)"
  KERNEL_VARIANT="$selected_variant"
  export KERNEL_VARIANT
fi

case "$selected_variant" in
  org) total_steps=13 ;;
  pts) total_steps=4 ;;
  pts_mod) total_steps=4 ;;
  pts_bpf) total_steps=8 ;;
  *) die "지원하지 않는 kernel variant: $selected_variant" ;;
esac
if [ -n "$bench_selector" ]; then
  case "$bench_selector:$selected_variant" in
    fio:org|fio:pts_mod|veth:org|veth:pts_mod)
      total_steps=2
      ;;
    ebmi:org|ebmi:pts_bpf)
      total_steps=5
      ;;
    ebma:org|ebma:pts_bpf)
      total_steps=4
      ;;
    prim:pts)
      total_steps=2
      ;;
    fio:*|veth:*)
      die "$bench_selector selector는 org 또는 pts_mod kernel에서만 사용합니다."
      ;;
    ebmi:*|ebma:*)
      die "$bench_selector selector는 org 또는 pts_bpf kernel에서만 사용합니다."
      ;;
    prim:*)
      die "prim selector는 pts kernel에서만 사용합니다."
      ;;
  esac
elif [ "$only_spec" -eq 1 ]; then
  case "$selected_variant" in
    org|pts) total_steps=2 ;;
    *) die "--only-spec은 org 또는 pts에서만 사용합니다." ;;
  esac
elif [ "$only_macb" -eq 1 ]; then
  case "$selected_variant" in
    org|pts_mod) total_steps=2 ;;
    *) die "--only-macb는 org 또는 pts_mod에서만 사용합니다." ;;
  esac
elif [ "$skip_macb" -eq 1 ]; then
  case "$selected_variant" in
    org|pts_mod) total_steps=$((total_steps - 1)) ;;
  esac
fi
if [ "$only_macb" -eq 0 ] && [ "$only_spec" -eq 0 ] && [ "$skip_spec" -eq 1 ]; then
  case "$selected_variant" in
    org|pts) total_steps=$((total_steps - 1)) ;;
  esac
fi

if [ "$dry_run" -eq 0 ]; then
  need_root
  need tee
  # VFS micro를 포함한 실행에서만 tracing config를 확인한다.
  if { [ -z "$bench_selector" ] &&
       [ "$only_macb" -eq 0 ] && [ "$only_spec" -eq 0 ]; } ||
     [ "$bench_selector" = ebmi ]; then
    case "$selected_variant" in
      org|pts_bpf)
        require_kernel_config_y /proc/config.gz \
          CONFIG_KPROBES CONFIG_KRETPROBES CONFIG_PERF_EVENTS \
          CONFIG_FTRACE CONFIG_KPROBE_EVENTS CONFIG_BPF_EVENTS CONFIG_IKHEADERS
        ;;
    esac
  fi
  if [ -z "$bench_selector" ] && [ "$only_spec" -eq 0 ] &&
     [ "$skip_macb" -eq 0 ] && [ "$MACB_WAIT_MODE" = interactive ]; then
    case "$selected_variant" in
      org|pts_mod)
        [ -t 0 ] ||
          die "통합 MACB interactive 실행에는 terminal이 필요합니다. terminal에서 실행하거나 MACB_WAIT_MODE=timeout을 사용하세요."
        ;;
    esac
  fi
fi

run_summary=""
if [ "$dry_run" -eq 0 ]; then
  summary_dir="$BENCH_ROOT/results/summary"
  summary_stamp="$(date +%Y%m%d%H%M)"
  summary_base="$summary_dir/$selected_variant-$summary_stamp"
  run_summary="$summary_base.log"
  summary_index=2
  mkdir -p "$summary_dir"
  while [ -e "$run_summary" ]; do
    run_summary="$summary_base-$summary_index.log"
    summary_index=$((summary_index + 1))
  done
  exec > >(tee "$run_summary") 2>&1
  printf '[bench] 실행 요약 파일: %s\n' "$run_summary"
fi

current_step=0

print_command() {
  printf '  '
  printf '%q ' "$@"
  printf '\n'
}

begin_step() {
  current_step=$((current_step + 1))
  printf '\n[커널 벤치 %s/%s] 시작: %s\n' \
    "$current_step" "$total_steps" "$1"
}

run_step() {
  local description="$1" status
  shift
  begin_step "$description"
  if [ "$dry_run" -eq 1 ]; then
    print_command "$@"
    return
  fi
  if "$@"; then
    :
  else
    status=$?
    printf 'ERROR: 단계 실패(status=%s): %s\n' "$status" "$description" >&2
    printf '실패한 명령: ' >&2
    printf '%q ' "$@" >&2
    printf '\n' >&2
    exit "$status"
  fi
}

run_macb_step() {
  local status

  begin_step "MACB 외부 memcached"

  if [ "$dry_run" -eq 1 ]; then
    print_command env RUNS=3 "$BENCH_ROOT/module/macb/run-server.sh"
    printf '  # In the external client copy of bench_memclient, run ./run.sh BOARD_IP\n'
    printf '  # client latency 결과는 외부 PC 터미널과 로컬 results/에 저장\n'
    return
  fi

  # run=1은 local veth만 변경한다. 외부 client와 맞추는 MACB는 3회를 유지한다.
  if env RUNS=3 "$BENCH_ROOT/module/macb/run-server.sh"; then
    :
  else
    status=$?
    printf 'ERROR: MACB server 단계 실패(status=%s)\n' "$status" >&2
    exit "$status"
  fi
  printf '[bench] MACB latency results are in results/macb-client/ in the external client checkout.\n'
}

run_micro() {
  local condition
  for condition in xdp-filter xdp-forward sockfilter vfs; do
    run_step "eBPF Micro: $condition" \
      "$BENCH_ROOT/ebpf-micro/run.sh" "$condition"
  done
}

run_macro() {
  local condition
  for condition in xdp-filter xdp-forward sockfilter; do
    run_step "eBPF Macro: $condition" \
      env PTS_NGINX_CONNECTIONS="100 200 500 1000" \
      "$BENCH_ROOT/ebpf-macro/run.sh" "$condition"
  done
}

printf '[bench] kernel variant: %s\n' "$selected_variant"
if [ "$bench_selector" = ebmi ]; then
  printf '[bench] eBPF Micro 네트워크 workload 시간: %s초/회\n' "$TRAFFIC_SECONDS"
fi
if [ "$micro_stats" -eq 1 ]; then
  printf '[bench] eBPF Micro 조건별 workload 반복 횟수: %s\n' "$RUNS"
elif [ -n "$run_override" ]; then
  printf '[bench] fio/veth/eBPF 반복 횟수: %s\n' "$run_override"
fi
if [ "$dry_run" -eq 1 ]; then
  printf '[bench] dry-run: 실제 명령은 실행하지 않습니다.\n'
  printf '  export KERNEL_VARIANT=%q\n' "$selected_variant"
  if [ "$bench_selector" = ebmi ]; then
    printf '  export TRAFFIC_SECONDS=%q\n' "$TRAFFIC_SECONDS"
  fi
  if [ -n "$run_override" ]; then
    printf '  export RUNS=%q\n' "$RUNS"
    if [ "$micro_stats" -eq 0 ]; then
      printf '  export PTS_RUNS=%q\n' "$PTS_RUNS"
    fi
  fi
fi

# setfreq.sh 1200은 이 단계 안에서 정확히 한 번 호출된다.
run_step "보드 CPU ${CPU_FREQ_MHZ}MHz 설정" \
  "$BENCH_ROOT/prepare-board.sh"

if [ -n "$bench_selector" ]; then
  case "$bench_selector" in
    fio)
      run_step "Module fio: dm-zero + null_blk" \
        "$BENCH_ROOT/module/run.sh"
      ;;
    veth)
      run_step "Module memcached: veth" \
        "$BENCH_ROOT/module/run-memcached.sh"
      ;;
    ebmi)
      run_micro
      ;;
    ebma)
      run_macro
      ;;
    prim)
      run_step "PTS Primitive: 1000회" \
        "$BENCH_ROOT/pts-primitive/run.sh" 1000
      ;;
  esac
elif [ "$only_spec" -eq 1 ]; then
  run_step "SPEC CPU2017: integer 19종 $spec_size (631 제외)" \
    "$BENCH_ROOT/spec2017/run.sh" "$spec_size" --exclude-631
elif [ "$only_macb" -eq 1 ]; then
  run_macb_step
else
  case "$selected_variant" in
    org)
      run_step "Module fio: dm-zero + null_blk" \
        "$BENCH_ROOT/module/run.sh"
      run_step "Module memcached: veth" \
        "$BENCH_ROOT/module/run-memcached.sh"
      if [ "$skip_macb" -eq 0 ]; then
        run_macb_step
      fi
      run_micro
      run_macro
      run_step "LMBench" "$BENCH_ROOT/lmbench/run.sh"
      if [ "$skip_spec" -eq 0 ]; then
        run_step "SPEC CPU2017: integer 19종 $spec_size (631 제외)" \
          "$BENCH_ROOT/spec2017/run.sh" "$spec_size" --exclude-631
      fi
      ;;
    pts)
      run_step "LMBench" "$BENCH_ROOT/lmbench/run.sh"
      if [ "$skip_spec" -eq 0 ]; then
        run_step "SPEC CPU2017: integer 19종 $spec_size (631 제외)" \
          "$BENCH_ROOT/spec2017/run.sh" "$spec_size" --exclude-631
      fi
      run_step "PTS Primitive: 1000회" \
        "$BENCH_ROOT/pts-primitive/run.sh" 1000
      ;;
    pts_mod)
      run_step "Module fio: dm-zero + null_blk" \
        "$BENCH_ROOT/module/run.sh"
      run_step "Module memcached: veth" \
        "$BENCH_ROOT/module/run-memcached.sh"
      if [ "$skip_macb" -eq 0 ]; then
        run_macb_step
      fi
      ;;
    pts_bpf)
      run_micro
      run_macro
      ;;
  esac
fi

printf '\n[bench] %s kernel의 순차 실행이 끝났습니다.\n' "$selected_variant"
if [ "$skip_macb" -eq 1 ]; then
  printf '[bench] MACB는 건너뛰었습니다. 나중에 실행: sudo %s/run-kernel.sh --only-macb %s\n' \
    "$BENCH_ROOT" "$selected_variant"
fi
if [ "$skip_spec" -eq 1 ]; then
  printf '[bench] SPEC CPU2017은 건너뛰었습니다.\n'
fi
printf '[bench] 전체 표 진행 상황: %s/matrix-status.py\n' "$BENCH_ROOT"
