#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/lib/common.sh"

need_root
"$BENCH_ROOT/dependencies/local/setfreq.sh" "$CPU_FREQ_MHZ"
note "보드 CPU ${CPU_FREQ_MHZ}MHz 설정을 한 번 적용했습니다."
