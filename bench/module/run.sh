#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/../lib/common.sh"
# shellcheck source=../lib/provenance.sh
source "$(dirname "$0")/../lib/provenance.sh"
need_root; need fio; need jq; need dmsetup; need modprobe
case "$(variant)" in
  org|pts_mod|ekc) ;;
  *) die "Module 벤치는 org, pts_mod 또는 ekc에서 실행합니다: $(variant)" ;;
esac
case "$RUNS" in
  1|3) ;;
  *) die "fio 반복 수는 RUNS=1 또는 3이어야 합니다: $RUNS" ;;
esac
[ "$FIO_RUNTIME" = 30 ] ||
  die "논문 fio runtime은 정확히 FIO_RUNTIME=30이어야 합니다: $FIO_RUNTIME"
[ "$FIO_BS" = "4k 16k 64k 256k 1m" ] ||
  die "논문 fio block size 불일치: $FIO_BS"
bs_count=0
for configured_bs in $FIO_BS; do
  [[ "$configured_bs" =~ ^[0-9]+([kKmMgG])?$ ]] ||
    die "잘못된 fio block size: $configured_bs"
  bs_count=$((bs_count + 1))
done
[ "$bs_count" -gt 0 ] || die "FIO_BS가 비어 있습니다."
require_kernel_variant_contract
require_local_module_file dm-zero
require_local_module_file null_blk
acquire_result_writer_lock
out="$(new_result_dir module fio)"
capture_metadata "$out"
append_executable_checksum "$out" fio "$(resolve_command_executable fio)"
capture_module_metadata "$out" dm-zero null_blk
dm_created=0
dm_loaded=0
null_loaded=0

cleanup() {
  [ "$dm_created" -eq 0 ] || dmsetup remove dmzero0 >/dev/null 2>&1 || true
  [ "$dm_loaded" -eq 0 ] || modprobe -r dm_zero >/dev/null 2>&1 || true
  [ "$null_loaded" -eq 0 ] || modprobe -r null_blk >/dev/null 2>&1 || true
}
trap cleanup EXIT

run_fio_set() {
  local dev="$1" label="$2" rw bs run job
  job="$out/$label.fio"
  : >"$job"
  for rw in randread randwrite; do
    for bs in $FIO_BS; do
      {
        printf '[%s_%s]\n' "$rw" "$bs"
        printf 'filename=%s\ndirect=1\nioengine=libaio\nrw=%s\nbs=%s\n' "$dev" "$rw" "$bs"
        printf 'iodepth=1\nnumjobs=1\ntime_based=1\nruntime=%s\ngroup_reporting=1\nstonewall=1\n\n' "$FIO_RUNTIME"
      } >>"$job"
    done
  done
  printf 'run,device,operation,block_size,bandwidth_kib_s,latency_ns\n' \
    >"$out/$label-summary.csv"
  for run in $(seq 1 "$RUNS"); do
    printf '%q ' fio "$job" --output-format=json \
      --eta=never --output="$out/$label-run$run.json" \
      >"$out/$label-run$run.command"
    printf '\n' >>"$out/$label-run$run.command"
    if ! fio "$job" --output-format=json --eta=never \
        --output="$out/$label-run$run.json" \
        >"$out/$label-run$run.stdout.log" \
        2>"$out/$label-run$run.stderr.log"; then
      die "$label run $run fio 실패: $out/$label-run$run.stderr.log"
    fi
    [ "$(jq '.jobs | length' "$out/$label-run$run.json")" -eq $((bs_count * 2)) ] ||
      die "$label run $run의 fio job 수가 예상과 다릅니다."
    jq -e '
      all(.jobs[];
        (.error // 0) == 0 and
        ((.jobname | startswith("randread_")) and (.read.io_bytes // 0) > 0 or
         (.jobname | startswith("randwrite_")) and (.write.io_bytes // 0) > 0)
      )
    ' "$out/$label-run$run.json" >/dev/null ||
      die "$label run $run에 실패하거나 I/O가 0인 fio job이 있습니다."
    jq -r --arg run "$run" --arg dev "$label" '
      .jobs[] |
      (.jobname | split("_")) as $parts |
      (if .jobname | startswith("randread_")
       then .read else .write end) as $stats |
      [
        $run, $dev, $parts[0], $parts[1],
        ($stats.bw // 0), ($stats.lat_ns.mean // 0)
      ] | @csv
    ' "$out/$label-run$run.json" >>"$out/$label-summary.csv"
  done
}

write_fio_summary_text() {
  {
    printf 'FIO latency (mean of %s runs; lower is better)\n' "$RUNS"
    printf '%-10s %-10s %-6s %14s\n' \
      device operation block latency_ns
    for summary in "$out/dm-zero-summary.csv" "$out/null_blk-summary.csv"; do
      awk -F, -v runs="$RUNS" '
        NR == 1 { next }
        {
          for (i = 1; i <= NF; i++) gsub(/^"|"$/, "", $i)
          key = $2 SUBSEP $3 SUBSEP $4
          bandwidth[key] += $5
          latency[key] += $6
          count[key]++
          if ($1 == runs) {
            printf "%-10s %-10s %-6s %14.3f\n",
              $2, $3, $4,
              latency[key] / count[key]
          }
        }
      ' "$summary"
    done
  } >"$out/summary.txt"
}

[ ! -e /sys/module/dm_zero ] || die "dm_zero가 이미 로드되어 있습니다. 먼저 사용 여부를 확인하고 unload하세요."
[ ! -e /sys/module/null_blk ] || die "null_blk가 이미 로드되어 있습니다. 먼저 사용 여부를 확인하고 unload하세요."
[ ! -e /dev/nullb0 ] || die "기존 /dev/nullb0를 덮어쓰지 않습니다."
dmsetup info dmzero0 >/dev/null 2>&1 && die "기존 dmzero0 mapping을 덮어쓰지 않습니다." || true
modprobe dm-zero
dm_loaded=1
printf '0 8388608 zero\n' | dmsetup create dmzero0
dm_created=1
[ -b /dev/mapper/dmzero0 ] || die "/dev/mapper/dmzero0 생성 확인 실패"
run_fio_set /dev/mapper/dmzero0 dm-zero
dmsetup remove dmzero0
dm_created=0
modprobe -r dm_zero
dm_loaded=0

modprobe null_blk nr_devices=1 queue_mode=2 irqmode=1 submit_queues=1 hw_queue_depth=64 bs=4096 gb=4
null_loaded=1
[ -b /dev/nullb0 ] || die "/dev/nullb0 생성 확인 실패"
run_fio_set /dev/nullb0 null_blk
modprobe -r null_blk
null_loaded=0
write_fio_summary_text
mark_result_complete "$out"
printf '\n'
cat "$out/summary.txt"
note "완료: $out"
