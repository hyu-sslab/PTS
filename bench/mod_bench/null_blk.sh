#!/usr/bin/env bash
# Original x86 null_blk Fio workload with inline request completion.
set -euo pipefail
if [[ ${1:-} = --help || ${1:-} = -h ]]; then
  printf 'Usage: %s\n' "$0"
  exit 0
fi
[[ $# = 0 ]] || { printf 'Usage: %s\n' "$0" >&2; exit 2; }
[[ $(uname -m) = x86_64 ]] || { echo 'This workload requires x86-64.' >&2; exit 1; }
if (( EUID != 0 )); then
  exec sudo bash "$0"
fi
command -v fio >/dev/null || { echo 'Install Fio with libaio support.' >&2; exit 1; }
[[ ! -e /sys/module/null_blk && ! -e /dev/nullb0 ]] ||
  { echo 'Unload the existing null_blk instance before running this workload.' >&2; exit 1; }
modprobe --first-time null_blk nr_devices=1 queue_mode=2 irqmode=0 \
  submit_queues=1 hw_queue_depth=64 bs=4096 gb=4
trap 'modprobe -r null_blk' EXIT
[[ -b /dev/nullb0 ]] || { echo '/dev/nullb0 was not created.' >&2; exit 1; }

for rw in randread randwrite; do
  name=rr
  if [[ "$rw" = randwrite ]]; then
    name=rw
  fi
  for block_size in 4k 16k 64k 256k 1m; do
    fio --name="${name}_$block_size" --filename=/dev/nullb0 --direct=1 \
      --ioengine=libaio --rw="$rw" --bs="$block_size" --iodepth=1 \
      --numjobs=1 --time_based=1 --runtime=30 --group_reporting=1
  done
done
