#!/usr/bin/env bash
# Repeat the existing primitive benchmark without changing its CR3 timing path.
set -euo pipefail
if [[ ${1:-} == --help || ${1:-} == -h ]]; then
  printf 'Usage: %s\n' "$0"
  printf 'Environment: PTS_TEST_CPU, PTS_OUTPUT_ROOT, PTS_KERNEL_IMAGE\n'
  exit 0
fi
[[ $# == 0 ]] || { echo "Usage: $0" >&2; exit 2; }
root=$(cd "$(dirname "$0")/../../.." && pwd)
release=$(uname -r)
if [[ $(uname -m) != x86_64 || $release != *-pts || ! -w /sys/kernel/pts_test/pts_overhead_blocks ]]; then
  printf 'Requires sudo and a running x86 PTS kernel in pts mode; current: %s\n' "$release" >&2
  exit 2
fi
cd "$root"
pts_output_root="${PTS_OUTPUT_ROOT:-$root/bench/results-x86}"
mkdir -p -- "$pts_output_root"
out=$(mktemp -d "$pts_output_root/cr3-intel.XXXXXX")
printf 'Results: %s\n' "$out"
uname -a > "$out/kernel.txt"
cat /proc/cmdline > "$out/cmdline.txt"
lscpu > "$out/lscpu.txt"
sha256sum bench/setfreq.sh bench/pts-primitive/run.sh \
  linux-6.8/tools/pts/overhead-blocks.py \
  linux-6.8/arch/x86_pts/pts_overhead_blocks.c \
  "${PTS_KERNEL_IMAGE:-/boot/vmlinuz-$release}" > "$out/source-image.sha256"
bash bench/setfreq.sh 2200 > "$out/frequency-before.txt"
for run in 1 2 3 4 5; do
  bash bench/setfreq.sh 2200 --check > "$out/frequency-run-$run-before.txt"
  env PTS_TEST_CPU="${PTS_TEST_CPU:-0}" bash bench/pts-primitive/run.sh 10000 \
    --output-dir "$out/run-$run"
  bash bench/setfreq.sh 2200 --check > "$out/frequency-run-$run-after.txt"
done
python3 - "$out" <<'PY'
import csv
from pathlib import Path
import statistics
import sys

out = Path(sys.argv[1])
rows = []
for run in range(1, 6):
    path = out / f"run-{run}" / "blocks.csv"
    text = path.read_text()
    assert "status=complete" in text, path
    data = list(csv.DictReader(line for line in text.splitlines()
                              if not line.startswith("#")))
    cr3 = [row for row in data if row["metric"] == "cr3_switch"]
    assert len(cr3) == 1 and int(cr3[0]["count"]) == 10000, path
    rows.append({"run": run, **cr3[0]})
with (out / "cr3-summary.csv").open("w") as stream:
    writer = csv.DictWriter(stream, fieldnames=rows[0].keys())
    writer.writeheader()
    writer.writerows(rows)
for row in rows:
    print(f"Run {row['run']}: {row['average']} +/- "
          f"{row['sample_stdev_cycles']} cycles; median={row['median']}")
means = [int(row["average"]) for row in rows]
print(f"Mean of run means: {statistics.mean(means):.2f} cycles; "
      f"sample SD across run means: {statistics.stdev(means):.2f}")
print(f"Results: {out}")
PY
