#!/usr/bin/env python3
"""Capture or summarize x86 PT-list operations by measured slot occupancy."""

import argparse
import csv
import errno
import os
from pathlib import Path
import statistics
import sys


MAX_SAMPLES = 78000
MAX_BLOCKS = 1000
GENERATION_MODULUS = 1 << 64
FIELDS = ("operation", "used_min", "used_max", "count", "mean", "median",
          "stddev_sample", "minimum", "maximum")
TRACE_FIELDS = ["operation", "sequence", "used_before", "index",
                "status", "raw_cycles", "cycles"]


def metadata(raw):
    result = {}
    for line in raw.splitlines():
        if line.startswith("#"):
            for token in line[1:].split():
                name, equal, value = token.partition("=")
                if equal:
                    result[name] = value
    return result


def summarize(raw, bucket):
    reader = csv.DictReader(line for line in raw.splitlines()
                            if line.strip() and not line.startswith("#"))
    if reader.fieldnames != TRACE_FIELDS:
        raise ValueError("unexpected x86 PT-list trace CSV header")

    groups = {}
    for row in reader:
        operation, status = row["operation"], row["status"]
        if operation not in ("add", "delete") or status not in ("ok", "ENOSPC"):
            raise ValueError("invalid PT-list operation or status")
        if status == "ENOSPC":
            if operation != "add":
                raise ValueError("only a PT-list add can report ENOSPC")
            continue
        used, cycles = int(row["used_before"]), int(row["cycles"])
        if used < 0 or cycles < 0:
            raise ValueError("negative PT-list occupancy or duration")
        key = operation, used // bucket * bucket
        groups.setdefault(key, []).append(cycles)

    for (operation, low), cycles in sorted(groups.items()):
        yield (operation, low, low + bucket - 1, len(cycles),
               statistics.mean(cycles), statistics.median(cycles),
               statistics.stdev(cycles) if len(cycles) > 1 else "",
               min(cycles), max(cycles))


def read_generation(path):
    try:
        raw = path.read_text()
    except OSError as error:
        if error.errno != errno.ENODATA:
            raise
        return 0
    return int(metadata(raw)["result_generation"])


def capture(root, cpu, samples, bucket):
    stats = root / "pts_overhead_blocks_csv"
    if not (root / "pts_ptbr_samples").exists():
        raise ValueError("the booted x86 PTS kernel lacks occupancy measurements")

    affinity = os.sched_getaffinity(0)
    if cpu is None:
        cpu = min(affinity)
    if cpu not in affinity:
        raise ValueError("selected CPU is outside the caller's affinity mask")
    block_size = max(bucket, (samples + MAX_BLOCKS - 1) // MAX_BLOCKS)
    try:
        os.sched_setaffinity(0, {cpu})
        previous = read_generation(stats)
        (root / "pts_overhead_blocks").write_text(f"{samples} {block_size} 1\n")
        raw = (root / "pts_ptbr_samples").read_text()
        blocks = stats.read_text()
    finally:
        os.sched_setaffinity(0, affinity)

    expected = str((previous + 1) % GENERATION_MODULUS or 1)
    trace_meta, blocks_meta = metadata(raw), metadata(blocks)
    if (trace_meta.get("result_generation") != expected or
            blocks_meta.get("result_generation") != expected or
            trace_meta.get("cpu") != str(cpu) or
            blocks_meta.get("samples") != str(samples)):
        raise ValueError("PT-list measurement was replaced during capture")
    return raw, blocks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--input", type=Path, help="existing x86 trace CSV")
    parser.add_argument("--cpu", type=int, help="CPU for live measurement")
    parser.add_argument("--samples", type=int, default=MAX_SAMPLES)
    parser.add_argument("--bucket", type=int, default=1000)
    args = parser.parse_args()
    if not 1 <= args.samples <= MAX_SAMPLES or not 1 <= args.bucket <= MAX_SAMPLES:
        parser.error(f"samples and bucket must be between 1 and {MAX_SAMPLES}")

    try:
        if args.input:
            raw, blocks = args.input.read_text(), None
        else:
            if os.geteuid():
                parser.error("live capture requires root")
            raw, blocks = capture(Path("/sys/kernel/pts_test"),
                                  args.cpu, args.samples, args.bucket)
        rows = list(summarize(raw, args.bucket))
        args.output.mkdir(parents=True, exist_ok=False)
        (args.output / "ptbr-samples.csv").write_text(raw)
        if blocks is not None:
            (args.output / "blocks.csv").write_text(blocks)
        with (args.output / "occupancy.csv").open("w", newline="") as output:
            writer = csv.writer(output)
            writer.writerow(FIELDS)
            writer.writerows(rows)
    except (OSError, ValueError, KeyError, TypeError, csv.Error) as error:
        print(f"{parser.prog}: {error}", file=sys.stderr)
        return 1
    print(args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
