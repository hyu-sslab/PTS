#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Summarize ARM64 PT-list add/free samples and compare matching occupancies."""

import argparse
import csv
import statistics
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Sample:
    attempt: int
    result: str
    index: int
    used_before: int
    capacity: int
    raw_cycles: int
    cycles: int


def load_samples(path, metric="pt_list_add"):
    with path.open(newline="") as source:
        header = source.readline().strip()
        if not header.startswith("# "):
            raise ValueError(f"{path}: missing metadata")
        meta = dict(field.split("=", 1) for field in header[2:].split())
        if meta.get("metric", "pt_list_add") != metric:
            raise ValueError(f"{path}: expected {metric} samples")
        if (meta["timer"], meta["unit"]) != ("PMCCNTR_EL0", "cpu_cycles"):
            raise ValueError(f"{path}: unexpected timer or unit")
        if meta["allocator"] not in ("linear", "freelist"):
            raise ValueError(f"{path}: unknown allocator")
        baseline = int(meta["baseline"])
        requested = int(meta["requested"])
        block_size = int(meta["block_size"])
        if baseline < 0 or not 1 <= block_size <= 78000:
            raise ValueError(f"{path}: invalid baseline or block size")
        rows = csv.DictReader(source)
        if rows.fieldnames != list(Sample.__dataclass_fields__):
            raise ValueError(f"{path}: invalid column header")
        samples = []
        indices = set()
        for attempt, row in enumerate(rows, start=1):
            result = row.pop("result")
            sample = Sample(result=result, **{name: int(value) for name, value in row.items()})
            if (sample.attempt != attempt or sample.capacity <= 0 or
                    not 0 <= sample.used_before <= sample.capacity or
                    sample.raw_cycles < 0 or
                    sample.cycles != max(sample.raw_cycles - baseline, 0)):
                raise ValueError(f"{path}: inconsistent sample at attempt {attempt}")
            if samples and (samples[-1].result == "enospc" or
                            sample.capacity != samples[-1].capacity):
                raise ValueError(f"{path}: samples after ENOSPC or pool capacity changed")
            if metric == "pt_list_free":
                if sample.used_before == 0:
                    raise ValueError(f"{path}: deletion from an empty pool at attempt {attempt}")
                expected = "success"
            else:
                free = sample.capacity - sample.used_before
                expected = "success" if free > 1 else "filled" if free else "enospc"
            if result != expected or (sample.index < 0) != (result == "enospc"):
                raise ValueError(f"{path}: result disagrees with capacity at attempt {attempt}")
            if sample.index in indices:
                raise ValueError(f"{path}: duplicate index at attempt {attempt}")
            indices.add(sample.index)
            samples.append(sample)
        if not 1 <= requested <= 78000 or len(samples) > requested:
            raise ValueError(f"{path}: incomplete sample data")
        if metric == "pt_list_free":
            if len(samples) != int(meta["completed"]):
                raise ValueError(f"{path}: incomplete deletion sample data")
        elif not samples or (len(samples) < requested and samples[-1].result != "enospc"):
            raise ValueError(f"{path}: incomplete sample data")
        return meta, samples


def groups(samples, block_size):
    successes = [sample for sample in samples if sample.result != "enospc"]
    for start in range(0, len(successes), block_size):
        yield f"block-{1 + start // block_size}", successes[start:start + block_size]
    if successes:
        yield "first-1000", successes[:1000]
        yield "last-1000", successes[-1000:]
    for result in ("filled", "enospc"):
        rows = [sample for sample in samples if sample.result == result]
        if rows:
            yield result, rows


def write_summary(path, runs):
    with path.open("w", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(("allocator", "group", "first_attempt", "last_attempt",
                         "min_used_before", "max_used_before", "capacity", "samples",
                         "mean_cycles", "sample_stdev_cycles", "median_cycles",
                         "min_cycles", "max_cycles", "p95_cycles", "p99_cycles"))
        for meta, samples in runs:
            for name, rows in groups(samples, int(meta["block_size"])):
                used = [row.used_before for row in rows]
                cycles = sorted(row.cycles for row in rows)
                last = len(cycles) - 1
                writer.writerow((meta["allocator"], name, rows[0].attempt, rows[-1].attempt,
                                 min(used), max(used), rows[0].capacity, len(rows),
                                 statistics.mean(cycles),
                                 statistics.stdev(cycles) if len(cycles) > 1 else "",
                                 statistics.median(cycles), cycles[0], cycles[-1],
                                 cycles[95 * last // 100], cycles[99 * last // 100]))


def write_comparison(path, linear, freelist):
    linear_meta, linear_samples = linear
    freelist_meta, freelist_samples = freelist
    for key in ("timer", "unit", "cpu", "block_size", "requested"):
        if linear_meta[key] != freelist_meta[key]:
            raise ValueError(f"runs use different {key}")
    if (linear_samples and freelist_samples and
            linear_samples[0].capacity != freelist_samples[0].capacity):
        raise ValueError("runs use different pool capacities")

    by_occupancy = []
    for samples in (linear_samples, freelist_samples):
        occupancy = defaultdict(list)
        for sample in samples:
            if sample.result != "enospc":
                occupancy[sample.used_before].append(sample.cycles)
        by_occupancy.append(occupancy)
    left, right = by_occupancy
    occupancies = sorted(left.keys() & right.keys(),
                         reverse=linear_meta.get("metric") == "pt_list_free")
    paired = [(used, a, b) for used in occupancies
              for a, b in zip(left[used], right[used])]
    if not paired and linear_samples and freelist_samples:
        raise ValueError("runs have no matching successful pre-operation occupancies")

    size = int(linear_meta["block_size"])
    with path.open("w", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(("group", "min_used_before", "max_used_before", "capacity",
                         "paired_samples", "linear_mean_cycles", "freelist_mean_cycles",
                         "linear_over_freelist"))
        if not paired:
            # A sweep that starts full has no successful registrations to delete.
            return
        capacity = linear_samples[0].capacity

        def write_row(group, rows):
            used, a, b = zip(*rows)
            linear_mean = statistics.mean(a)
            freelist_mean = statistics.mean(b)
            writer.writerow((group, min(used), max(used), capacity, len(rows), linear_mean,
                             freelist_mean, linear_mean / freelist_mean if freelist_mean else ""))

        for start in range(0, len(paired), size):
            write_row(f"block-{1 + start // size}", paired[start:start + size])
        write_row("first-1000", paired[:1000])
        write_row("last-1000", paired[-1000:])
        write_row("all", paired)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples", type=Path, nargs="*", help="raw add CSV files")
    parser.add_argument("--free-samples", type=Path, nargs="+", default=[],
                        help="raw deletion CSV files")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    if not args.samples and not args.free_samples:
        parser.error("supply add CSV files or --free-samples")
    try:
        captures = {}
        for operation, paths in (("add", args.samples), ("free", args.free_samples)):
            if not paths:
                continue
            runs = {}
            for path in paths:
                meta, samples = load_samples(path, f"pt_list_{operation}")
                if meta["allocator"] in runs:
                    raise ValueError(f"{path}: duplicate {operation} capture for {meta['allocator']}")
                runs[meta["allocator"]] = meta, samples
            captures[operation] = runs
        args.output_dir.mkdir(parents=True, exist_ok=True)
        for operation, runs in captures.items():
            write_summary(args.output_dir / f"ptbr-{operation}-summary.csv", runs.values())
            if "linear" in runs and "freelist" in runs:
                write_comparison(args.output_dir / f"ptbr-{operation}-comparison.csv",
                                 runs["linear"], runs["freelist"])
    except (KeyError, OSError, TypeError, ValueError, csv.Error) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
