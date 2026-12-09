#!/usr/bin/env python3
"""Capture or render ARM64/x86 PTS statistics in measurement-order blocks."""

import argparse
import csv
import datetime
import errno
import io
from pathlib import Path
import re
import sys
import tempfile
from dataclasses import dataclass
from typing import Optional


ARM_METRICS = (
    "ttbr_switch", "txsz_switch", "pts_call", "validated_pt_switch",
    "pt_list_add", "pt_list_free", "interrupt_prologue",
)
X86_METRICS = (
    "cr3_switch", "pts_call", "validated_pt_switch",
    "pt_list_add", "pt_list_free", "interrupt_prologue",
)
METRICS = ARM_METRICS[:2] + ("cr3_switch",) + ARM_METRICS[2:]
ARCH_METRICS = {"arm64": ARM_METRICS, "x86_64": X86_METRICS}
PTBR_METRICS = {"ttbr_switch", "cr3_switch", "validated_pt_switch", "pt_list_add", "pt_list_free"}
LABELS = (
    "TTBR switch", "TxSZ switch", "CR3 switch", "PTS call", "Validated PT switch",
    "PT list add", "PT list free", "Interrupt prologue",
)
HEADER = ["metric", "first", "last", "count", "min", "max", "median", "average"]
HEADER_WITH_STDEV = HEADER + ["sample_stdev_cycles"]
MAX_SAMPLES = 78000
MAX_BLOCKS = 1000
U64_MAX = (1 << 64) - 1


@dataclass
class Block:
    first: int
    last: int
    count: int
    minimum: int
    maximum: int
    median: int
    average: int
    sample_stdev_cycles: Optional[int] = None


@dataclass
class EnospcReport:
    last_success: int
    failed_attempt: int
    raw_cycles: int
    cycles: int


@dataclass
class Results:
    samples: int
    block_size: int
    baseline: int
    metrics: dict
    status: str = "complete"
    ptbr_completed: int = 0
    enospc: EnospcReport = None
    arch: str = "arm64"
    has_sample_stdev: bool = False


def unsigned(value, name):
    if not re.fullmatch(r"[0-9]+", str(value)):
        raise ValueError("{} must be a nonnegative integer".format(name))
    number = int(value)
    if number > U64_MAX:
        raise ValueError("{} exceeds the kernel's u64 range".format(name))
    return number


def validate_settings(samples, block_size):
    unsigned(samples, "samples")
    unsigned(block_size, "block_size")
    if not 1 <= samples <= MAX_SAMPLES:
        raise ValueError("samples must be between 1 and {}".format(MAX_SAMPLES))
    if not 1 <= block_size <= MAX_SAMPLES:
        raise ValueError("block_size must be between 1 and {}".format(MAX_SAMPLES))
    if (samples + block_size - 1) // block_size > MAX_BLOCKS:
        raise ValueError("at most {} ordered blocks per operation are supported".format(MAX_BLOCKS))


def parse_blocks(raw):
    metadata = {}
    data = []
    for line in raw.splitlines():
        if line.startswith("#"):
            for token in line[1:].split():
                if "=" not in token:
                    continue
                key, value = token.split("=", 1)
                if key in metadata:
                    raise ValueError("duplicate CSV metadata: {}".format(key))
                metadata[key] = value
        elif line.strip():
            data.append(line)
    arch = metadata.get("arch", "arm64")
    if arch not in ARCH_METRICS:
        raise ValueError("unsupported architecture: {}".format(arch))
    available = ARCH_METRICS[arch]
    required = ("samples", "block_size", "baseline")
    missing = [key for key in required if key not in metadata]
    if missing:
        raise ValueError("missing CSV metadata: {}".format(", ".join(missing)))
    samples, block_size, baseline = (unsigned(metadata[key], key) for key in required)
    validate_settings(samples, block_size)
    status = metadata.get("status", "complete")
    failure_keys = ("enospc_attempt", "enospc_raw_cycles", "enospc_cycles")
    report = None
    completed = samples
    if "status" in metadata:
        if status not in ("complete", "ENOSPC"):
            raise ValueError("unknown measurement status: {}".format(status))
        if "ptbr_completed" not in metadata:
            raise ValueError("missing CSV metadata: ptbr_completed")
        completed = unsigned(metadata["ptbr_completed"], "ptbr_completed")
        if status == "complete":
            if completed != samples or any(key in metadata for key in failure_keys):
                raise ValueError("complete status has inconsistent PTBR completion metadata")
        else:
            if completed >= samples or any(key not in metadata for key in failure_keys):
                raise ValueError("ENOSPC status requires a failed attempt after fewer than N successes")
            attempt, raw_cycles, cycles = (unsigned(metadata[key], key) for key in failure_keys)
            if attempt != completed + 1:
                raise ValueError("ENOSPC failed attempt must follow the last successful PTBR sample")
            if cycles != max(raw_cycles - baseline, 0):
                raise ValueError("ENOSPC corrected cycles do not match raw cycles and baseline")
            report = EnospcReport(completed, attempt, raw_cycles, cycles)
    elif "ptbr_completed" in metadata or any(key in metadata for key in failure_keys):
        raise ValueError("PTBR completion metadata requires an explicit status")
    rows = list(csv.reader(io.StringIO("\n".join(data)), strict=True))
    if not rows or rows[0] not in (HEADER, HEADER_WITH_STDEV):
        raise ValueError("unexpected block statistics CSV header")
    if len(rows) == 1:
        raise ValueError("CSV contains no operation blocks")
    header = rows[0]
    has_sample_stdev = header == HEADER_WITH_STDEV
    metrics = {}
    metric_index = -1
    for line_number, row in enumerate(rows[1:], start=2):
        if len(row) != len(header) or row[0] not in available:
            raise ValueError("invalid operation block at CSV row {}".format(line_number))
        metric = row[0]
        current_index = METRICS.index(metric)
        if current_index < metric_index:
            raise ValueError("operation rows are out of order at CSV row {}".format(line_number))
        metric_index = current_index
        blocks = metrics.setdefault(metric, [])
        block = Block(*(unsigned(value, name) for name, value in zip(HEADER[1:], row[1:])))
        if has_sample_stdev and row[-1]:
            if block.count < 2:
                raise ValueError("sample standard deviation needs at least two samples at CSV row {}".format(
                    line_number))
            block.sample_stdev_cycles = unsigned(row[-1], "sample_stdev_cycles")
        metric_samples = completed if metric in PTBR_METRICS else samples
        first = len(blocks) * block_size + 1
        last = min(first + block_size - 1, metric_samples)
        if (first > metric_samples or (block.first, block.last, block.count) !=
                (first, last, last - first + 1)):
            raise ValueError("noncontiguous or incorrect sample range at CSV row {}".format(line_number))
        if not (block.minimum <= block.median <= block.maximum and
                block.minimum <= block.average <= block.maximum):
            raise ValueError("inconsistent cycle statistics at CSV row {}".format(line_number))
        blocks.append(block)
    for metric, blocks in metrics.items():
        metric_samples = completed if metric in PTBR_METRICS else samples
        if blocks[-1].last != metric_samples:
            raise ValueError("{} does not cover all {} successful samples".format(metric, metric_samples))
    if report is not None:
        expected_metrics = set(available) if completed else set(available) - PTBR_METRICS
        if set(metrics) != expected_metrics:
            raise ValueError("ENOSPC snapshot is missing successful operation blocks")
    return Results(samples, block_size, baseline, metrics, status, completed, report, arch,
                   has_sample_stdev)


def render_text(results, metrics):
    lines = [
        "PTS operation cycles by measurement-order block",
        "Requested samples per operation: {:,}; block size: {:,}".format(
            results.samples, results.block_size),
        "Measurement baseline: {:,} cycles".format(results.baseline),
        "Sample ranges are 1-based and include both endpoints. Statistics are cycles.",
    ]
    if results.enospc is not None:
        report = results.enospc
        lines.extend((
            "", "ENOSPC failed attempt (separate from successful block statistics)",
            "  Requested samples: {:,}; last successful PTBR sample: {:,}".format(
                results.samples, report.last_success),
            "  Failed PTBR add attempt: {:,}".format(report.failed_attempt),
            "  Raw cycles: {:,}; baseline-corrected cycles: {:,}".format(report.raw_cycles, report.cycles),
            "  Failed call timing includes its rate-limited kernel warning path; excludes cleanup/reporting.",
        ))
    for metric in metrics:
        lines.extend(("", "{} ({})".format(LABELS[METRICS.index(metric)], metric)))
        if metric not in results.metrics:
            if results.enospc is not None and metric in PTBR_METRICS:
                lines.append("  no successful PTBR samples (ENOSPC at attempt 1)")
            else:
                lines.append("  unavailable in this kernel")
            continue
        header = "       sample range   count             min             max          median         average"
        if results.has_sample_stdev:
            header += "  {:>14}".format("stdev")
        lines.append(header)
        for block in results.metrics[metric]:
            label = "{:,}-{:,}".format(block.first, block.last)
            line = "  {:>17}  {:>6,}  {:>14,}  {:>14,}  {:>14,}  {:>14,}".format(
                label, block.count, block.minimum, block.maximum, block.median, block.average)
            if results.has_sample_stdev:
                value = block.sample_stdev_cycles
                line += "  {:>14}".format("-" if value is None else "{:,}".format(value))
            lines.append(line)
    return "\n".join(lines) + "\n"


def render_enospc_csv(results):
    if results.enospc is None:
        return ""
    report = results.enospc
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(("status", "requested_samples", "last_success", "failed_attempt",
                     "raw_cycles", "baseline", "cycles"))
    writer.writerow(("ENOSPC", results.samples, report.last_success, report.failed_attempt,
                     report.raw_cycles, results.baseline, report.cycles))
    return output.getvalue()


def load_plotter():
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError as error:
        raise ValueError("--plot requires matplotlib; install it or omit --plot") from error
    return plt


def render_plot(results, metrics, destination, plt):
    columns = min(2, len(metrics))
    rows = (len(metrics) + columns - 1) // columns
    figure, axes = plt.subplots(rows, columns, squeeze=False,
                                figsize=(8 * columns, 3.8 * rows),
                                constrained_layout=True)
    for metric, axis in zip(metrics, axes.flat):
        axis.set_title(LABELS[METRICS.index(metric)])
        if metric not in results.metrics:
            label = ("No successful PTBR samples\nENOSPC at attempt 1"
                     if results.enospc is not None and metric in PTBR_METRICS
                     else "Unavailable in this kernel")
            axis.text(0.5, 0.5, label, ha="center",
                      va="center", transform=axis.transAxes)
            axis.set_axis_off()
            continue
        blocks = results.metrics[metric]
        centers = [(block.first + block.last) / 2 for block in blocks]
        axis.fill_between(centers, [b.minimum for b in blocks], [b.maximum for b in blocks],
                          color="#2473ab", alpha=0.18, label="Min-max")
        axis.vlines(centers, [b.minimum for b in blocks], [b.maximum for b in blocks],
                    color="#2473ab", alpha=0.4, linewidth=1)
        axis.plot(centers, [b.median for b in blocks], color="#2473ab",
                  marker=".", label="Median")
        axis.plot(centers, [b.average for b in blocks], color="#b45c36",
                  marker=".", label="Average")
        axis.set_ylabel("Cycles")
        axis.set_xlabel("Measurement index (ordered, 1-based)")
        if results.samples > 1:
            axis.set_xlim(1, results.samples)
        axis.grid(alpha=0.2)
        axis.legend()
    for axis in list(axes.flat)[len(metrics):]:
        axis.set_axis_off()
    title = "PTS operation cycles; {:,} requested samples, blocks of {:,}; baseline {:,} cycles".format(
        results.samples, results.block_size, results.baseline)
    if results.enospc is not None:
        title += "\nPTBR ENOSPC at attempt {:,}; last valid sample {:,}; failed timing excluded".format(
            results.enospc.failed_attempt, results.enospc.last_success)
    figure.suptitle(title)
    figure.savefig(str(destination), dpi=160)
    plt.close(figure)


def make_output_dir(requested):
    if requested is not None:
        requested.mkdir(parents=True, exist_ok=False)
        return requested
    parent = Path("pts-blocks")
    parent.mkdir(exist_ok=True)
    stamp = datetime.datetime.now().astimezone().strftime("%Y%m%d-%H%M%S%z-")
    return Path(tempfile.mkdtemp(prefix=stamp, dir=str(parent)))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-n", "--samples", type=int, default=65000,
                        help="total samples per operation (default: 65000; maximum: 78000)")
    parser.add_argument("--block-size", type=int, default=1000,
                        help="consecutive samples per statistics block (default: 1000)")
    parser.add_argument("--sysfs", type=Path,
                        default=Path("/sys/kernel/pts_test/pts_overhead_blocks"),
                        help="write-only measurement trigger")
    parser.add_argument("--csv-sysfs", type=Path,
                        default=Path("/sys/kernel/pts_test/pts_overhead_blocks_csv"),
                        help="read-only CSV snapshot node")
    parser.add_argument("--input", type=Path,
                        help="render a saved CSV without running measurements")
    parser.add_argument("--output-dir", type=Path,
                        help="new output directory (default: pts-blocks/<timestamp>-<unique>)")
    parser.add_argument("--metric", nargs="+", choices=METRICS,
                        help="operations to display; saved CSV includes every available operation")
    parser.add_argument("--plot", action="store_true",
                        help="also save blocks.png (requires matplotlib)")
    args = parser.parse_args(argv)
    try:
        if args.output_dir is not None and args.output_dir.exists():
            raise ValueError("output directory already exists: {}".format(args.output_dir))
        plotter = load_plotter() if args.plot else None
        if args.input is not None:
            raw = args.input.read_text(encoding="utf-8")
        else:
            validate_settings(args.samples, args.block_size)
            with args.sysfs.open("w", encoding="ascii") as node:
                node.write("{} {}\n".format(args.samples, args.block_size))
            try:
                raw = args.csv_sysfs.read_text(encoding="ascii")
            except OSError as error:
                if error.errno == errno.EAGAIN:
                    raise ValueError("measurement changed while reading; run captures "
                                     "sequentially and retry") from error
                raise
        results = parse_blocks(raw)
        if args.input is None and (results.samples, results.block_size) != (args.samples, args.block_size):
            raise ValueError("sysfs snapshot does not match the requested measurement; "
                             "another process may have replaced it")
        metrics = list(dict.fromkeys(args.metric or ARCH_METRICS[results.arch]))
        rendered = render_text(results, metrics)
        output = make_output_dir(args.output_dir)
        (output / "blocks.csv").write_text(raw, encoding="utf-8")
        (output / "blocks.txt").write_text(rendered, encoding="utf-8")
        if results.enospc is not None:
            (output / "enospc.csv").write_text(render_enospc_csv(results), encoding="utf-8")
        if plotter is not None:
            render_plot(results, metrics, output / "blocks.png", plotter)
        print(rendered, end="")
        print("\nSaved: {}".format(output.resolve()))
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, "error: {}\n".format(error))
    return 0


if __name__ == "__main__":
    sys.exit(main())
