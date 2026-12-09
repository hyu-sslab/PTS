#!/usr/bin/env python3
"""Validate and summarize the paper's 20 SPEC CPU2017 integer workloads."""

from __future__ import annotations

import argparse
import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path


BENCHMARKS = (
    "500.perlbench_r",
    "502.gcc_r",
    "505.mcf_r",
    "520.omnetpp_r",
    "523.xalancbmk_r",
    "525.x264_r",
    "531.deepsjeng_r",
    "541.leela_r",
    "548.exchange2_r",
    "557.xz_r",
    "600.perlbench_s",
    "602.gcc_s",
    "605.mcf_s",
    "620.omnetpp_s",
    "623.xalancbmk_s",
    "625.x264_s",
    "631.deepsjeng_s",
    "641.leela_s",
    "648.exchange2_s",
    "657.xz_s",
)
SUITES = {
    "intrate": set(BENCHMARKS[:10]),
    "intspeed": set(BENCHMARKS[10:]),
}
MIXED_TRAIN_BENCHMARKS = {
    "602.gcc_s",
    "605.mcf_s",
    "657.xz_s",
}


def fail(message: str) -> None:
    raise SystemExit(f"ERROR: {message}")


def positive_float(value: str, label: str) -> float:
    try:
        parsed = float(value)
    except ValueError:
        fail(f"{label}: invalid number {value!r}")
    if not math.isfinite(parsed) or parsed <= 0:
        fail(f"{label}: expected finite positive number, got {value!r}")
    return parsed


@dataclass(frozen=True)
class Record:
    benchmark: str
    suite: str
    input_size: str
    status: str
    ratio: float | None
    ratio_source: str
    exehash: str


@dataclass(frozen=True)
class ParsedSuite:
    name: str
    input_size: str
    suitehash: str
    suitever: str
    toolset: str
    records: tuple[Record, ...]


def parse_rsf(
    path: Path, expected_size: str, tune: str, copies: int
) -> ParsedSuite:
    values: dict[str, str] = {}
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError as error:
        fail(f"cannot read {path}: {error}")
    for line_number, raw_line in enumerate(lines, 1):
        if ": " not in raw_line:
            continue
        key, value = raw_line.split(": ", 1)
        if key in values:
            fail(f"{path.name}:{line_number}: duplicate key {key}")
        values[key] = value.strip()

    prefix = "spec.cpu2017."
    suite = values.get(prefix + "name", "")
    if suite not in SUITES:
        fail(f"{path.name}: unexpected suite {suite!r}")
    observed_size_raw = values.get(prefix + "size", "")
    observed_size = "ref" if "(ref)" in observed_size_raw else observed_size_raw
    allowed_sizes = {"ref", "train"} if expected_size == "mixed" else {expected_size}
    if observed_size not in allowed_sizes:
        fail(
            f"{path.name}: size mismatch: expected {sorted(allowed_sizes)}, "
            f"got {observed_size_raw!r}"
        )
    if values.get(prefix + "tunelist000") != tune:
        fail(f"{path.name}: tune mismatch")

    suitehash = values.get(prefix + "suitehash", "")
    suitever = values.get(prefix + "suitever", "")
    toolset = values.get(prefix + "toolset", "")
    if not re.fullmatch(r"[0-9a-f]{128}", suitehash):
        fail(f"{path.name}: missing or invalid suitehash")
    token_re = r"[A-Za-z0-9][A-Za-z0-9._+-]*"
    if not re.fullmatch(token_re, suitever):
        fail(f"{path.name}: missing or invalid suitever")
    if not re.fullmatch(token_re, toolset):
        fail(f"{path.name}: missing or invalid toolset")

    valid_re = re.compile(
        r"^spec\.cpu2017\.results\.([^.]+)\.([^.]+)\.(\d+)\.valid$"
    )
    records: list[Record] = []
    for key, status in values.items():
        match = valid_re.match(key)
        if not match:
            continue
        stem = key[: -len(".valid")]
        benchmark = values.get(stem + ".benchmark", "")
        if benchmark not in SUITES[suite]:
            fail(
                f"{path.name}: unexpected benchmark for {suite}: "
                f"{benchmark!r}"
            )
        benchmark_size = (
            "train" if benchmark in MIXED_TRAIN_BENCHMARKS else "ref"
        )
        if expected_size == "mixed" and observed_size != benchmark_size:
            fail(
                f"{path.name}: mixed input mismatch for {benchmark}: "
                f"expected {benchmark_size}, got {observed_size}"
            )
        if match.group(2) != tune:
            fail(f"{path.name}: record tune mismatch: {key}")
        if match.group(3) != "000":
            fail(f"{path.name}: iterations=1 expected record 000: {key}")
        if values.get(stem + ".copies") != str(copies):
            fail(f"{path.name}: copies mismatch for {benchmark}")
        if values.get(stem + ".iteration") != "0":
            fail(f"{path.name}: iteration mismatch for {benchmark}")
        if not re.fullmatch(r"[A-Z][A-Z0-9_-]*", status):
            fail(f"{path.name}: invalid status for {benchmark}: {status!r}")
        exehash = values.get(stem + ".exehash", "")
        if not re.fullmatch(r"[0-9a-f]{64}", exehash):
            fail(f"{path.name}: invalid exehash for {benchmark}")
        ratio: float | None = None
        ratio_source = "unavailable"
        if status == "S":
            reported_time = positive_float(
                values.get(stem + ".reported_time", ""),
                f"{path.name}:{benchmark}.reported_time",
            )
            ratio_raw = values.get(stem + ".ratio", "")
            if observed_size == "train":
                ratio = 1000.0 / reported_time
                ratio_source = "derived_1000/time"
            elif observed_size == "ref":
                ratio = positive_float(
                    ratio_raw,
                    f"{path.name}:{benchmark}.ratio",
                )
                ratio_source = "spec"
            elif ratio_raw not in ("", "--"):
                ratio = positive_float(
                    ratio_raw,
                    f"{path.name}:{benchmark}.ratio",
                )
                ratio_source = "spec"
        records.append(
            Record(
                benchmark=benchmark,
                suite=suite,
                input_size=observed_size,
                status=status,
                ratio=ratio,
                ratio_source=ratio_source,
                exehash=exehash,
            )
        )

    counts = Counter(record.benchmark for record in records)
    if not counts:
        fail(f"{path.name}: benchmark record가 없습니다")
    if any(count != 1 for count in counts.values()):
        fail(f"{path.name}: duplicate benchmark records: {dict(counts)}")
    return ParsedSuite(
        name=suite,
        input_size=observed_size,
        suitehash=suitehash,
        suitever=suitever,
        toolset=toolset,
        records=tuple(records),
    )


def validate_all(
    paths: list[Path],
    size: str,
    tune: str,
    copies: int,
    expected_benchmarks: tuple[str, ...],
) -> tuple[dict[str, Record], str, str, str]:
    expected_rsf_count = 3 if size == "mixed" else 2
    if len(paths) != expected_rsf_count:
        fail(
            f"expected exactly {expected_rsf_count} RSFs, got {len(paths)}"
        )
    suites = [parse_rsf(path, size, tune, copies) for path in paths]
    observed_suite_sizes = [(suite.name, suite.input_size) for suite in suites]
    expected_suite_sizes = (
        {("intrate", "ref"), ("intspeed", "ref"), ("intspeed", "train")}
        if size == "mixed"
        else {("intrate", size), ("intspeed", size)}
    )
    if set(observed_suite_sizes) != expected_suite_sizes or len(
        observed_suite_sizes
    ) != len(expected_suite_sizes):
        fail(
            "suite/input set mismatch: "
            f"expected={sorted(expected_suite_sizes)} "
            f"observed={sorted(observed_suite_sizes)}"
        )
    suitehashes = {suite.suitehash for suite in suites}
    suitevers = {suite.suitever for suite in suites}
    toolsets = {suite.toolset for suite in suites}
    if len(suitehashes) != 1 or len(suitevers) != 1 or len(toolsets) != 1:
        fail("intrate/intspeed suite provenance mismatch")
    all_records = [record for suite in suites for record in suite.records]
    counts = Counter(record.benchmark for record in all_records)
    if set(counts) != set(expected_benchmarks) or any(
        count != 1 for count in counts.values()
    ):
        fail(
            f"combined {len(expected_benchmarks)}-benchmark set mismatch"
        )
    records = {record.benchmark: record for record in all_records}
    return (
        records,
        next(iter(suitehashes)),
        next(iter(suitevers)),
        next(iter(toolsets)),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--format",
        choices=("validation", "tsv", "text"),
        default="validation",
    )
    parser.add_argument(
        "--exclude-631",
        action="store_true",
        help="631.deepsjeng_s를 제외한 19종을 검증",
    )
    parser.add_argument("size", choices=("test", "train", "ref", "mixed"))
    parser.add_argument("tune", choices=("base", "peak"))
    parser.add_argument("copies", type=int)
    parser.add_argument("rsf", nargs="+", type=Path)
    args = parser.parse_args()
    if args.copies <= 0:
        fail("copies must be positive")

    expected_benchmarks = tuple(
        benchmark
        for benchmark in BENCHMARKS
        if not (args.exclude_631 and benchmark == "631.deepsjeng_s")
    )

    records, suitehash, suitever, toolset = validate_all(
        args.rsf,
        args.size,
        args.tune,
        args.copies,
        expected_benchmarks,
    )
    successful = sum(
        records[name].status == "S" for name in expected_benchmarks
    )
    failed = len(expected_benchmarks) - successful

    if args.format == "tsv":
        print("benchmark\tmode\tinput_size\tstatus\tratio\tratio_source")
        for benchmark in expected_benchmarks:
            record = records[benchmark]
            mode = "rate" if record.suite == "intrate" else "speed"
            value = (
                f"{record.ratio:.6f}"
                if record.ratio is not None
                else "-"
            )
            print(
                f"{benchmark}\t{mode}\t{record.input_size}\t"
                f"{record.status}\t{value}\t{record.ratio_source}"
            )
        return

    if args.format == "text":
        print(
            "SPEC CPU2017 Integer "
            f"({args.size}{'; excludes 631.deepsjeng_s' if args.exclude_631 else ''}; "
            "ratio, higher is better)"
        )
        print(
            f"{'benchmark':<22} {'mode':<6} {'input':<6} {'status':<8} "
            f"{'ratio':>16} {'ratio_source':<17}"
        )
        for benchmark in expected_benchmarks:
            record = records[benchmark]
            mode = "rate" if record.suite == "intrate" else "speed"
            value = (
                f"{record.ratio:.6f}"
                if record.ratio is not None
                else "-"
            )
            print(
                f"{benchmark:<22} {mode:<6} {record.input_size:<6} "
                f"{record.status:<8} {value:>16} {record.ratio_source}"
            )
        print(f"successful={successful} failed={failed}")
        return

    print("suite=integer")
    print(f"size={args.size}")
    print(f"tune={args.tune}")
    print(f"copies={args.copies}")
    print(f"exclude_631={'yes' if args.exclude_631 else 'no'}")
    print("rsf_count=2")
    print(f"suitehash={suitehash}")
    print(f"suitever={suitever}")
    print(f"toolset={toolset}")
    print(f"benchmarks_requested={len(expected_benchmarks)}")
    print(f"benchmarks_recorded={len(records)}")
    print(f"benchmarks_successful={successful}")
    print(f"benchmarks_failed={failed}")
    for benchmark in expected_benchmarks:
        record = records[benchmark]
        value = (
            f"{record.ratio:.6f}"
            if record.ratio is not None
            else "-"
        )
        print(f"status[{benchmark}]={record.status}")
        print(f"input_size[{benchmark}]={record.input_size}")
        print(f"ratio[{benchmark}]={value}")
        print(f"ratio_source[{benchmark}]={record.ratio_source}")
        print(f"exehash[{benchmark}]={record.exehash}")
    print("validation=OK")


if __name__ == "__main__":
    main()
