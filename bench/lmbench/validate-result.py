#!/usr/bin/env python3
"""Validate one complete lmbench OS-suite result produced by CONFIG.zynqmp."""

from __future__ import annotations

import math
import re
import sys
from pathlib import Path


EXPECTED_ALL_SIZES = (
    "512",
    "1k",
    "2k",
    "4k",
    "8k",
    "16k",
    "32k",
    "64k",
    "128k",
    "256k",
    "512k",
    "1m",
    "2m",
    "4m",
    "8m",
    "16m",
    "32m",
    "64m",
    "128m",
    "256m",
    "512m",
)
EXPECTED_HALF_SIZES = EXPECTED_ALL_SIZES[:-1]
EXPECTED_CONTEXT_PROCESSES = ("2", "4", "8", "16", "24", "32", "64", "96")


def fail(message: str) -> None:
    raise SystemExit(f"ERROR: {message}")


def positive_number(token: str, context: str) -> float:
    try:
        value = float(token)
    except ValueError:
        fail(f"{context}: not a number: {token!r}")
    if not math.isfinite(value):
        fail(f"{context}: non-finite value: {token!r}")
    if value <= 0:
        fail(f"{context}: value must be positive: {token!r}")
    return value


def one_header(text: str, name: str) -> str:
    pattern = rf"^\[{re.escape(name)}:\s*(.*?)\]\s*$"
    values = re.findall(pattern, text, flags=re.MULTILINE)
    if len(values) != 1:
        fail(f"expected exactly one [{name}: ...] header, found {len(values)}")
    return values[0].strip()


def one_scalar(text: str, label: str, unit: str) -> float:
    pattern = (
        rf"^{re.escape(label)}:\s+(\S+)\s+{re.escape(unit)}\s*$"
    )
    values = re.findall(pattern, text, flags=re.MULTILINE)
    if len(values) != 1:
        fail(f"expected exactly one {label!r} measurement, found {len(values)}")
    return positive_number(values[0], label)


def exact_heading_index(lines: list[str], heading: str) -> int:
    indices = [index for index, line in enumerate(lines) if line.strip() == heading]
    if len(indices) != 1:
        fail(f"expected exactly one {heading!r} table, found {len(indices)}")
    return indices[0]


def table_lines(lines: list[str], heading_index: int, heading: str) -> list[str]:
    index = heading_index + 1
    while index < len(lines) and not lines[index].strip():
        index += 1

    rows: list[str] = []
    while index < len(lines) and lines[index].strip():
        rows.append(lines[index].strip())
        index += 1
    if not rows:
        fail(f"{heading!r}: table has no rows")
    return rows


def two_column_table(
    lines: list[str], heading: str, expected_rows: int
) -> tuple[int, list[tuple[float, float]]]:
    heading_index = exact_heading_index(lines, heading)
    rows = table_lines(lines, heading_index, heading)
    if len(rows) != expected_rows:
        fail(
            f"{heading!r}: expected {expected_rows} rows, found {len(rows)}"
        )

    values: list[tuple[float, float]] = []
    for row_number, row in enumerate(rows, start=1):
        fields = row.split()
        if len(fields) != 2:
            fail(
                f"{heading!r} row {row_number}: expected two numeric columns, "
                f"got {row!r}"
            )
        values.append(
            (
                positive_number(fields[0], f"{heading} row {row_number} size"),
                positive_number(fields[1], f"{heading} row {row_number} value"),
            )
        )

    sizes = [row[0] for row in values]
    if any(right <= left for left, right in zip(sizes, sizes[1:])):
        fail(f"{heading!r}: size column is not strictly increasing")
    return heading_index, values


def filesystem_table(lines: list[str]) -> int:
    heading = '"File system latency'
    heading_index = exact_heading_index(lines, heading)
    rows = table_lines(lines, heading_index, heading)
    expected_labels = ("0k", "1k", "4k", "10k")
    if len(rows) != len(expected_labels):
        fail(
            f"{heading!r}: expected {len(expected_labels)} rows, found {len(rows)}"
        )

    actual_labels: list[str] = []
    for row_number, row in enumerate(rows, start=1):
        fields = row.split()
        if len(fields) != 4:
            fail(
                f"{heading!r} row {row_number}: expected a size and three "
                f"numeric columns, got {row!r}"
            )
        actual_labels.append(fields[0])
        for column, token in enumerate(fields[1:], start=1):
            positive_number(
                token, f"{heading} row {row_number} value {column}"
            )
    if tuple(actual_labels) != expected_labels:
        fail(
            f"{heading!r}: expected sizes {expected_labels}, "
            f"found {tuple(actual_labels)}"
        )
    return heading_index


def socket_table(lines: list[str]) -> int:
    heading = "Socket bandwidth using localhost"
    heading_index = exact_heading_index(lines, heading)
    rows = table_lines(lines, heading_index, heading)
    if len(rows) != 8:
        fail(f"{heading!r}: expected 8 rows, found {len(rows)}")

    sizes: list[float] = []
    for row_number, row in enumerate(rows, start=1):
        fields = row.split()
        if len(fields) != 3 or fields[2] != "MB/sec":
            fail(
                f"{heading!r} row {row_number}: expected "
                f"'<size> <value> MB/sec', got {row!r}"
            )
        sizes.append(
            positive_number(fields[0], f"{heading} row {row_number} size")
        )
        positive_number(fields[1], f"{heading} row {row_number} value")
    if any(right <= left for left, right in zip(sizes, sizes[1:])):
        fail(f"{heading!r}: size column is not strictly increasing")
    return heading_index


def context_table(lines: list[str], size: str) -> int:
    pattern = re.compile(rf'^"size={re.escape(size)} ovr=(\S+)$')
    matches = [
        (index, match.group(1))
        for index, line in enumerate(lines)
        if (match := pattern.fullmatch(line.strip()))
    ]
    if len(matches) != 1:
        fail(f'expected exactly one \'"size={size} ovr=...\' table')

    heading_index, overhead = matches[0]
    heading = lines[heading_index].strip()
    positive_number(overhead, f"{heading} overhead")
    rows = table_lines(lines, heading_index, heading)
    if len(rows) != len(EXPECTED_CONTEXT_PROCESSES):
        fail(
            f"{heading!r}: expected {len(EXPECTED_CONTEXT_PROCESSES)} rows, "
            f"found {len(rows)}"
        )

    processes: list[str] = []
    for row_number, row in enumerate(rows, start=1):
        fields = row.split()
        if len(fields) != 2:
            fail(
                f"{heading!r} row {row_number}: expected two numeric columns, "
                f"got {row!r}"
            )
        processes.append(fields[0])
        positive_number(fields[0], f"{heading} row {row_number} processes")
        positive_number(fields[1], f"{heading} row {row_number} latency")
    if tuple(processes) != EXPECTED_CONTEXT_PROCESSES:
        fail(
            f"{heading!r}: expected process counts "
            f"{EXPECTED_CONTEXT_PROCESSES}, found {tuple(processes)}"
        )
    return heading_index


SUMMARY_MEASUREMENTS = (
    (
        "Signal handler installation",
        "Signal handler installation",
        "microseconds",
        "microseconds",
    ),
    (
        "Signal handler overhead",
        "Signal handler overhead",
        "microseconds",
        "microseconds",
    ),
    (
        "File write bandwidth",
        "File /var/tmp/XXX write bandwidth",
        "KB/sec",
        "KB/sec (lmbench raw)",
    ),
    (
        "Process fork+/bin/sh -c",
        "Process fork+/bin/sh -c",
        "microseconds",
        "microseconds",
    ),
    (
        "Process fork+execve",
        "Process fork+execve",
        "microseconds",
        "microseconds",
    ),
    (
        "Process fork+exit",
        "Process fork+exit",
        "microseconds",
        "microseconds",
    ),
    (
        "Pagefaults",
        "Pagefaults on /var/tmp/XXX",
        "microseconds",
        "microseconds",
    ),
    (
        "Simple open/close",
        "Simple open/close",
        "microseconds",
        "microseconds",
    ),
    ("Simple read", "Simple read", "microseconds", "microseconds"),
    ("Simple syscall", "Simple syscall", "microseconds", "microseconds"),
    ("Simple write", "Simple write", "microseconds", "microseconds"),
)


def validate(path: Path, *, summary: bool = False) -> None:
    try:
        text = path.read_text(errors="replace")
    except OSError as error:
        fail(f"cannot read {path}: {error}")
    lines = text.splitlines()
    nonempty_lines = [line.strip() for line in lines if line.strip()]
    if not nonempty_lines:
        fail("empty result")

    fatal_patterns = {
        "missing command": (
            r"(?im)(?:\bcommand not found\b|"
            r"^[^:\n]+:\s+(?:line\s+)?\d+:\s+[^:\n]+:\s+not found\s*$)"
        ),
        "permission denied": r"(?im)\bpermission denied\b",
        "segmentation fault": r"(?im)\bsegmentation fault\b",
        "core dump": r"(?im)\bcore dumped\b",
        "allocator failure": (
            r"(?im)(?:\bfree\(\):|\bmalloc\(\):|\bmunmap_chunk\(\):|"
            r"\bmalloc_consolidate\(\):|\bdouble free\b|\binvalid pointer\b|"
            r"\bcorrupted (?:size|double-linked list)\b|"
            r"\binvalid next size\b)"
        ),
        "aborted process": r"(?im)^\s*(?:aborted|killed)\b",
        "memory allocation failure": (
            r"(?im)\b(?:cannot allocate memory|out of memory)\b"
        ),
        "temporary file failure": r"(?im)\bcould not create temp file\b",
        "non-finite measurement": (
            r"(?im)(?<![A-Za-z0-9_])(?:nan|inf(?:inity)?)(?![A-Za-z0-9_])"
        ),
    }
    for label, pattern in fatal_patterns.items():
        if re.search(pattern, text):
            fail(f"{label} detected")

    if not re.match(r"^\[lmbench3\.0 results for Linux .+\]$", nonempty_lines[0]):
        fail(f"invalid lmbench result header: {nonempty_lines[0]!r}")
    if one_header(text, "BENCHMARK_OS") != "YES":
        fail("[BENCHMARK_OS: YES] is required")
    if one_header(text, "USER") != "root":
        fail("lmbench must be run as root ([USER: root])")
    if one_header(text, "MB") != "512":
        fail("result was not produced with CONFIG.zynqmp MB=512")

    all_sizes = tuple(one_header(text, "ALL").split())
    half_sizes = tuple(one_header(text, "HALF").split())
    if all_sizes != EXPECTED_ALL_SIZES:
        fail(
            f"unexpected [ALL] size set for MB=512: expected "
            f"{EXPECTED_ALL_SIZES}, found {all_sizes}"
        )
    if half_sizes != EXPECTED_HALF_SIZES:
        fail(
            f"unexpected [HALF] size set for MB=512: expected "
            f"{EXPECTED_HALF_SIZES}, found {half_sizes}"
        )

    timestamp_pattern = re.compile(
        r"^\[(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+"
        r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
        r"\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\s+\S+)?\s+20\d{2}\]$"
    )
    timestamps = [
        line for line in nonempty_lines if timestamp_pattern.fullmatch(line)
    ]
    if len(timestamps) < 2:
        fail(f"expected start and completion timestamps, found {len(timestamps)}")
    if not timestamp_pattern.fullmatch(nonempty_lines[-1]):
        fail(f"missing final completion timestamp: last={nonempty_lines[-1]!r}")

    scalar_measurements = (
        ("Simple syscall", "microseconds"),
        ("Simple read", "microseconds"),
        ("Simple write", "microseconds"),
        ("Simple stat", "microseconds"),
        ("Simple fstat", "microseconds"),
        ("Simple open/close", "microseconds"),
        ("Select on 10 fd's", "microseconds"),
        ("Select on 100 fd's", "microseconds"),
        ("Select on 250 fd's", "microseconds"),
        ("Select on 500 fd's", "microseconds"),
        ("Select on 10 tcp fd's", "microseconds"),
        ("Select on 100 tcp fd's", "microseconds"),
        ("Select on 250 tcp fd's", "microseconds"),
        ("Select on 500 tcp fd's", "microseconds"),
        ("Signal handler installation", "microseconds"),
        ("Signal handler overhead", "microseconds"),
        ("Protection fault", "microseconds"),
        ("Pipe latency", "microseconds"),
        ("AF_UNIX sock stream latency", "microseconds"),
        ("Process fork+exit", "microseconds"),
        ("Process fork+execve", "microseconds"),
        ("Process fork+/bin/sh -c", "microseconds"),
        ("File /var/tmp/XXX write bandwidth", "KB/sec"),
        ("Pagefaults on /var/tmp/XXX", "microseconds"),
        ("UDP latency using localhost", "microseconds"),
        ("TCP latency using localhost", "microseconds"),
        ("RPC/udp latency using localhost", "microseconds"),
        ("RPC/tcp latency using localhost", "microseconds"),
        ("TCP/IP connection cost to localhost", "microseconds"),
        ("AF_UNIX sock stream bandwidth", "MB/sec"),
        ("Pipe bandwidth", "MB/sec"),
    )
    for label, unit in scalar_measurements:
        one_scalar(text, label, unit)

    avg_xfer_pattern = re.compile(
        r"^Avg xfer:\s+(\S+)KB,\s+(\S+)KB in\s+(\S+) millisecs,\s+"
        r"(\S+) MB/sec\s*$",
        flags=re.MULTILINE,
    )
    avg_xfer_matches = avg_xfer_pattern.findall(text)
    if len(avg_xfer_matches) != 1:
        fail(
            f"expected exactly one complete 'Avg xfer' measurement, "
            f"found {len(avg_xfer_matches)}"
        )
    for index, token in enumerate(avg_xfer_matches[0], start=1):
        positive_number(token, f"Avg xfer value {index}")

    ordered_table_indices: list[int] = []
    mapping_rows = len(EXPECTED_ALL_SIZES) - EXPECTED_ALL_SIZES.index("512k")
    ordered_table_indices.append(
        two_column_table(lines, '"mappings', mapping_rows)[0]
    )
    ordered_table_indices.append(filesystem_table(lines))
    ordered_table_indices.append(socket_table(lines))

    all_sized_tables = (
        '"read bandwidth',
        '"read open2close bandwidth',
        '"Mmap read bandwidth',
        '"Mmap read open2close bandwidth',
    )
    for heading in all_sized_tables:
        ordered_table_indices.append(
            two_column_table(lines, heading, len(EXPECTED_ALL_SIZES))[0]
        )

    half_sized_tables = (
        '"libc bcopy unaligned',
        '"libc bcopy aligned',
    )
    for heading in half_sized_tables:
        ordered_table_indices.append(
            two_column_table(lines, heading, len(EXPECTED_HALF_SIZES))[0]
        )

    ordered_table_indices.append(
        two_column_table(
            lines, "Memory bzero bandwidth", len(EXPECTED_ALL_SIZES)
        )[0]
    )

    for heading in (
        '"unrolled bcopy unaligned',
        '"unrolled partial bcopy unaligned',
    ):
        ordered_table_indices.append(
            two_column_table(lines, heading, len(EXPECTED_HALF_SIZES))[0]
        )

    for heading in (
        "Memory read bandwidth",
        "Memory partial read bandwidth",
        "Memory write bandwidth",
        "Memory partial write bandwidth",
        "Memory partial read/write bandwidth",
    ):
        ordered_table_indices.append(
            two_column_table(lines, heading, len(EXPECTED_ALL_SIZES))[0]
        )

    for size in ("0k", "4k", "8k", "16k", "32k", "64k"):
        ordered_table_indices.append(context_table(lines, size))

    if ordered_table_indices != sorted(ordered_table_indices):
        fail("OS-suite tables are out of order")

    if summary:
        print(
            "LMBench results "
            "(latency: lower is better; bandwidth: higher is better)"
        )
        print("benchmark\tunit\tvalue")
        for display, raw_label, raw_unit, summary_unit in SUMMARY_MEASUREMENTS:
            value = one_scalar(text, raw_label, raw_unit)
            print(f"{display}\t{summary_unit}\t{value:.4f}")
        return

    print(f"result={path.name}")
    print("suite=lmbench-os")
    print("user=root")
    print("memory_mb=512")
    print(f"scalar_measurements={len(scalar_measurements) + 1}")
    print(f"validated_tables={len(ordered_table_indices)}")
    print("validation=OK")


if len(sys.argv) not in (2, 3):
    fail(f"Usage: {sys.argv[0]} <lmbench-result> [--summary]")
if len(sys.argv) == 3 and sys.argv[2] != "--summary":
    fail(f"unknown option: {sys.argv[2]}")

validate(Path(sys.argv[1]), summary=len(sys.argv) == 3)
