#!/usr/bin/env python3
"""Format PTS primitive dmesg cycle data in Experiment Result.xlsx order."""

from __future__ import annotations

import argparse
import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path


@dataclass(frozen=True)
class CycleStat:
    label: str
    minimum: Decimal
    median: Decimal
    average: Decimal
    maximum: Decimal


# The first nine labels are the ARM column in the Operation Cost sheet.  The
# final two are the ARM-specific rows from its Switching Operation table.
SPREADSHEET_ROWS = (
    ("Base", ("Base",)),
    ("Exception Base", ("Exception Base",)),
    ("Exception Handling", ("Exception Handling",)),
    ("Exception Prologue", ("Exception Prologue", "Interrupt prologue")),
    ("Dummy func", ("Dummy func", "Dummy function")),
    ("PTS Call", ("PTS Call",)),
    ("PTBR Add", ("PTBR Add", "PT list add")),
    ("PTBR Free", ("PTBR Free", "PT list free")),
    ("PTBR Switch", ("PTBR Switch", "Validated PT switch")),
    ("TTBR Switch", ("TTBR Switch",)),
    ("TCR_EL1 Switch", ("TCR_EL1 Switch", "TxSZ switch")),
)

CYCLE_LINE = re.compile(
    r"PTS_TEST:\s*(?P<label>[^:]+?)\s*:\s*"
    r"min\s+(?P<minimum>[0-9]+(?:\.[0-9]+)?)\s*\|\s*"
    r"\[MED\s+(?P<median>[0-9]+(?:\.[0-9]+)?)\]\s*\|\s*"
    r"aver\s+(?P<average>[0-9]+(?:\.[0-9]+)?)\s*\|\s*"
    r"max\s+(?P<maximum>[0-9]+(?:\.[0-9]+)?)\s+cycles\s*$",
    re.IGNORECASE,
)


def normalize(label: str) -> str:
    return " ".join(label.split()).casefold()


def display_number(value: Decimal) -> str:
    if value == value.to_integral_value():
        return str(int(value))
    return format(value.normalize(), "f")


def read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="strict").splitlines()
    except (OSError, UnicodeError) as error:
        raise SystemExit(f"cannot read primitive result log: {error}")


def parse_lines(lines: list[str]) -> dict[str, CycleStat]:
    stats: dict[str, CycleStat] = {}
    for number, line in enumerate(lines, start=1):
        match = CYCLE_LINE.search(line)
        if match is None:
            continue
        label = " ".join(match.group("label").split())
        key = normalize(label)
        if key in stats:
            raise SystemExit(f"duplicate primitive cycle row at line {number}: {label}")
        try:
            values = tuple(
                Decimal(match.group(field))
                for field in ("minimum", "median", "average", "maximum")
            )
        except InvalidOperation as error:
            raise SystemExit(f"invalid cycle value at line {number}: {error}")
        minimum, median, average, maximum = values
        if not (
            minimum >= 0
            and minimum <= median <= maximum
            and minimum <= average <= maximum
        ):
            raise SystemExit(f"inconsistent primitive cycle row at line {number}")
        stats[key] = CycleStat(label, minimum, median, average, maximum)
    if not stats:
        raise SystemExit("no PTS_TEST cycle rows found")
    return stats


def parse(path: Path) -> dict[str, CycleStat]:
    return parse_lines(read_lines(path))


def select_rows(
    stats: dict[str, CycleStat],
) -> list[tuple[str, CycleStat | None]]:
    selected: list[tuple[str, CycleStat | None]] = []
    claimed: set[str] = set()
    for benchmark, aliases in SPREADSHEET_ROWS:
        matches = [
            stats[normalize(alias)]
            for alias in aliases
            if normalize(alias) in stats
        ]
        if len(matches) > 1:
            raise SystemExit(f"multiple aliases matched spreadsheet row: {benchmark}")
        stat = matches[0] if matches else None
        if stat is not None:
            key = normalize(stat.label)
            if key in claimed:
                raise SystemExit(f"one kernel row matched multiple benchmarks: {stat.label}")
            claimed.add(key)
        selected.append((benchmark, stat))
    return selected


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("result_log", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--validation", action="store_true")
    mode.add_argument(
        "--extract",
        action="store_true",
        help="print only structurally valid PTS_TEST cycle rows",
    )
    args = parser.parse_args()

    lines = read_lines(args.result_log)
    stats = parse_lines(lines)
    if args.extract:
        for line in lines:
            if CYCLE_LINE.search(line) is not None:
                print(line)
        return

    selected = select_rows(stats)
    available = [(name, stat) for name, stat in selected if stat is not None]
    missing = [name for name, stat in selected if stat is None]

    if args.validation:
        print("primitive_format=OK")
        print(f"parsed_cycle_rows={len(stats)}")
        print(f"spreadsheet_rows={len(selected)}")
        print(f"available_rows={len(available)}")
        print(f"missing_rows={len(missing)}")
        print("missing_benchmarks=" + "|".join(missing))
        return

    print("PTS primitive ARM operation cost (median/mean cycles; spreadsheet order)")
    print("benchmark\tmedian_cycles\tmean_cycles\tkernel_label")
    for benchmark, stat in selected:
        if stat is None:
            print(f"{benchmark}\t-\t-\tunavailable")
        else:
            print(
                f"{benchmark}\t{display_number(stat.median)}\t"
                f"{display_number(stat.average)}\t{stat.label}"
            )


if __name__ == "__main__":
    main()
