#!/usr/bin/env python3
"""Validate the exact PTS nginx option set and raw repeat count."""

from __future__ import annotations

import csv
import math
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def fail(message: str) -> None:
    raise SystemExit(f"ERROR: {message}")


arguments = sys.argv[1:]
summary = bool(arguments and arguments[-1] == "--summary")
if summary:
    arguments.pop()

if len(arguments) < 4:
    fail(
        f"Usage: {sys.argv[0]} <composite.xml> <result.csv> "
        "<runs> <connections...> [--summary]"
    )

xml_path = Path(arguments[0])
csv_path = Path(arguments[1])
runs = int(arguments[2])
expected = arguments[3:]
root = ET.parse(xml_path).getroot()
observed: list[str] = []
aggregate_values: dict[str, float] = {}
raw_values: dict[str, str] = {}
results = root.findall("Result")

if len(results) != len(expected):
    fail(f"expected exactly {len(expected)} Result elements, got {len(results)}")

for result in results:
    if result.findtext("Identifier") != "pts/nginx-3.0.1":
        fail(f"unexpected profile: {result.findtext('Identifier')!r}")
    if result.findtext("Scale") != "Requests Per Second":
        fail(f"unexpected Scale: {result.findtext('Scale')!r}")
    if result.findtext("Proportion") != "HIB":
        fail(f"unexpected Proportion: {result.findtext('Proportion')!r}")
    arguments = (result.findtext("Arguments") or "").split()
    if len(arguments) != 2 or arguments[0] != "-c":
        fail(f"unexpected Arguments: {result.findtext('Arguments')!r}")
    connection = arguments[1]
    entries = result.findall("./Data/Entry")
    if len(entries) != 1:
        fail(f"connection {connection}: expected one result Entry, got {len(entries)}")
    raw = entries[0].findtext("RawString") or ""
    samples = raw.split(":")
    if len(samples) != runs or any(not value.strip() for value in samples):
        fail(f"connection {connection}: expected {runs} raw runs, got {len(samples)}")
    try:
        numeric_samples = [float(value) for value in samples]
    except ValueError:
        fail(f"connection {connection}: non-numeric RawString {raw!r}")
    if any(not math.isfinite(value) or value <= 0 for value in numeric_samples):
        fail(f"connection {connection}: raw values must be finite and positive")
    aggregate_raw = entries[0].findtext("Value") or ""
    try:
        aggregate = float(aggregate_raw)
    except ValueError:
        fail(f"connection {connection}: non-numeric Value {aggregate_raw!r}")
    if not math.isfinite(aggregate) or aggregate <= 0:
        fail(f"connection {connection}: Value must be finite and positive")
    aggregate_values[connection] = aggregate
    raw_values[connection] = ":".join(value.strip() for value in samples)
    observed.append(connection)

if observed != expected:
    fail(f"expected connections {expected}, got {observed}")

csv_pattern = re.compile(r"^nginx - Connections: ([0-9]+) \(Reqs/sec\)$")
csv_values: dict[str, float] = {}
with csv_path.open(newline="", errors="replace") as handle:
    for row in csv.reader(handle):
        if not row:
            continue
        match = csv_pattern.fullmatch(row[0].strip())
        if not match:
            continue
        connection = match.group(1)
        if connection in csv_values:
            fail(f"CSV duplicate connection: {connection}")
        if len(row) != 3 or row[1].strip() != "HIB":
            fail(f"CSV malformed nginx row: {row!r}")
        try:
            value = float(row[2])
        except ValueError:
            fail(f"CSV non-numeric value: {row!r}")
        if not math.isfinite(value) or value <= 0:
            fail(f"CSV value must be finite and positive: {row!r}")
        csv_values[connection] = value

if list(csv_values) != expected:
    fail(f"CSV expected connections {expected}, got {list(csv_values)}")
for connection in expected:
    if not math.isclose(
        csv_values[connection],
        aggregate_values[connection],
        rel_tol=1e-12,
        abs_tol=1e-12,
    ):
        fail(
            f"CSV/XML value mismatch for {connection}: "
            f"csv={csv_values[connection]} xml={aggregate_values[connection]}"
        )

if summary:
    print("connections  requests_per_sec  raw_runs")
    for connection in expected:
        print(
            f"{connection:>11}  {aggregate_values[connection]:>16.2f}  "
            f"{raw_values[connection]}"
        )
else:
    print(f"profile=pts/nginx-3.0.1")
    print(f"connections={','.join(observed)}")
    print(f"raw_runs_per_connection={runs}")
    print("values=finite-positive")
    print("csv=matched")
    print("validation=OK")
