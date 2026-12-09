#!/usr/bin/env python3
"""Read-only completeness and cohort check for the 25 ARM paper result cells."""

from __future__ import annotations

import argparse
import configparser
import csv
import gzip
import hashlib
import json
import lzma
import math
import re
import shlex
import stat
import statistics
import subprocess
import sys
import tarfile
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from pathlib import PurePosixPath
from typing import Callable


PASS = "PASS"
MISSING = "MISSING"
INCOMPLETE = "INCOMPLETE"
INVALID = "INVALID"
MIXED = "MIXED"
STATUSES = (PASS, MISSING, INCOMPLETE, INVALID, MIXED)
STANDARD_STAMP_RE = re.compile(r"^[0-9]{8}-[0-9]{6}-[0-9]{9}$")
SPEC_INTEGER_BENCHMARKS = {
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
    "641.leela_s",
    "648.exchange2_s",
    "657.xz_s",
}
BENCH_BPF_PROGRAMS = {
    "xdpfilt_alw_all",
    "xdp_fwd_fib_full",
    "socket_handler",
    "vfs_do_entry",
    "vfs_do_exit",
}
KERNEL_CONFIG_COHORT_IGNORED = {
    "CONFIG_ARCH_HAS_PTS_DMA_MONITOR",  # Selected by the PTS architecture tree.
    "CONFIG_LOCALVERSION",
    "CONFIG_LOCALVERSION_AUTO",
}
KERNEL_VARIANT_PTS_CONFIG = {
    "org": {
        "CONFIG_PTS": False,
    },
    "pts": {
        "CONFIG_PTS": True,
        "CONFIG_PTS_LKM": False,
        "CONFIG_PTS_BPF": False,
    },
    "pts_mod": {
        "CONFIG_PTS": True,
        "CONFIG_PTS_LKM": True,
        "CONFIG_PTS_BPF": False,
    },
    "pts_bpf": {
        "CONFIG_PTS": True,
        "CONFIG_PTS_BPF": True,
    },
}
MAX_KERNEL_CONFIG_BYTES = 8 * 1024 * 1024
MEASUREMENT_CODE_PATHS = {
    "config.env",
    "prepare-board.sh",
    "run-kernel.sh",
    "preflight.sh",
    "lib/common.sh",
    "lib/memtier.sh",
    "lib/provenance.sh",
    "dependencies/local/setfreq.sh",
    "dependencies/patches/lmbench-memsize-timeout.patch",
    "dependencies/versions.env",
    "pts-primitive/run.sh",
    "pts-primitive/format-result.py",
    "lmbench/run.sh",
    "lmbench/CONFIG.zynqmp",
    "lmbench/validate-result.py",
    "spec2017/run.sh",
    "spec2017/validate-rsf.py",
    "module/run.sh",
    "module/run-memcached.sh",
    "module/macb/run-server.sh",
    "module/macb/run-client.sh",
    "module/macb/import-client.sh",
    "module/macb/import-client-helper.py",
    "module/macb/verify-session.sh",
    "ebpf-micro/run.sh",
    "ebpf-micro/stat-parser.sh",
    "ebpf-micro/vfs_probe.py",
    "ebpf-macro/run.sh",
    "ebpf-macro/nginx-guard.py",
    "ebpf-macro/validate-result.py",
}


class InvalidResult(ValueError):
    """A completed result does not satisfy the paper result contract."""


@dataclass(frozen=True)
class Cell:
    name: str
    benchmark: str
    variant: str
    condition: str
    kind: str


@dataclass
class Candidate:
    path: Path
    state: str
    reason: str
    kernel_label: str = ""
    uboot_label: str = ""
    code_signature: str = ""
    module_hashes: dict[str, str] = field(default_factory=dict)
    binary_hashes: dict[str, str] = field(default_factory=dict)
    config_hashes: dict[str, str] = field(default_factory=dict)


@dataclass
class CellResult:
    cell: Cell
    status: str
    selected: str
    reason: str
    kernel_label: str = ""
    uboot_label: str = ""
    ignored_incomplete: int = 0
    ignored_invalid: int = 0
    code_signature: str = ""
    module_hashes: dict[str, str] = field(default_factory=dict)
    binary_hashes: dict[str, str] = field(default_factory=dict)
    config_hashes: dict[str, str] = field(default_factory=dict)


CELLS = [
    Cell("PTS primitive", "pts-primitive", "pts", "1000", "pts"),
    Cell("LMbench", "lmbench", "org", "zynqmp", "lmbench"),
    Cell("LMbench", "lmbench", "pts", "zynqmp", "lmbench"),
    Cell(
        "SPEC integer mixed",
        "spec2017",
        "org",
        "integer-mixed-no-631",
        "spec",
    ),
    Cell(
        "SPEC integer mixed",
        "spec2017",
        "pts",
        "integer-mixed-no-631",
        "spec",
    ),
]
for _variant in ("org", "pts_mod"):
    CELLS.extend(
        [
            # run.sh records both devices in one immutable result directory.
            # The paper table has one row per device, so both logical cells
            # deliberately select the same module/<variant>/fio attempt.
            Cell("Module fio dm-zero", "module", _variant, "fio", "fio"),
            Cell("Module fio null_blk", "module", _variant, "fio", "fio"),
            Cell(
                "Module memcached veth",
                "module-memcached",
                _variant,
                "veth",
                "memtier",
            ),
        ]
    )

# MACB paired sessions remain supported by evaluate_macb()/evaluate_cell() for
# legacy result inspection, but they are not required cells for the board-only
# paper matrix.  Keeping the Cell definitions here also gives callers and the
# regression test an explicit, non-positional way to invoke that validator.
OPTIONAL_MACB_CELLS = [
    Cell(
        "Module memcached MACB",
        "module-memcached",
        _variant,
        "macb",
        "macb",
    )
    for _variant in ("org", "pts_mod")
]
for _variant in ("org", "pts_bpf"):
    for _condition in ("xdp-filter", "xdp-forward", "sockfilter", "vfs"):
        CELLS.append(
            Cell(
                f"eBPF micro {_condition}",
                "ebpf-micro",
                _variant,
                _condition,
                "micro",
            )
        )
for _variant in ("org", "pts_bpf"):
    for _condition in ("xdp-filter", "xdp-forward", "sockfilter"):
        CELLS.append(
            Cell(
                f"eBPF macro {_condition}",
                "ebpf-macro",
                _variant,
                _condition,
                "macro",
            )
        )
assert len(CELLS) == 25


def invalid(message: str) -> None:
    raise InvalidResult(message)


def require(condition: bool, message: str) -> None:
    if not condition:
        invalid(message)


def read_text(path: Path, *, nonempty: bool = True) -> str:
    try:
        text = path.read_text(errors="replace")
    except OSError as exc:
        invalid(f"{path.name} 읽기 실패: {exc}")
    if nonempty and not text.strip():
        invalid(f"{path.name}가 비어 있음")
    return text


def parse_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for number, raw in enumerate(read_text(path).splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            invalid(f"{path.name}:{number}: KEY=VALUE 형식 아님")
        key, value = line.split("=", 1)
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            invalid(f"{path.name}:{number}: 잘못된 key")
        if key in values:
            invalid(f"{path.name}:{number}: 중복 key {key}")
        try:
            words = shlex.split(value, posix=True)
        except ValueError as exc:
            invalid(f"{path.name}:{number}: value parse 실패: {exc}")
        if not words:
            parsed = ""
        elif len(words) == 1:
            parsed = words[0]
        else:
            # metadata.txt/session.env use plain printf("%s") values, while
            # resolved-config.env uses Bash printf("%q").  Multi-word plain
            # metadata is data, not syntax to evaluate.
            parsed = value
        values[key] = parsed
    return values


def env_required(values: dict[str, str], key: str) -> str:
    value = values.get(key, "")
    require(bool(value), f"필수 설정 {key}가 비어 있음")
    return value


def positive_int(value: str, label: str) -> int:
    require(bool(re.fullmatch(r"[0-9]+", value)), f"{label}가 양의 정수 아님")
    result = int(value)
    require(result > 0, f"{label}가 양수가 아님")
    return result


def nonnegative_int(value: str, label: str) -> int:
    require(bool(re.fullmatch(r"[0-9]+", value)), f"{label}가 음이 아닌 정수 아님")
    return int(value)


def finite_number(value: str, label: str, *, positive: bool = False) -> float:
    try:
        result = float(value)
    except ValueError:
        invalid(f"{label}가 숫자 아님: {value!r}")
    require(math.isfinite(result), f"{label}가 finite 숫자 아님")
    if positive:
        require(result > 0, f"{label}가 양수가 아님")
    return result


def format_micro_ns_per_call(run_time_ns: int, run_cnt: int) -> str:
    require(
        run_time_ns > 0 and run_cnt > 0,
        "eBPF micro ns_per_call 입력 counter가 양수가 아님",
    )
    scaled, remainder = divmod(run_time_ns * 1000, run_cnt)
    if remainder * 2 >= run_cnt:
        scaled += 1
    rendered = f"{scaled // 1000}.{scaled % 1000:03d}"
    finite_number(rendered, "eBPF micro ns_per_call", positive=True)
    return rendered


def finite_json_number(
    value: object, label: str, *, positive: bool = False
) -> float:
    require(
        isinstance(value, (int, float)) and not isinstance(value, bool),
        f"{label}가 JSON number가 아님",
    )
    result = float(value)
    require(math.isfinite(result), f"{label}가 finite 숫자 아님")
    if positive:
        require(result > 0, f"{label}가 양수가 아님")
    return result


def has_line(path: Path, expected: str) -> bool:
    return expected in read_text(path).splitlines()


def run_current_validator(script: Path, arguments: list[str]) -> str:
    process = subprocess.run(
        [sys.executable, "-B", str(script), *arguments],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    require(
        process.returncode == 0,
        f"{script.name} raw 재검증 실패: {(process.stderr or process.stdout).strip()}",
    )
    require(bool(process.stdout.strip()), f"{script.name} validation 출력이 비어 있음")
    return process.stdout


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def pinned_commits() -> dict[str, str]:
    values = parse_env(Path(__file__).resolve().parent / "dependencies" / "versions.env")
    return {
        "git_pts": env_required(values, "PHORONIX_COMMIT"),
        "git_xdp_tools": env_required(values, "XDP_TOOLS_COMMIT"),
        "git_libbpf_bootstrap": env_required(values, "LIBBPF_BOOTSTRAP_COMMIT"),
        "git_lmbench": env_required(values, "LMBENCH_COMMIT"),
        "git_memtier": env_required(values, "MEMTIER_COMMIT"),
    }


def validate_dependency_metadata(cell: Cell, metadata: dict[str, str]) -> None:
    required: set[str] = set()
    if cell.kind == "lmbench":
        required.add("git_lmbench")
    if cell.kind in {"memtier", "macb"}:
        required.add("git_memtier")
    if cell.kind == "micro":
        if cell.condition in {"xdp-filter", "xdp-forward"}:
            required.add("git_xdp_tools")
        elif cell.condition == "sockfilter":
            required.add("git_libbpf_bootstrap")
        elif cell.condition == "vfs":
            require(
                bool(metadata.get("package_python3_bpfcc")),
                "VFS result의 python3-bpfcc package version 누락",
            )
    if cell.kind == "macro":
        required.add("git_pts")
        if cell.condition in {"xdp-filter", "xdp-forward"}:
            required.add("git_xdp_tools")
        elif cell.condition == "sockfilter":
            required.add("git_libbpf_bootstrap")

    pins = pinned_commits()
    for key in required:
        require(
            metadata.get(key) == pins[key],
            f"{key}가 pinned commit과 다름: {metadata.get(key, 'missing')}",
        )
        expected_state = "dirty" if key == "git_lmbench" else "clean"
        require(
            metadata.get(f"{key}_state") == expected_state,
            f"{key}_state가 {expected_state}가 아님: "
            f"{metadata.get(f'{key}_state', 'missing')}",
        )


def parse_bench_code_signature(path: Path) -> str:
    manifest = path / "bench-files.sha256"
    values: dict[str, str] = {}
    for number, line in enumerate(read_text(manifest).splitlines(), 1):
        match = re.fullmatch(r"([0-9a-f]{64})  \./(.+)", line)
        require(bool(match), f"bench-files.sha256:{number}: 형식 불일치")
        assert match is not None
        digest, name = match.groups()
        pure = PurePosixPath(name)
        require(
            not pure.is_absolute()
            and all(part not in {"", ".", ".."} for part in pure.parts)
            and pure.as_posix() == name,
            f"bench-files.sha256:{number}: canonical path 아님",
        )
        require(name not in values, f"bench-files.sha256 중복 path: {name}")
        values[name] = digest
    missing = MEASUREMENT_CODE_PATHS - set(values)
    require(not missing, f"bench-files.sha256 measurement code 누락: {sorted(missing)}")
    signature = hashlib.sha256()
    for name in sorted(MEASUREMENT_CODE_PATHS):
        signature.update(name.encode())
        signature.update(b"\0")
        signature.update(values[name].encode())
        signature.update(b"\n")
    return signature.hexdigest()


def bench_file_digest(path: Path, relative: str) -> str:
    matches: list[str] = []
    for line in read_text(path / "bench-files.sha256").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  \./(.+)", line)
        if match and match.group(2) == relative:
            matches.append(match.group(1))
    require(
        len(matches) == 1,
        f"bench-files.sha256 path가 없거나 중복됨: {relative}",
    )
    return matches[0]


def read_dependency_checksum_manifest(path: Path) -> dict[str, str]:
    manifest = path / "dependency-binaries.sha256"
    require(
        manifest.is_file() and not manifest.is_symlink(),
        "dependency-binaries.sha256 누락 또는 symlink",
    )
    values: dict[str, str] = {}
    for number, line in enumerate(read_text(manifest, nonempty=False).splitlines(), 1):
        if not line:
            continue
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._/+:-]+)", line)
        require(bool(match), f"dependency-binaries.sha256:{number}: 형식 불일치")
        assert match is not None
        digest, label = match.groups()
        require(label not in values, f"dependency binary label 중복: {label}")
        values[label] = digest

    return values


def read_dependency_file_paths(path: Path) -> dict[str, str]:
    manifest = path / "dependency-files.tsv"
    require(
        manifest.is_file() and not manifest.is_symlink(),
        "dependency-files.tsv 누락 또는 symlink",
    )
    values: dict[str, str] = {}
    for number, line in enumerate(read_text(manifest, nonempty=False).splitlines(), 1):
        if not line:
            continue
        fields = line.split("\t")
        require(len(fields) == 2, f"dependency-files.tsv:{number}: TSV 형식 불일치")
        label, raw_path = fields
        require(
            bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/+:-]*", label)),
            f"dependency-files.tsv:{number}: label 형식 불일치",
        )
        pure = PurePosixPath(raw_path)
        require(
            pure.is_absolute()
            and pure.as_posix() == raw_path
            and all(part not in {"", ".", ".."} for part in pure.parts),
            f"dependency-files.tsv:{number}: canonical absolute path 아님",
        )
        require(label not in values, f"dependency-files.tsv label 중복: {label}")
        values[label] = raw_path
    return values


def parse_dependency_binary_hashes(path: Path, cell: Cell) -> dict[str, str]:
    values = read_dependency_checksum_manifest(path)
    paths = read_dependency_file_paths(path)
    require(
        set(values) == set(paths),
        (
            "dependency hash/path label 집합 불일치: "
            f"hash_only={sorted(set(values) - set(paths))} "
            f"path_only={sorted(set(paths) - set(values))}"
        ),
    )
    required: set[str] = set()
    prefix = ""
    if cell.kind == "lmbench":
        prefix = "lmbench/"
    elif cell.kind == "spec":
        required.add("spec-runcpu")
    elif cell.kind == "fio":
        required.add("fio")
    elif cell.kind == "load-all":
        required.update(
            {
                "module-load-python3",
                "module-load-bash",
                "module-load-modprobe",
                "module-load-rmmod",
            }
        )
    elif cell.kind == "memtier":
        required.update({"memtier_benchmark", "memcached-server"})
    elif cell.kind == "macb":
        if path.name == "server":
            required.add("macb-server-memcached")
        elif path.name == "client":
            required.add("macb-client-memtier")
        else:
            invalid(f"MACB dependency role을 판별하지 못함: {path}")
    elif cell.kind == "micro":
        required.add("bpftool")
        if cell.condition == "xdp-filter":
            required.update({"xdp-filter", "xdp-loader"})
        elif cell.condition == "xdp-forward":
            required.update({"xdp-forward", "xdp-loader"})
        elif cell.condition == "sockfilter":
            required.add("sockfilter")
        if cell.condition in {"xdp-filter", "xdp-forward", "sockfilter"}:
            required.update({"netperf-client", "netserver-listener"})
        else:
            required.update({"vfs-dd", "vfs-python3-loader"})
    elif cell.kind == "macro":
        required.update(
            {
                "phoronix-test-suite",
                "bpftool",
                "pts-nginx-guard",
                "pts-nginx-guard-python3",
                "pts-nginx-wrapper",
                "pts-nginx-server",
                "pts-nginx-wrk",
                "pts-nginx-profile-pre",
                "pts-nginx-profile-post",
                "pts-nginx-test-definition",
                "pts-nginx-config",
                "pts-nginx-mime-types",
                "pts-nginx-test-body",
                "pts-nginx-tls-cert",
                "pts-nginx-tls-key",
            }
        )
        if cell.condition == "xdp-filter":
            required.update({"xdp-filter", "xdp-loader"})
        elif cell.condition == "xdp-forward":
            required.update({"xdp-forward", "xdp-loader"})
        elif cell.condition == "sockfilter":
            required.add("sockfilter")
    require(required <= set(values), f"필요 dependency binary hash 누락: {sorted(required - set(values))}")
    selected = {label: values[label] for label in required}
    if required:
        require(
            required <= set(paths),
            f"필요 dependency canonical path 누락: {sorted(required - set(paths))}",
        )
    if prefix:
        prefixed = {
            label: digest
            for label, digest in values.items()
            if label.startswith(prefix)
        }
        require(bool(prefixed), "LMbench executable hash가 없음")
        paths = read_dependency_file_paths(path)
        require(
            set(prefixed) <= set(paths),
            "LMbench executable canonical path provenance 누락",
        )
        selected.update(prefixed)
    return selected


def collect_module_hashes(path: Path) -> dict[str, str]:
    module_dir = path / "modules"
    if not module_dir.is_dir():
        return {}
    hashes: dict[str, str] = {}
    for checksum in sorted(module_dir.glob("*.sha256")):
        lines = read_text(checksum).splitlines()
        require(len(lines) == 1, f"{checksum.name}: checksum 행 수 불일치")
        match = re.fullmatch(r"([0-9a-f]{64})  \S+", lines[0])
        require(bool(match), f"{checksum.name}: checksum 형식 불일치")
        assert match is not None
        hashes[checksum.stem] = match.group(1)
    return hashes


def read_kernel_config_values(path: Path) -> dict[str, str]:
    config_path = path / "kernel-config.gz"
    checksum_path = path / "kernel-config.gz.sha256"
    require(
        config_path.is_file() and not config_path.is_symlink(),
        "kernel-config.gz 누락 또는 symlink",
    )
    require(
        checksum_path.is_file() and not checksum_path.is_symlink(),
        "kernel-config.gz.sha256 누락 또는 symlink",
    )
    checksum_lines = read_text(checksum_path).splitlines()
    require(
        len(checksum_lines) == 1,
        "kernel-config.gz.sha256 행 수 불일치",
    )
    checksum_match = re.fullmatch(
        r"([0-9a-fA-F]{64}) [ *]kernel-config\.gz",
        checksum_lines[0],
    )
    require(bool(checksum_match), "kernel-config.gz.sha256 형식 불일치")
    assert checksum_match is not None
    require(
        checksum_match.group(1).lower() == sha256_file(config_path),
        "kernel-config.gz.sha256 digest 불일치",
    )
    try:
        with gzip.open(config_path, "rb") as handle:
            raw_config = handle.read(MAX_KERNEL_CONFIG_BYTES + 1)
        require(
            len(raw_config) <= MAX_KERNEL_CONFIG_BYTES,
            "kernel-config.gz 압축 해제 크기가 8MiB를 넘음",
        )
        raw_lines = raw_config.decode("utf-8", errors="strict").splitlines()
    except (OSError, EOFError, UnicodeError) as exc:
        invalid(f"kernel-config.gz 읽기 실패: {exc}")

    values: dict[str, str] = {}
    unset_pattern = re.compile(r"# (CONFIG_[A-Za-z0-9_]+) is not set")
    set_pattern = re.compile(r"(CONFIG_[A-Za-z0-9_]+)=(.*)")
    for number, raw in enumerate(raw_lines, 1):
        line = raw.strip()
        if not line or (line.startswith("#") and not line.startswith("# CONFIG_")):
            continue
        match = unset_pattern.fullmatch(line)
        if match:
            symbol, value = match.group(1), "n"
        else:
            match = set_pattern.fullmatch(line)
            require(bool(match), f"kernel-config.gz:{number}: 잘못된 CONFIG 행")
            assert match is not None
            symbol, value = match.groups()
        require(symbol not in values, f"kernel-config.gz:{number}: 중복 symbol {symbol}")
        values[symbol] = value

    require(len(values) >= 100, "kernel-config.gz CONFIG symbol 수가 비정상적으로 적음")
    require("CONFIG_64BIT" in values, "kernel-config.gz에 CONFIG_64BIT가 없음")
    return values


def validate_kernel_config_variant(path: Path, variant: str) -> None:
    expected = KERNEL_VARIANT_PTS_CONFIG.get(variant)
    require(expected is not None, f"알 수 없는 kernel variant: {variant}")
    values = read_kernel_config_values(path)
    assert expected is not None
    for symbol, should_be_enabled in expected.items():
        actual_value = values.get(symbol, "absent")
        is_enabled = actual_value in {"y", "m"}
        require(
            is_enabled == should_be_enabled,
            (
                f"kernel-config.gz {symbol}={actual_value}가 "
                f"{variant} contract의 "
                f"{'enabled(y/m)' if should_be_enabled else 'disabled'}와 다름"
            ),
        )


def normalized_kernel_config_hash(path: Path) -> str:
    values = read_kernel_config_values(path)
    canonical = "\n".join(
        f"{symbol}={value}"
        for symbol, value in sorted(values.items())
        if symbol not in KERNEL_CONFIG_COHORT_IGNORED
        and not symbol.startswith("CONFIG_LOCALVERSION")
        and not symbol.startswith("CONFIG_PTS")
    )
    require(bool(canonical), "정규화된 kernel config가 비어 있음")
    return hashlib.sha256((canonical + "\n").encode()).hexdigest()


def collect_config_hashes(
    path: Path, cell: Cell, resolved_config: dict[str, str]
) -> dict[str, str]:
    hashes = {"kernel-base-config": normalized_kernel_config_hash(path)}
    if cell.kind == "lmbench":
        configs = list(path.glob("CONFIG.*"))
        require(len(configs) == 1, "LMbench config cohort file 수 불일치")
        hashes["lmbench-config"] = sha256_file(configs[0])
    elif cell.kind == "micro" and cell.condition != "vfs":
        seconds = resolved_config["TRAFFIC_SECONDS"]
        hashes[f"ebpf-micro-{cell.condition}-traffic-seconds"] = hashlib.sha256(
            seconds.encode()
        ).hexdigest()
    elif cell.kind == "spec":
        config = path / "spec-config.cfg"
        require(config.is_file() and not config.is_symlink(), "SPEC spec-config.cfg 누락")
        hashes["spec-config"] = sha256_file(config)
        validation = read_text(path / "result-validation.txt")
        single_fields: dict[str, str] = {}
        for key in ("suitehash", "suitever", "toolset"):
            matches = re.findall(rf"^{key}=(.+)$", validation, re.MULTILINE)
            require(len(matches) == 1, f"SPEC {key} provenance가 정확히 하나가 아님")
            single_fields[key] = matches[0]
        hashes["spec-suitehash"] = single_fields["suitehash"]
        hashes["spec-suitever"] = hashlib.sha256(
            single_fields["suitever"].encode()
        ).hexdigest()
        hashes["spec-toolset"] = hashlib.sha256(
            single_fields["toolset"].encode()
        ).hexdigest()
        exehashes = re.findall(
            r"^exehash\[([0-9]{3}\.[A-Za-z0-9_]+)\]=([0-9a-f]{64})$",
            validation,
            re.MULTILINE,
        )
        require(
            len({benchmark for benchmark, _ in exehashes}) == len(exehashes),
            "SPEC benchmark exehash provenance 중복",
        )
        require(
            {benchmark for benchmark, _ in exehashes}
            == SPEC_INTEGER_BENCHMARKS,
            "SPEC benchmark exehash provenance 19개 집합 불일치",
        )
        for benchmark, digest in exehashes:
            hashes[f"spec-exehash/{benchmark}"] = digest
    return hashes


def validate_run_integrity(path: Path) -> None:
    require(path.is_dir() and not path.is_symlink(), "result directory가 없거나 symlink임")
    for entry in path.rglob("*"):
        relative = entry.relative_to(path).as_posix()
        require(not entry.is_symlink(), f"result 안에 symlink가 있음: {relative}")
        require(
            entry.is_dir() or entry.is_file(),
            f"result 안에 non-regular entry가 있음: {relative}",
        )
    status = parse_env(path / "run.status")
    require(status.get("status") == "completed", "run.status가 completed 아님")
    require(bool(status.get("started_at")), "run.status started_at 누락")
    require(bool(status.get("completed_at")), "run.status completed_at 누락")

    manifest_path = path / "result-files.sha256"
    lines = read_text(manifest_path).splitlines()
    listed: dict[str, str] = {}
    for number, raw in enumerate(lines, 1):
        match = re.fullmatch(r"([0-9a-fA-F]{64}) [ *](.+)", raw)
        require(bool(match), f"result-files.sha256:{number}: 잘못된 형식")
        assert match is not None
        digest, filename = match.groups()
        require(filename.startswith("./"), f"checksum 경로가 ./로 시작하지 않음: {filename}")
        canonical = filename[2:]
        rel = PurePosixPath(canonical)
        require(
            bool(canonical)
            and not rel.is_absolute()
            and all(part not in {"", ".", ".."} for part in rel.parts)
            and rel.as_posix() == canonical,
            f"checksum 경로가 canonical relative path가 아님: {filename}",
        )
        require(
            canonical not in listed,
            f"result-files.sha256에 중복 파일: {filename}",
        )
        target = path / Path(canonical)
        require(target.is_file() and not target.is_symlink(), f"checksum 파일 없음: {filename}")
        actual = sha256_file(target)
        require(actual == digest.lower(), f"checksum 불일치: {filename}")
        listed[canonical] = digest

    expected = {
        f"./{entry.relative_to(path).as_posix()}"
        for entry in path.rglob("*")
        if entry.is_file()
        and entry.relative_to(path).as_posix()
        not in {"run.status", "result-files.sha256"}
    }
    normalized = {f"./{filename}" for filename in listed}
    require(normalized == expected, "result-files.sha256의 파일 집합이 현재 result와 다름")


def validate_path_chain(root: Path, target: Path) -> None:
    lexical_root = root.absolute()
    lexical_target = target.absolute()
    require(
        lexical_target == lexical_root or lexical_target.is_relative_to(lexical_root),
        f"result path가 results root 밖임: {target}",
    )
    relative = lexical_target.relative_to(lexical_root)
    current = lexical_root
    chain = [lexical_root]
    for part in relative.parts:
        current /= part
        chain.append(current)
    for index, entry in enumerate(chain):
        require(not entry.is_symlink(), f"result path ancestor가 symlink임: {entry}")
        if entry.exists() and index < len(chain) - 1:
            require(entry.is_dir(), f"result path ancestor가 directory가 아님: {entry}")
    resolved_root = lexical_root.resolve(strict=False)
    resolved_target = lexical_target.resolve(strict=False)
    require(
        resolved_target == resolved_root
        or resolved_target.is_relative_to(resolved_root),
        f"resolved result path가 results root 밖임: {target}",
    )


def validate_standard_timestamp(name: str) -> None:
    require(bool(STANDARD_STAMP_RE.fullmatch(name)), f"표준 timestamp directory 형식 아님: {name}")
    try:
        datetime.strptime(name[:15], "%Y%m%d-%H%M%S")
    except ValueError:
        invalid(f"존재하지 않는 timestamp date/time: {name}")


def validate_context(path: Path, cell: Cell) -> tuple[str, str, dict[str, str]]:
    config = parse_env(path / "resolved-config.env")
    require(
        config.get("KERNEL_VARIANT") == cell.variant,
        f"kernel variant 불일치: {config.get('KERNEL_VARIANT', 'missing')}",
    )
    # Build labels are useful provenance when supplied, but older/recovered
    # completed results may not have them.  They do not decide PASS.
    kernel_label = config.get("KERNEL_BUILD_LABEL", "")
    uboot_label = config.get("UBOOT_BUILD_LABEL", "")

    metadata = parse_env(path / "metadata.txt")
    require(
        metadata.get("kernel_variant") == cell.variant,
        "metadata kernel_variant 불일치",
    )
    validate_kernel_config_variant(path, cell.variant)
    validate_dependency_metadata(cell, metadata)
    return kernel_label, uboot_label, config


def csv_rows(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    try:
        with path.open(newline="", errors="replace") as handle:
            reader = csv.DictReader(handle)
            require(reader.fieldnames is not None, f"{path.name}: CSV header 없음")
            header = list(reader.fieldnames)
            rows = list(reader)
    except OSError as exc:
        invalid(f"{path.name} 읽기 실패: {exc}")
    require(bool(rows), f"{path.name}: data row 없음")
    require(
        all(None not in row and all(value is not None for value in row.values()) for row in rows),
        f"{path.name}: malformed CSV row",
    )
    return header, rows


def validate_pts(path: Path, _cell: Cell, _config: dict[str, str]) -> None:
    validation = parse_env(path / "result-validation.txt")
    require(validation.get("validation") == "OK", "PTS validation=OK 누락")
    require(validation.get("iterations") == "1000", "PTS iterations가 1000이 아님")
    require(
        validation.get("primitive_format") == "OK",
        "PTS primitive_format=OK 누락",
    )
    require(
        validation.get("spreadsheet_rows") == "11",
        "PTS spreadsheet_rows가 11이 아님",
    )
    parsed_cycle_rows = positive_int(
        validation.get("parsed_cycle_rows", ""),
        "PTS parsed_cycle_rows",
    )
    available_rows = nonnegative_int(
        validation.get("available_rows", ""),
        "PTS available_rows",
    )
    missing_rows = nonnegative_int(
        validation.get("missing_rows", ""),
        "PTS missing_rows",
    )
    require(
        available_rows + missing_rows == 11,
        "PTS available_rows+missing_rows가 11이 아님",
    )
    missing_benchmarks = validation.get("missing_benchmarks", "")
    require(
        len(missing_benchmarks.split("|") if missing_benchmarks else [])
        == missing_rows,
        "PTS missing_benchmarks 수가 missing_rows와 다름",
    )
    matched = positive_int(validation.get("matched_lines", ""), "PTS matched_lines")
    dmesg_lines = read_text(path / "dmesg-new.log").splitlines()
    result_path = path / "primitive-result-lines.log"
    result_lines = read_text(result_path).splitlines()
    require(len(result_lines) == matched, "PTS matched_lines와 result line 수 불일치")
    require(
        parsed_cycle_rows <= matched,
        "PTS parsed_cycle_rows가 matched_lines보다 큼",
    )
    available = Counter(dmesg_lines)
    for line in result_lines:
        require(available[line] > 0, "primitive result line이 dmesg-new.log에 없음")
        available[line] -= 1
    formatter = (
        Path(__file__).resolve().parent
        / "pts-primitive"
        / "format-result.py"
    )
    regenerated_validation = run_current_validator(
        formatter,
        [str(result_path), "--validation"],
    )
    for marker in regenerated_validation.splitlines():
        require(
            has_line(path / "result-validation.txt", marker),
            f"PTS formatter validation marker 불일치: {marker}",
        )
    regenerated_summary = run_current_validator(
        formatter,
        [str(result_path)],
    )
    require(
        read_text(path / "summary.txt").strip()
        == regenerated_summary.strip(),
        "PTS summary.txt가 formatter의 raw 재요약과 다름",
    )


def validate_lmbench(path: Path, _cell: Cell, _config: dict[str, str]) -> None:
    status_path = path / "lmbench-git-status.txt"
    diff_path = path / "lmbench-src-memsize.diff"
    patch_path = (
        Path(__file__).resolve().parent
        / "dependencies"
        / "patches"
        / "lmbench-memsize-timeout.patch"
    )
    for provenance in (status_path, diff_path):
        require(
            provenance.is_file() and not provenance.is_symlink(),
            f"{provenance.name} 누락 또는 symlink",
        )
    require(
        read_text(status_path) == " M src/memsize.c\n",
        "LMbench git status가 의도한 src/memsize.c 단일 변경과 다름",
    )
    require(
        read_text(diff_path).rstrip("\n") + "\n"
        == read_text(patch_path).rstrip("\n") + "\n",
        "LMbench src/memsize.c diff가 pinned timeout patch와 다름",
    )
    validation = path / "result-validation.txt"
    require(has_line(validation, "validation=OK"), "LMbench validation=OK 누락")
    require(has_line(validation, "suite=lmbench-os"), "LMbench suite marker 누락")
    results = [entry for entry in (path / "results").rglob("*") if entry.is_file()]
    require(len(results) == 1, f"LMbench raw result 수가 1이 아님: {len(results)}")
    regenerated = run_current_validator(
        Path(__file__).resolve().parent / "lmbench" / "validate-result.py",
        [str(results[0])],
    )
    require(
        read_text(validation).strip() == regenerated.strip(),
        "LMbench stored validation이 현재 raw 재검증 출력과 다름",
    )
    regenerated_summary = run_current_validator(
        Path(__file__).resolve().parent / "lmbench" / "validate-result.py",
        [str(results[0]), "--summary"],
    )
    require(
        read_text(path / "summary.txt").strip() == regenerated_summary.strip(),
        "LMbench stored summary가 현재 raw 재요약과 다름",
    )
    require(bool(read_text(path / "lmbench.log", nonempty=False) is not None), "LMbench log 누락")
    configs = list(path.glob("CONFIG.*"))
    require(len(configs) == 1, f"LMbench CONFIG 수가 1이 아님: {len(configs)}")
    require("MB=512" in read_text(configs[0]).splitlines(), "LMbench MB=512 설정 누락")


def validate_spec(path: Path, _cell: Cell, config: dict[str, str]) -> None:
    validation = path / "result-validation.txt"
    for marker in (
        "suite=integer",
        "size=mixed",
        "tune=base",
        "copies=1",
        "rsf_count=2",
        "benchmarks_requested=19",
        "benchmarks_recorded=19",
        "validation=OK",
    ):
        require(has_line(validation, marker), f"SPEC marker 누락: {marker}")
    require(config.get("SPEC_TUNE") == "base", "SPEC_TUNE가 base 아님")
    require(config.get("SPEC_COPIES") == "1", "SPEC_COPIES가 1 아님")
    rsfs = sorted((path / "spec-result").rglob("*.rsf"))
    require(len(rsfs) == 3, f"SPEC RSF 수가 3이 아님: {len(rsfs)}")
    validator = Path(__file__).resolve().parent / "spec2017" / "validate-rsf.py"
    validator_args = [
        "--exclude-631",
        "mixed",
        "base",
        "1",
        *(str(rsf) for rsf in rsfs),
    ]
    regenerated = run_current_validator(
        validator,
        ["--format", "validation", *validator_args],
    )
    require(
        read_text(validation).strip() == regenerated.strip(),
        "SPEC stored validation이 현재 raw 재검증 출력과 다름",
    )
    runcpu_log = read_text(path / "runcpu.log", nonempty=False)
    exit_status = read_text(path / "runcpu.exit-status").strip()
    require(
        bool(re.fullmatch(r"[0-9]+", exit_status)),
        "SPEC runcpu exit status 형식 불일치",
    )
    summary_tsv_text = read_text(path / "summary.tsv")
    summary_tsv = summary_tsv_text.splitlines()
    require(
        summary_tsv[0]
        == "benchmark\tmode\tinput_size\tstatus\tratio\tratio_source"
        and len(summary_tsv) == 20,
        "SPEC summary.tsv 형식/행 수 불일치",
    )
    regenerated_tsv = run_current_validator(
        validator,
        ["--format", "tsv", *validator_args],
    )
    regenerated_text = run_current_validator(
        validator,
        ["--format", "text", *validator_args],
    )
    oom_detected = bool(
        re.search(
            r"out of memory|oom-kill|killed process [0-9]+|"
            r"cannot allocate memory",
            runcpu_log,
            flags=re.IGNORECASE,
        )
    )
    failed_match = re.search(
        r"(?m)^benchmarks_failed=([0-9]+)$", regenerated
    )
    require(failed_match is not None, "SPEC benchmark failure marker 누락")
    benchmark_failures = int(failed_match.group(1))
    reasons: list[str] = []
    if oom_detected:
        reasons.append("oom")
    if exit_status != "0":
        reasons.append(f"runcpu_exit_{exit_status}")
    if benchmark_failures:
        reasons.append(f"benchmark_failures_{benchmark_failures}")
    expected_health = "\n".join(
        (
            f"oom_detected={'yes' if oom_detected else 'no'}",
            f"runcpu_exit_status={exit_status}",
            f"benchmark_failures={benchmark_failures}",
            f"spec_run_proper={'no' if reasons else 'yes'}",
            f"reasons={','.join(reasons) if reasons else 'none'}",
        )
    )
    require(
        read_text(path / "oom-detection.txt").strip()
        == f"oom_detected={'yes' if oom_detected else 'no'}",
        "SPEC OOM detection marker가 runcpu.log와 다름",
    )
    require(
        read_text(path / "run-health.txt").strip() == expected_health,
        "SPEC run-health 판정이 log/RSF와 다름",
    )
    expected_text = regenerated_text.strip()
    if reasons:
        expected_text += (
            "\n\nWARNING: OOM 또는 benchmark 실행 오류가 감지되어 "
            "SPEC이 제대로 실행되지 않았습니다.\n"
            f"reasons={','.join(reasons)}"
        )
    require(
        summary_tsv_text.strip() == regenerated_tsv.strip(),
        "SPEC stored summary.tsv가 현재 raw 재요약과 다름",
    )
    require(
        read_text(path / "summary.txt").strip() == expected_text,
        "SPEC stored summary.txt가 현재 raw 재요약과 다름",
    )


def validate_module_evidence(path: Path, module: str) -> str:
    safe = module.replace("-", "_")
    modinfo_path = path / "modules" / f"{safe}.modinfo.txt"
    checksum_path = path / "modules" / f"{safe}.sha256"
    values: dict[str, list[str]] = {}
    for line in read_text(modinfo_path).splitlines():
        match = re.match(r"^([A-Za-z0-9_]+):\s*(.*)$", line)
        if match:
            values.setdefault(match.group(1), []).append(match.group(2).strip())
    for key in ("filename", "name", "vermagic"):
        require(
            len(values.get(key, [])) == 1 and bool(values[key][0]),
            f"{modinfo_path.name}: {key}가 정확히 하나가 아님",
        )
    filename = values["filename"][0]
    basename = Path(filename).name
    require(
        bool(
            re.fullmatch(
                rf"{re.escape(module)}\.ko(?:\.(?:xz|zst|gz))?",
                basename,
            )
        ),
        f"{modinfo_path.name}: module filename 불일치: {basename}",
    )
    require(values["name"][0] == safe, f"{modinfo_path.name}: module name 불일치")
    metadata = parse_env(path / "metadata.txt")
    uname_fields = metadata.get("uname", "").split()
    require(len(uname_fields) >= 3, "metadata uname에서 kernel release를 읽지 못함")
    require(
        values["vermagic"][0].split()[0] == uname_fields[2],
        f"{modinfo_path.name}: vermagic/kernel release 불일치",
    )
    checksum_lines = read_text(checksum_path).splitlines()
    require(len(checksum_lines) == 1, f"{checksum_path.name}: checksum 행 수 불일치")
    match = re.fullmatch(r"([0-9a-f]{64})  (\S+)", checksum_lines[0])
    require(bool(match), f"{checksum_path.name}: checksum 형식 불일치")
    assert match is not None
    require(match.group(2) == basename, f"{checksum_path.name}: basename 불일치")
    return match.group(1)


def validate_module_file_identity(path: Path, module: str) -> None:
    safe = module.replace("-", "_")
    identity_path = path / "modules" / f"{safe}.file-identity.env"
    require(
        identity_path.is_file() and not identity_path.is_symlink(),
        f"{identity_path.name} 누락 또는 symlink",
    )
    values = parse_env(identity_path)
    numeric_fields = {
        f"{phase}_{field}"
        for phase in ("pre", "post")
        for field in ("dev", "inode", "size", "mtime_ns")
    }
    expected_fields = {
        "module",
        "canonical_path",
        "identity_match",
        *numeric_fields,
    }
    require(
        set(values) == expected_fields,
        f"{identity_path.name}: field 집합 불일치",
    )
    require(values["module"] == module, f"{identity_path.name}: module 불일치")
    canonical_text = values["canonical_path"]
    canonical = PurePosixPath(canonical_text)
    require(
        canonical.is_absolute() and canonical.as_posix() == canonical_text,
        f"{identity_path.name}: canonical_path 형식 불일치",
    )
    require(
        bool(
            re.fullmatch(
                rf"{re.escape(module)}\.ko(?:\.(?:xz|zst|gz))?",
                canonical.name,
            )
        ),
        f"{identity_path.name}: canonical_path basename 불일치",
    )
    for field in numeric_fields:
        nonnegative_int(values[field], f"{identity_path.name}:{field}")
    for field in ("dev", "inode", "size", "mtime_ns"):
        require(
            values[f"pre_{field}"] == values[f"post_{field}"],
            f"{identity_path.name}: 측정 전후 {field} 불일치",
        )
    require(
        values["identity_match"] == "yes",
        f"{identity_path.name}: identity_match=yes 아님",
    )


def validate_deferred_executable_identity(
    path: Path, label: str, command: str
) -> None:
    identity_path = path / "executables" / f"{label}.file-identity.env"
    require(
        identity_path.is_file() and not identity_path.is_symlink(),
        f"{identity_path.name} 누락 또는 symlink",
    )
    values = parse_env(identity_path)
    require(
        set(values)
        == {
            "label",
            "command",
            "canonical_path",
            "pre_identity",
            "post_identity",
            "identity_match",
        },
        f"{identity_path.name}: field 집합 불일치",
    )
    require(values["label"] == label, f"{identity_path.name}: label 불일치")
    require(values["command"] == command, f"{identity_path.name}: command 불일치")
    canonical_text = values["canonical_path"]
    canonical = PurePosixPath(canonical_text)
    require(
        canonical.is_absolute() and canonical.as_posix() == canonical_text,
        f"{identity_path.name}: canonical_path 형식 불일치",
    )
    identity_re = re.compile(
        r"dev=([0-9]+) inode=([0-9]+) size=([0-9]+) "
        r"mtime_seconds=([0-9]+) mtime=(.+)"
    )
    match = identity_re.fullmatch(values["pre_identity"])
    require(bool(match), f"{identity_path.name}: pre_identity 형식 불일치")
    assert match is not None
    require(int(match.group(3)) > 0, f"{identity_path.name}: executable size가 0")
    require(
        values["post_identity"] == values["pre_identity"],
        f"{identity_path.name}: 측정 전후 executable identity 불일치",
    )
    require(
        values["identity_match"] == "yes",
        f"{identity_path.name}: identity_match=yes 아님",
    )
    paths = read_dependency_file_paths(path)
    require(
        paths.get(label) == canonical_text,
        f"{identity_path.name}: dependency canonical path와 불일치",
    )


FIO_HEADER = [
    "run",
    "device",
    "operation",
    "block_size",
    "bandwidth_kib_s",
    "latency_ns",
]


def validate_fio(path: Path, _cell: Cell, config: dict[str, str]) -> None:
    runs = positive_int(config.get("RUNS", ""), "RUNS")
    require(runs in {1, 3}, f"fio RUNS가 1 또는 3이 아님: {runs}")
    require(config.get("FIO_RUNTIME") == "30", "FIO_RUNTIME이 30이 아님")
    block_sizes = config.get("FIO_BS", "").split()
    require(
        block_sizes == ["4k", "16k", "64k", "256k", "1m"],
        f"FIO_BS 불일치: {block_sizes}",
    )
    expected_jobs = {
        f"{rw}_{block_size}"
        for rw in ("randread", "randwrite")
        for block_size in block_sizes
    }
    device_paths = {
        "dm-zero": "/dev/mapper/dmzero0",
        "null_blk": "/dev/nullb0",
    }
    expected_summary: dict[tuple[str, str, str], tuple[float, float]] = {}
    for device, device_path in device_paths.items():
        validate_module_evidence(path, device)
        parser = configparser.ConfigParser(interpolation=None, strict=True)
        try:
            with (path / f"{device}.fio").open(errors="replace") as handle:
                parser.read_file(handle)
        except (OSError, configparser.Error) as exc:
            invalid(f"{device}.fio parse 실패: {exc}")
        require(set(parser.sections()) == expected_jobs, f"{device}.fio section 집합 불일치")
        expected_keys = {
            "filename",
            "direct",
            "ioengine",
            "rw",
            "bs",
            "iodepth",
            "numjobs",
            "time_based",
            "runtime",
            "group_reporting",
            "stonewall",
        }
        for job_name in expected_jobs:
            operation, block_size = job_name.split("_", 1)
            section = parser[job_name]
            require(set(section) == expected_keys, f"{device}.fio [{job_name}] option 집합 불일치")
            expected_options = {
                "filename": device_path,
                "direct": "1",
                "ioengine": "libaio",
                "rw": operation,
                "bs": block_size,
                "iodepth": "1",
                "numjobs": "1",
                "time_based": "1",
                "runtime": "30",
                "group_reporting": "1",
                "stonewall": "1",
            }
            require(
                all(section[key] == value for key, value in expected_options.items()),
                f"{device}.fio [{job_name}] paper option 불일치",
            )
        header, rows = csv_rows(path / f"{device}-summary.csv")
        require(header == FIO_HEADER, f"{device} summary header 불일치")
        require(len(rows) == runs * len(expected_jobs), f"{device} summary row 수 불일치")
        observed: Counter[tuple[int, str]] = Counter()
        summary_metrics: dict[tuple[int, str], dict[str, float]] = {}
        for row in rows:
            run = positive_int(row["run"], f"{device}.run")
            require(run <= runs, f"{device}.run 범위 초과")
            operation = row["operation"]
            block_size = row["block_size"]
            job = f"{operation}_{block_size}"
            require(job in expected_jobs, f"{device} job 불일치: {job}")
            require(row["device"] == device, f"{device} device column 불일치")
            observed[(run, job)] += 1
            metrics = {
                key: finite_number(row[key], f"{device}.{key}")
                for key in ("bandwidth_kib_s", "latency_ns")
            }
            summary_metrics[(run, job)] = metrics
            require(metrics["bandwidth_kib_s"] > 0, f"{job} bandwidth가 0")
            require(metrics["latency_ns"] > 0, f"{job} latency가 0")
        require(
            observed == Counter((run, job) for run in range(1, runs + 1) for job in expected_jobs),
            f"{device} run/job 조합 불일치",
        )
        for run in range(1, runs + 1):
            raw = path / f"{device}-run{run}.json"
            try:
                payload = json.loads(read_text(raw))
            except json.JSONDecodeError as exc:
                invalid(f"{raw.name}: JSON parse 실패: {exc}")
            jobs = payload.get("jobs") if isinstance(payload, dict) else None
            require(isinstance(jobs, list) and len(jobs) == len(expected_jobs), f"{raw.name}: fio job 수 불일치")
            assert isinstance(jobs, list)
            raw_names: set[str] = set()
            for job in jobs:
                require(isinstance(job, dict), f"{raw.name}: fio job object 아님")
                name = job.get("jobname")
                require(name in expected_jobs, f"{raw.name}: 예상 밖 fio job {name!r}")
                raw_names.add(name)
                require(job.get("error", 0) == 0, f"{raw.name}: fio job error")
                side = "read" if str(name).startswith("randread_") else "write"
                stats = job.get(side)
                require(
                    isinstance(stats, dict) and stats.get("io_bytes", 0) > 0,
                    f"{raw.name}: {name} I/O가 0",
                )
                read_stats = job.get("read")
                write_stats = job.get("write")
                require(
                    isinstance(read_stats, dict) and isinstance(write_stats, dict),
                    f"{raw.name}: {name} read/write stats 누락",
                )
                assert isinstance(read_stats, dict) and isinstance(write_stats, dict)
                read_lat = read_stats.get("lat_ns", {})
                write_lat = write_stats.get("lat_ns", {})
                require(
                    isinstance(read_lat, dict) and isinstance(write_lat, dict),
                    f"{raw.name}: {name} latency stats 형식 불일치",
                )
                side_stats = read_stats if side == "read" else write_stats
                side_lat = read_lat if side == "read" else write_lat
                raw_metrics = {
                    "bandwidth_kib_s": finite_json_number(
                        side_stats.get("bw", 0),
                        f"{raw.name}.{name}.{side}.bw",
                        positive=True,
                    ),
                    "latency_ns": finite_json_number(
                        side_lat.get("mean", 0),
                        f"{raw.name}.{name}.{side}.lat_ns.mean",
                        positive=True,
                    ),
                }
                expected_metrics = summary_metrics[(run, str(name))]
                require(
                    all(
                        math.isclose(
                            raw_metrics[key],
                            expected_metrics[key],
                            rel_tol=1e-9,
                            abs_tol=1e-9,
                        )
                        for key in raw_metrics
                    ),
                    f"{raw.name}: {name} raw/summary 성능 값 불일치",
                )
            require(raw_names == expected_jobs, f"{raw.name}: fio raw job 집합 불일치")
        for job in expected_jobs:
            operation, block_size = job.split("_", 1)
            expected_summary[(device, operation, block_size)] = (
                sum(
                    summary_metrics[(run, job)]["bandwidth_kib_s"]
                    for run in range(1, runs + 1)
                )
                / runs
                / 1024,
                sum(
                    summary_metrics[(run, job)]["latency_ns"]
                    for run in range(1, runs + 1)
                )
                / runs,
            )

    summary_lines = read_text(path / "summary.txt").splitlines()
    require(
        len(summary_lines) == len(expected_summary) + 2,
        "fio summary.txt 행 수 불일치",
    )
    require(
        summary_lines[0] == f"FIO latency (mean of {runs} runs; lower is better)",
        "fio summary.txt title 불일치",
    )
    require(
        summary_lines[1].split()
        == ["device", "operation", "block", "latency_ns"],
        "fio summary.txt header 불일치",
    )
    observed_summary: dict[tuple[str, str, str], float] = {}
    for number, line in enumerate(summary_lines[2:], 3):
        fields = line.split()
        require(len(fields) == 4, f"fio summary.txt:{number}: column 수 불일치")
        key = (fields[0], fields[1], fields[2])
        require(key in expected_summary, f"fio summary.txt:{number}: 예상 밖 row {key}")
        require(key not in observed_summary, f"fio summary.txt:{number}: 중복 row {key}")
        observed_summary[key] = finite_number(
            fields[3], f"fio summary.txt:{number}:latency", positive=True
        )
    require(
        set(observed_summary) == set(expected_summary),
        "fio summary.txt device/operation/block 집합 불일치",
    )
    for key, expected in expected_summary.items():
        observed_value = observed_summary[key]
        require(
            math.isclose(
                observed_value, expected[1], rel_tol=0, abs_tol=0.00051
            ),
            f"fio summary.txt raw 평균 불일치: {key}",
        )


LOAD_HEADER = ["module", "iteration", "load_ns", "unload_ns"]


def validate_load(path: Path, _cell: Cell, _config: dict[str, str]) -> None:
    expected_modules = {"veth", "null_blk", "dm-zero"}
    header, rows = csv_rows(path / "summary.csv")
    require(header == LOAD_HEADER, "module-load summary header 불일치")
    require(len(rows) == len(expected_modules) * 101, "module-load row 수 불일치")
    observed: Counter[tuple[str, int]] = Counter()
    raw_metrics: dict[str, dict[str, list[int]]] = {
        module: {"load": [], "unload": []}
        for module in expected_modules
    }
    for row in rows:
        module = row["module"]
        require(module in expected_modules, f"예상 밖 module: {module}")
        iteration = positive_int(row["iteration"], "module iteration")
        require(iteration <= 101, "module iteration 범위 초과")
        load_ns = positive_int(row["load_ns"], "load_ns")
        unload_ns = positive_int(row["unload_ns"], "unload_ns")
        raw_metrics[module]["load"].append(load_ns)
        raw_metrics[module]["unload"].append(unload_ns)
        observed[(module, iteration)] += 1
    require(
        observed
        == Counter((module, iteration) for module in expected_modules for iteration in range(1, 102)),
        "module/iteration 조합 불일치",
    )
    for module in expected_modules:
        validate_module_evidence(path, module)
        validate_module_file_identity(path, module)
    for label, command in (
        ("module-load-python3", "python3"),
        ("module-load-bash", "bash"),
        ("module-load-modprobe", "modprobe"),
        ("module-load-rmmod", "rmmod"),
    ):
        validate_deferred_executable_identity(path, label, command)

    summary_lines = read_text(path / "summary.txt").splitlines()
    require(
        len(summary_lines) == len(expected_modules) + 2,
        "module-load summary.txt 행 수 불일치",
    )
    require(
        summary_lines[0]
        == "Module load/unload latency (mean of 101 iterations; lower is better)",
        "module-load summary.txt title 불일치",
    )
    require(
        summary_lines[1].split()
        == ["module", "samples", "avg_load_ns", "avg_unload_ns"],
        "module-load summary.txt header 불일치",
    )
    summary_metrics: dict[str, tuple[int, float, float]] = {}
    for number, line in enumerate(summary_lines[2:], 3):
        fields = line.split()
        require(
            len(fields) == 4,
            f"module-load summary.txt:{number}: column 수 불일치",
        )
        module = fields[0]
        require(
            module in expected_modules,
            f"module-load summary.txt:{number}: 예상 밖 module {module}",
        )
        require(
            module not in summary_metrics,
            f"module-load summary.txt:{number}: 중복 module {module}",
        )
        summary_metrics[module] = (
            positive_int(fields[1], f"module-load summary.txt:{number}:samples"),
            finite_number(
                fields[2],
                f"module-load summary.txt:{number}:avg_load_ns",
                positive=True,
            ),
            finite_number(
                fields[3],
                f"module-load summary.txt:{number}:avg_unload_ns",
                positive=True,
            ),
        )
    require(
        set(summary_metrics) == expected_modules,
        "module-load summary.txt module 집합 불일치",
    )
    for module in expected_modules:
        samples, avg_load, avg_unload = summary_metrics[module]
        require(samples == 101, f"module-load summary.txt {module} samples 불일치")
        expected_load = sum(raw_metrics[module]["load"]) / samples
        expected_unload = sum(raw_metrics[module]["unload"]) / samples
        require(
            math.isclose(avg_load, expected_load, rel_tol=0, abs_tol=0.00051)
            and math.isclose(
                avg_unload,
                expected_unload,
                rel_tol=0,
                abs_tol=0.00051,
            ),
            f"module-load summary.txt {module} raw 평균 불일치",
        )


MEMTIER_HEADER = [
    "run",
    "set_ops_sec",
    "set_latency_ms",
    "get_ops_sec",
    "get_latency_ms",
]


def validate_memtier_summary(
    path: Path,
    config: dict[str, str],
    *,
    allowed_runs: frozenset[int] = frozenset({1, 3}),
) -> tuple[int, int, int]:
    runs = positive_int(config.get("RUNS", ""), "RUNS")
    require(
        runs in allowed_runs,
        f"memtier RUNS가 {sorted(allowed_runs)} 중 하나가 아님: {runs}",
    )
    threads = positive_int(config.get("MEMTIER_THREADS", ""), "MEMTIER_THREADS")
    clients = positive_int(config.get("MEMTIER_CLIENTS", ""), "MEMTIER_CLIENTS")
    requests = positive_int(config.get("MEMTIER_REQUESTS", ""), "MEMTIER_REQUESTS")
    require(threads == 4, f"MEMTIER_THREADS가 4가 아님: {threads}")
    require(clients == 50, f"MEMTIER_CLIENTS가 50이 아님: {clients}")
    require(requests == 10_000, f"MEMTIER_REQUESTS가 10000이 아님: {requests}")
    require(
        config.get("MEMTIER_DATA_SIZE") == "32",
        f"MEMTIER_DATA_SIZE가 32가 아님: {config.get('MEMTIER_DATA_SIZE', 'missing')}",
    )
    require(
        config.get("MEMCACHED_PORT") == "11211",
        f"MEMCACHED_PORT가 11211이 아님: {config.get('MEMCACHED_PORT', 'missing')}",
    )
    ratio = config.get("MEMTIER_RATIO", "")
    require(ratio == "1:10", f"MEMTIER_RATIO가 1:10이 아님: {ratio or 'missing'}")
    match = re.fullmatch(r"([0-9]+):([0-9]+)", ratio)
    require(bool(match), "MEMTIER_RATIO 형식 불일치")
    assert match is not None
    set_ratio, get_ratio = map(int, match.groups())
    require(set_ratio + get_ratio > 0, "MEMTIER_RATIO 합이 0")
    expected_ops = threads * clients * requests
    ratio_limit = threads * clients * (set_ratio + get_ratio)

    header, rows = csv_rows(path / "summary.csv")
    require(header == MEMTIER_HEADER, "memtier summary header 불일치")
    require(len(rows) == runs, f"memtier summary row 수 불일치: {len(rows)}")
    observed_runs: Counter[int] = Counter()
    sum_sets = 0
    sum_gets = 0
    csv_performance: dict[int, dict[str, float]] = {}
    for row in rows:
        run = positive_int(row["run"], "memtier run")
        require(run <= runs, "memtier run 범위 초과")
        observed_runs[run] += 1
        csv_performance[run] = {
            key: finite_number(row[key], key, positive=True)
            for key in (
                "set_ops_sec",
                "set_latency_ms",
                "get_ops_sec",
                "get_latency_ms",
            )
        }
        raw = path / f"run-{run}.json"
        try:
            payload = json.loads(read_text(raw))
            totals = payload["ALL STATS"]["Totals"]
            set_stats = payload["ALL STATS"]["Sets"]
            get_stats = payload["ALL STATS"]["Gets"]
            sets = set_stats["Count"]
            gets = get_stats["Count"]
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            invalid(f"{raw.name}: memtier JSON 형식 불일치: {exc}")
        require(totals.get("Count") == expected_ops, f"{raw.name}: raw total 불일치")
        require(
            isinstance(sets, int) and not isinstance(sets, bool) and sets >= 0,
            f"{raw.name}: raw SET count 불일치",
        )
        require(
            isinstance(gets, int) and not isinstance(gets, bool) and gets >= 0,
            f"{raw.name}: raw GET count 불일치",
        )
        require(sets + gets == expected_ops, f"{raw.name}: raw SET/GET 합 불일치")
        require(
            abs(sets * get_ratio - gets * set_ratio) <= ratio_limit,
            "memtier SET:GET ratio 불일치",
        )
        require(totals.get("Connection Errors", 0) == 0, f"{raw.name}: raw connection error")
        raw_performance = {
            "set_ops_sec": finite_json_number(
                set_stats.get("Ops/sec"),
                f"{raw.name}.Sets.Ops/sec",
                positive=True,
            ),
            "set_latency_ms": finite_json_number(
                set_stats.get("Average Latency"),
                f"{raw.name}.Sets.Average Latency",
                positive=True,
            ),
            "get_ops_sec": finite_json_number(
                get_stats.get("Ops/sec"),
                f"{raw.name}.Gets.Ops/sec",
                positive=True,
            ),
            "get_latency_ms": finite_json_number(
                get_stats.get("Average Latency"),
                f"{raw.name}.Gets.Average Latency",
                positive=True,
            ),
        }
        require(
            all(
                math.isclose(
                    raw_performance[key],
                    finite_number(row[key], key),
                    rel_tol=1e-9,
                    abs_tol=1e-9,
                )
                for key in raw_performance
            ),
            f"{raw.name}: raw/summary 성능 값 불일치",
        )
        sum_sets += sets
        sum_gets += gets
    require(observed_runs == Counter(range(1, runs + 1)), "memtier run 집합 불일치")

    summary_lines = read_text(path / "summary.txt").splitlines()
    require(len(summary_lines) == 4, "memtier summary.txt 행 수 불일치")
    require(
        summary_lines[0]
        == f"Memcached SET/GET latency (mean of {runs} runs; lower is better)",
        "memtier summary.txt title 불일치",
    )
    require(
        summary_lines[1].split() == ["operation", "latency_ms"],
        "memtier summary.txt header 불일치",
    )
    summary_metrics: dict[str, float] = {}
    for number, line in enumerate(summary_lines[2:], 3):
        fields = line.split()
        require(
            len(fields) == 2,
            f"memtier summary.txt:{number}: column 수 불일치",
        )
        operation = fields[0]
        require(
            operation in {"SET", "GET"},
            f"memtier summary.txt:{number}: 예상 밖 operation {operation}",
        )
        require(
            operation not in summary_metrics,
            f"memtier summary.txt:{number}: 중복 operation {operation}",
        )
        summary_metrics[operation] = finite_number(
            fields[1],
            f"memtier summary.txt:{number}:latency_ms",
            positive=True,
        )
    require(
        set(summary_metrics) == {"SET", "GET"},
        "memtier summary.txt operation 집합 불일치",
    )
    expected_summary = {
        "SET": sum(values["set_latency_ms"] for values in csv_performance.values()) / runs,
        "GET": sum(values["get_latency_ms"] for values in csv_performance.values()) / runs,
    }
    for operation, expected in expected_summary.items():
        observed = summary_metrics[operation]
        require(
            math.isclose(observed, expected, rel_tol=0, abs_tol=0.00051),
            f"memtier summary.txt {operation} raw 평균 불일치",
        )
    return sum_sets, sum_gets, runs * expected_ops


def validate_memtier(path: Path, _cell: Cell, config: dict[str, str]) -> None:
    validate_module_evidence(path, "veth")
    require(
        config.get("MEMCACHED_MEMORY_MB") == "256",
        f"MEMCACHED_MEMORY_MB가 256이 아님: {config.get('MEMCACHED_MEMORY_MB', 'missing')}",
    )
    validate_memtier_summary(path, config)
    read_text(path / "cleanup.env")
    read_text(path / "lsmod-after-cleanup.txt", nonempty=False)


MICRO_HEADER = [
    "condition",
    "run",
    "prog_name",
    "prog_id",
    "run_time_ns",
    "run_cnt",
]
MICRO_PROGRAMS = {
    "xdp-filter": {"xdpfilt_alw_all"},
    "xdp-forward": {"xdp_fwd_fib_full"},
    "sockfilter": {"socket_handler"},
    "vfs": {"vfs_do_entry", "vfs_do_exit"},
}


def bpf_integer(value: object, label: str, *, positive: bool = False) -> int:
    require(
        isinstance(value, int) and not isinstance(value, bool),
        f"{label}가 integer가 아님",
    )
    assert isinstance(value, int)
    require(value >= (1 if positive else 0), f"{label} 범위가 잘못됨: {value}")
    return value


def load_bpf_program_list(path: Path) -> list[dict[str, object]]:
    try:
        payload = json.loads(read_text(path))
    except json.JSONDecodeError as exc:
        invalid(f"{path.name}: JSON parse 실패: {exc}")
    require(isinstance(payload, list), f"{path.name}: bpftool prog show JSON array가 아님")
    programs: list[dict[str, object]] = []
    ids: set[int] = set()
    assert isinstance(payload, list)
    for index, item in enumerate(payload):
        require(isinstance(item, dict), f"{path.name}[{index}]: program object가 아님")
        assert isinstance(item, dict)
        prog_id = bpf_integer(item.get("id"), f"{path.name}[{index}].id", positive=True)
        require(prog_id not in ids, f"{path.name}: 중복 BPF program ID {prog_id}")
        require(isinstance(item.get("name"), str), f"{path.name}[{index}].name 누락")
        ids.add(prog_id)
        programs.append(item)
    return programs


def load_single_bpf_stat(path: Path) -> dict[str, object]:
    try:
        payload = json.loads(read_text(path))
    except json.JSONDecodeError as exc:
        invalid(f"{path.name}: JSON parse 실패: {exc}")
    if isinstance(payload, list):
        require(len(payload) == 1, f"{path.name}: BPF program이 정확히 하나가 아님")
        payload = payload[0]
    require(isinstance(payload, dict), f"{path.name}: BPF program object가 아님")
    assert isinstance(payload, dict)
    bpf_integer(payload.get("id"), f"{path.name}.id", positive=True)
    has_runtime = "run_time_ns" in payload
    has_count = "run_cnt" in payload
    require(
        has_runtime == has_count,
        f"{path.name}: run_time_ns/run_cnt 중 한 필드만 존재함",
    )
    if has_runtime:
        bpf_integer(payload.get("run_time_ns"), f"{path.name}.run_time_ns")
        bpf_integer(payload.get("run_cnt"), f"{path.name}.run_cnt")
    else:
        # bpftool omits both zero-valued fields before a program's first run.
        payload["run_time_ns"] = 0
        payload["run_cnt"] = 0
    return payload


def assert_bpf_measurement_snapshot(
    path: Path, expected_targets: dict[str, int]
) -> list[dict[str, object]]:
    programs = load_bpf_program_list(path)
    observed = {
        name: {
            bpf_integer(program["id"], f"{path.name}.{name}.id", positive=True)
            for program in programs
            if program.get("name") == name
        }
        for name in BENCH_BPF_PROGRAMS
    }
    expected = {
        name: ({expected_targets[name]} if name in expected_targets else set())
        for name in BENCH_BPF_PROGRAMS
    }
    require(observed == expected, f"{path.name}: benchmark BPF target ID 집합 불일치")
    return programs


def assert_bpf_targets_cleaned(path: Path, target_ids: set[int]) -> None:
    programs = load_bpf_program_list(path)
    remaining = {
        bpf_integer(program["id"], f"{path.name}.id", positive=True)
        for program in programs
    } & target_ids
    require(not remaining, f"{path.name}: cleanup 후 target ID가 남음: {sorted(remaining)}")


def validate_tcp_listener_provenance(path: Path) -> None:
    provenance = path / "tcp-listener.env"
    require(
        provenance.is_file() and not provenance.is_symlink(),
        "tcp-listener.env 누락 또는 symlink",
    )
    values = parse_env(provenance)
    require(
        set(values)
        == {
            "label",
            "owner_pids",
            "port",
            "canonical_path",
            "endpoints",
            "pre_identity",
            "post_endpoints",
            "post_identity",
            "identity_match",
        },
        "tcp-listener.env field 집합 불일치",
    )
    require(values["label"] == "netserver-listener", "listener label 불일치")
    require(
        bool(re.fullmatch(r"[1-9][0-9]*(?:,[1-9][0-9]*)*", values["owner_pids"])),
        "listener owner PID 형식 불일치",
    )
    require(values["port"] == "12865", "netserver listener port가 12865가 아님")
    canonical_text = values["canonical_path"]
    canonical = PurePosixPath(canonical_text)
    require(
        canonical.is_absolute() and canonical.as_posix() == canonical_text,
        "listener canonical path 형식 불일치",
    )
    require(bool(values["endpoints"]) and bool(values["post_endpoints"]), "listener endpoint 누락")
    require(
        values["pre_identity"] == values["post_identity"],
        "측정 전후 listener executable identity 불일치",
    )
    require(values["identity_match"] == "yes", "listener identity_match=yes 아님")
    dependency_paths = read_dependency_file_paths(path)
    require(
        dependency_paths.get("netserver-listener") == canonical_text,
        "listener dependency canonical path 불일치",
    )


def validate_micro(path: Path, cell: Cell, config: dict[str, str]) -> None:
    runs = positive_int(config.get("RUNS", ""), "RUNS")
    require(runs in {1, 3, 100, 1000}, f"eBPF micro RUNS가 1, 3, 100, 1000 중 하나가 아님: {runs}")
    traffic_seconds = config.get("TRAFFIC_SECONDS", "")
    require(
        bool(re.fullmatch(r"[1-9][0-9]{0,8}", traffic_seconds)),
        "eBPF micro TRAFFIC_SECONDS가 1 이상 9자리 이하의 정수가 아님",
    )
    expected_config = {
        "NET_IFACE": "lo",
        "NET_PEER": "127.0.0.1",
        "XDP_MODE": "skb",
        "VFS_READ_COUNT": "100000",
    }
    for key, expected_value in expected_config.items():
        require(
            config.get(key) == expected_value,
            f"eBPF micro {key} 불일치: {config.get(key, 'missing')}",
        )
    if cell.condition == "xdp-forward":
        require(config.get("FORWARD_IFACES") == "lo", "FORWARD_IFACES가 lo가 아님")
    if cell.condition != "vfs":
        expected_command = ["netperf", "-H", "127.0.0.1", "-t", "TCP_STREAM", "-l", traffic_seconds]
        for repeat in range(1, runs + 1):
            command = path / f"workload-run-{repeat}.command"
            # Older 30-second artifacts may not have a command snapshot.
            if traffic_seconds != "30" or command.exists():
                require(
                    shlex.split(read_text(command)) == expected_command,
                    f"{command.name}: netperf 명령과 TRAFFIC_SECONDS 불일치",
                )
    expected_programs = MICRO_PROGRAMS[cell.condition]
    header, rows = csv_rows(path / "summary.csv")
    require(header == MICRO_HEADER, "eBPF micro summary header 불일치")
    require(len(rows) == runs * len(expected_programs), "eBPF micro row 수 불일치")
    observed: Counter[tuple[int, str]] = Counter()
    runtime_deltas: dict[tuple[int, str], int] = {}
    count_deltas: dict[tuple[int, str], int] = {}
    for row in rows:
        require(row["condition"] == cell.condition, "eBPF micro condition 불일치")
        run = positive_int(row["run"], "micro run")
        require(run <= runs, "micro run 범위 초과")
        program = row["prog_name"]
        require(program in expected_programs, f"예상 밖 BPF program: {program}")
        positive_int(row["prog_id"], "prog_id")
        delta_time = positive_int(row["run_time_ns"], "run_time_ns")
        delta_count = positive_int(row["run_cnt"], "run_cnt")
        observed[(run, program)] += 1
        runtime_deltas[(run, program)] = delta_time
        count_deltas[(run, program)] = delta_count
    require(
        observed
        == Counter((run, program) for run in range(1, runs + 1) for program in expected_programs),
        "micro run/program 조합 불일치",
    )
    summary_lines = read_text(path / "summary.txt").splitlines()
    if runs >= 100:
        split_at = len(expected_programs) + 2
        validate_micro_repetition_stats(
            path, cell.condition, runs, runtime_deltas, count_deltas, summary_lines[split_at:]
        )
        summary_lines = summary_lines[:split_at]
    require(
        len(summary_lines) == len(expected_programs) + 2,
        "eBPF micro summary.txt 행 수 불일치",
    )
    require(
        summary_lines[0]
        == (
            "eBPF Micro mean call cost (sum of workload deltas; "
            "ns_per_call=sum(run_time_ns)/sum(run_cnt), "
            "3 decimals round-half-up)"
        ),
        "eBPF micro summary.txt title 불일치",
    )
    require(
        summary_lines[1].split()
        == [
            "benchmark",
            "samples",
            "run_time_ns",
            "run_cnt",
            "ns_per_call",
        ],
        "eBPF micro summary.txt header 불일치",
    )
    benchmark_programs = {
        (program if cell.condition == "vfs" else cell.condition): program
        for program in expected_programs
    }
    text_metrics: dict[str, tuple[int, int, int, str]] = {}
    for number, line in enumerate(summary_lines[2:], 3):
        fields = line.split()
        require(
            len(fields) == 5,
            f"eBPF micro summary.txt:{number}: column 수 불일치",
        )
        benchmark = fields[0]
        require(
            benchmark in benchmark_programs,
            f"eBPF micro summary.txt:{number}: 예상 밖 benchmark {benchmark}",
        )
        program = benchmark_programs[benchmark]
        require(
            program not in text_metrics,
            f"eBPF micro summary.txt:{number}: 중복 program {program}",
        )
        samples = positive_int(
            fields[1], f"eBPF micro summary.txt:{number}:samples"
        )
        text_runtime = positive_int(
            fields[2],
            f"eBPF micro summary.txt:{number}:run_time_ns",
        )
        text_count = positive_int(
            fields[3],
            f"eBPF micro summary.txt:{number}:run_cnt",
        )
        require(
            bool(re.fullmatch(r"[0-9]+\.[0-9]{3}", fields[4])),
            f"eBPF micro summary.txt:{number}:ns_per_call 정밀도 불일치",
        )
        finite_number(
            fields[4],
            f"eBPF micro summary.txt:{number}:ns_per_call",
            positive=True,
        )
        text_metrics[program] = (samples, text_runtime, text_count, fields[4])
    require(
        set(text_metrics) == expected_programs,
        "eBPF micro summary.txt program 집합 불일치",
    )
    for program in expected_programs:
        total_runtime = sum(
            runtime_deltas[(run, program)] for run in range(1, runs + 1)
        )
        total_count = sum(
            count_deltas[(run, program)] for run in range(1, runs + 1)
        )
        require(
            text_metrics[program]
            == (
                runs,
                total_runtime,
                total_count,
                format_micro_ns_per_call(total_runtime, total_count),
            ),
            "eBPF micro summary.txt counter/ratio가 summary.csv 합산 재계산값과 다름",
        )
    if cell.condition == "vfs":
        reads = positive_int(config.get("VFS_READ_COUNT", ""), "VFS_READ_COUNT")
        for run in range(1, runs + 1):
            entry = count_deltas[(run, "vfs_do_entry")]
            exit_count = count_deltas[(run, "vfs_do_exit")]
            require(entry >= reads and exit_count >= reads, "VFS 호출 수가 workload보다 작음")
            require(abs(entry - exit_count) <= reads / 100, "VFS entry/exit 차이가 1% 초과")
    targets_header, targets = csv_rows(path / "targets.csv")
    require(targets_header == ["prog_name", "prog_id"], "targets.csv header 불일치")
    require({row["prog_name"] for row in targets} == expected_programs, "targets program 집합 불일치")
    require(len(targets) == len(expected_programs), "targets row 수 불일치")
    target_ids = {
        row["prog_name"]: positive_int(row["prog_id"], "target prog_id")
        for row in targets
    }
    require(len(set(target_ids.values())) == len(target_ids), "targets.csv BPF ID 중복")
    for row in rows:
        require(
            positive_int(row["prog_id"], "summary prog_id")
            == target_ids[row["prog_name"]],
            "summary/targets BPF program ID 불일치",
        )
        before_raw = (
            path
            / f"run-{row['run']}-{row['prog_name']}-{row['prog_id']}-before.json"
        )
        after_raw = (
            path
            / f"run-{row['run']}-{row['prog_name']}-{row['prog_id']}-after.json"
        )
        before_program = load_single_bpf_stat(before_raw)
        after_program = load_single_bpf_stat(after_raw)
        prog_id = positive_int(row["prog_id"], "summary prog_id")
        require(
            bpf_integer(before_program.get("id"), f"{before_raw.name}.id") == prog_id
            and bpf_integer(after_program.get("id"), f"{after_raw.name}.id") == prog_id,
            "before/after BPF ID와 summary 불일치",
        )
        before_time = bpf_integer(
            before_program.get("run_time_ns"),
            f"{before_raw.name}.run_time_ns",
        )
        after_time = bpf_integer(
            after_program.get("run_time_ns"),
            f"{after_raw.name}.run_time_ns",
        )
        before_count = bpf_integer(
            before_program.get("run_cnt"),
            f"{before_raw.name}.run_cnt",
        )
        after_count = bpf_integer(
            after_program.get("run_cnt"),
            f"{after_raw.name}.run_cnt",
        )
        key = (positive_int(row["run"], "micro run"), row["prog_name"])
        require(
            after_time - before_time == runtime_deltas[key]
            and after_count - before_count == count_deltas[key],
            "before/after bpftool runtime/count delta와 summary 불일치",
        )
    stats = parse_env(path / "bpf-stats.env")
    require(stats.get("measurement") == "1", "micro bpf stats measurement가 1 아님")
    if cell.condition in {"xdp-filter", "xdp-forward", "sockfilter"}:
        validate_tcp_listener_provenance(path)
    assert_bpf_measurement_snapshot(path / "measurement-end.json", target_ids)
    assert_bpf_targets_cleaned(path / "cleaned.json", set(target_ids.values()))


def validate_micro_repetition_stats(
    path: Path,
    condition: str,
    runs: int,
    runtime_deltas: dict[tuple[int, str], int],
    count_deltas: dict[tuple[int, str], int],
    text_lines: list[str],
) -> None:
    header, rows = csv_rows(path / "repetition-stats.csv")
    require(
        header == ["benchmark", "samples", "mean_ns_per_call", "stddev_ns_per_call"],
        "micro repetition-stats.csv header 불일치",
    )
    require(
        len(text_lines) >= 3
        and text_lines[0] == ""
        and text_lines[1] == "eBPF Micro workload statistics (ns/call; sample stddev, n-1)"
        and text_lines[2].split() == header,
        "micro summary.txt 반복 통계 header 불일치",
    )
    require(
        [line.split() for line in text_lines[3:]] == [list(row.values()) for row in rows],
        "micro summary.txt와 repetition-stats.csv 불일치",
    )
    programs = {
        program if condition == "vfs" else condition: program
        for program in MICRO_PROGRAMS[condition]
    }
    require(
        len(rows) == len(programs) and {row["benchmark"] for row in rows} == set(programs),
        "micro 반복 통계 program 집합 불일치",
    )
    for row in rows:
        program = programs[row["benchmark"]]
        require(
            positive_int(row["samples"], "micro repetition samples") == runs,
            "micro 반복 통계 sample 수 불일치",
        )
        ratios = [
            runtime_deltas[run, program] / count_deltas[run, program]
            for run in range(1, runs + 1)
        ]
        for key, expected in (
            ("mean_ns_per_call", statistics.mean(ratios)),
            ("stddev_ns_per_call", statistics.stdev(ratios)),
        ):
            require(
                bool(re.fullmatch(r"[0-9]+\.[0-9]{6}", row[key])),
                f"micro {key} 통계 형식 불일치",
            )
            actual = finite_number(row[key], f"micro {key}")
            require(
                math.isclose(actual, expected, rel_tol=1e-12, abs_tol=5.1e-7),
                f"micro {key} raw 재계산값 불일치",
            )


MACRO_PROGRAMS = {
    "baseline": set(),
    "xdp-filter": {"xdpfilt_alw_all"},
    "xdp-forward": {"xdp_fwd_fib_full"},
    "sockfilter": {"socket_handler"},
}


def validate_macro(path: Path, cell: Cell, config: dict[str, str]) -> None:
    runs = positive_int(config.get("PTS_RUNS", ""), "PTS_RUNS")
    require(runs in {1, 3}, f"PTS_RUNS가 1 또는 3이 아님: {runs}")
    validation = path / "result-validation.txt"
    expected_connections = config.get("PTS_NGINX_CONNECTIONS", "").split()
    require(
        expected_connections == ["100", "200", "500", "1000"],
        "PTS nginx connection 집합 불일치",
    )
    connection_csv = ",".join(expected_connections)
    for marker in (
        "profile=pts/nginx-3.0.1",
        f"connections={connection_csv}",
        f"raw_runs_per_connection={runs}",
        "values=finite-positive",
        "csv=matched",
        "validation=OK",
    ):
        require(has_line(validation, marker), f"eBPF macro marker 누락: {marker}")
    require(config.get("PTS_PROFILE") == "pts/nginx-3.0.1", "PTS profile 불일치")
    require(config.get("NET_IFACE") == "lo", "Macro NET_IFACE가 lo가 아님")
    require(
        config.get("FORWARD_IFACES") == "lo",
        "Macro FORWARD_IFACES가 lo가 아님",
    )
    require(config.get("XDP_MODE") == "skb", "Macro XDP_MODE가 skb가 아님")
    require(
        config.get("MACRO_COOLDOWN_SECONDS") == "60",
        "Macro cooldown이 60초가 아님",
    )
    cooldown = parse_env(path / "cooldown.env")
    require(
        set(cooldown) == {"seconds", "started_at", "completed_at"},
        "cooldown.env field 집합 불일치",
    )
    require(cooldown["seconds"] == "60", "기록된 Macro cooldown이 60초가 아님")
    require(
        bool(cooldown["started_at"]) and bool(cooldown["completed_at"]),
        "Macro cooldown timestamp 누락",
    )
    dependency_hashes = read_dependency_checksum_manifest(path)
    copied_dependencies = (
        ("pts-nginx-profile-pre", "nginx-profile-pre.sh"),
        ("pts-nginx-profile-post", "nginx-profile-post.sh"),
        ("pts-nginx-test-definition", "nginx-test-definition.xml"),
        ("pts-nginx-config", "nginx.conf"),
        ("pts-nginx-mime-types", "nginx-mime.types"),
        ("pts-nginx-test-body", "nginx-test.html"),
        ("pts-nginx-tls-cert", "nginx-localhost.cert"),
    )
    workload_copy_labels = {
        "pts-nginx-config",
        "pts-nginx-mime-types",
        "pts-nginx-test-body",
        "pts-nginx-tls-cert",
    }
    for label, filename in copied_dependencies:
        dependency_copy = path / filename
        require(
            dependency_copy.is_file() and not dependency_copy.is_symlink(),
            f"{filename} 누락 또는 symlink",
        )
        require(
            dependency_hashes.get(label) == sha256_file(dependency_copy),
            f"{filename}과 측정 nginx dependency provenance hash 불일치",
        )
        if label in workload_copy_labels:
            require(
                dependency_copy.stat().st_mode & 0o222 == 0,
                f"{filename} immutable copy가 writable임",
            )
    dependency_paths = read_dependency_file_paths(path)
    wrapper_text = dependency_paths.get("pts-nginx-wrapper", "")
    wrapper_path = PurePosixPath(wrapper_text)
    require(
        wrapper_path.is_absolute()
        and wrapper_path.as_posix() == wrapper_text
        and wrapper_path.name == "nginx",
        "PTS nginx wrapper canonical path 형식 불일치",
    )
    install_root = wrapper_path.parent
    expected_installed_paths = {
        "pts-nginx-server": install_root / "nginx_" / "sbin" / "nginx",
        "pts-nginx-wrk": install_root / "wrk-4.2.0" / "wrk",
        "pts-nginx-config": install_root / "nginx_" / "conf" / "nginx.conf",
        "pts-nginx-mime-types": install_root / "nginx_" / "conf" / "mime.types",
        "pts-nginx-test-body": install_root / "nginx_" / "html" / "test.html",
        "pts-nginx-tls-cert": install_root / "localhost.cert",
        "pts-nginx-tls-key": install_root / "localhost.key",
    }
    for label, expected_path in expected_installed_paths.items():
        require(
            dependency_paths.get(label) == expected_path.as_posix(),
            f"{label}이 실제 PTS nginx install layout과 다름",
        )
    nginx_probe = parse_env(path / "nginx-probe.env")
    require(
        set(nginx_probe)
        == {
            "port",
            "canonical_path",
            "owner_pids",
            "master_pid",
            "uid",
            "endpoints",
            "pre_identity",
            "generated_files_removed",
            "logs_clean",
            "started_at",
            "stopped_at",
            "stopped",
        },
        "nginx-probe.env field 집합 불일치",
    )
    master_pid = positive_int(nginx_probe["master_pid"], "PTS nginx master pid")
    positive_int(nginx_probe["uid"], "PTS nginx uid")
    require(nginx_probe["port"] == "8089", "PTS nginx probe port 불일치")
    require(
        bool(re.fullmatch(r"[1-9][0-9]*(?:,[1-9][0-9]*)*", nginx_probe["owner_pids"])),
        "PTS nginx probe owner PID 형식 불일치",
    )
    require(
        str(master_pid) in nginx_probe["owner_pids"].split(","),
        "PTS nginx master PID가 listener owner에 없음",
    )
    require(bool(nginx_probe["endpoints"]), "PTS nginx probe endpoint 누락")
    require(bool(nginx_probe["pre_identity"]), "PTS nginx executable identity 누락")
    nonnegative_int(
        nginx_probe["generated_files_removed"],
        "PTS nginx probe generated file count",
    )
    require(nginx_probe["logs_clean"] == "yes", "PTS nginx probe logs_clean=yes 아님")
    require(
        bool(nginx_probe["started_at"]) and bool(nginx_probe["stopped_at"]),
        "PTS nginx probe timestamp 누락",
    )
    require(nginx_probe["stopped"] == "yes", "PTS nginx probe가 종료되지 않음")
    require(
        dependency_paths.get("pts-nginx-server")
        == nginx_probe["canonical_path"],
        "PTS nginx probe executable과 dependency path 불일치",
    )
    nginx_post = parse_env(path / "nginx-post.env")
    require(
        set(nginx_post) == {"post_pts_quiescent", "logs_empty", "checked_at"},
        "nginx-post.env field 집합 불일치",
    )
    require(
        nginx_post["post_pts_quiescent"] == "yes"
        and nginx_post["logs_empty"] == "yes"
        and bool(nginx_post["checked_at"]),
        "PTS 종료 후 nginx quiescence 검증 실패",
    )
    guard_state_path = path / "nginx-guard-state.json"
    require(
        guard_state_path.is_file() and not guard_state_path.is_symlink(),
        "nginx-guard-state.json 누락 또는 symlink",
    )
    require(
        stat.S_IMODE(guard_state_path.stat().st_mode) == 0o444,
        "nginx-guard-state.json mode가 0444가 아님",
    )
    try:
        guard_state = json.loads(read_text(guard_state_path))
    except json.JSONDecodeError as exc:
        invalid(f"nginx-guard-state.json parse 실패: {exc}")
    require(isinstance(guard_state, dict), "nginx guard state가 JSON object가 아님")
    assert isinstance(guard_state, dict)
    nginx_uid = bpf_integer(
        guard_state.get("nginx_uid"), "nginx guard UID", positive=True
    )
    guard_nginx_path = guard_state.get("nginx_executable")
    guard_wrapper_path = guard_state.get("wrapper_executable")
    guard_pid_file = guard_state.get("nginx_pid_file")
    require(
        isinstance(guard_nginx_path, str)
        and guard_nginx_path == dependency_paths.get("pts-nginx-server"),
        "nginx guard server executable path 불일치",
    )
    require(
        isinstance(guard_wrapper_path, str)
        and guard_wrapper_path == wrapper_text,
        "nginx guard wrapper executable path 불일치",
    )
    require(
        isinstance(guard_pid_file, str)
        and guard_pid_file
        == (install_root / "nginx_" / "logs" / "nginx.pid").as_posix(),
        "nginx guard pidfile path 불일치",
    )
    guard_validation = path / "nginx-guard-validation.txt"
    regenerated_guard = run_current_validator(
        Path(__file__).resolve().parent / "ebpf-macro" / "nginx-guard.py",
        [
            "--validate-state",
            "--state",
            str(guard_state_path),
            "--nginx-executable",
            guard_nginx_path,
            "--nginx-pid-file",
            guard_pid_file,
            "--uid",
            str(nginx_uid),
            "--wrapper",
            guard_wrapper_path,
            "--connections",
            connection_csv,
            "--runs-per-connection",
            str(runs),
        ],
    )
    require(
        read_text(guard_validation).strip() == regenerated_guard.strip(),
        "stored nginx guard validation이 현재 state 재검증 출력과 다름",
    )
    expected_programs = MACRO_PROGRAMS[cell.condition]
    targets_path = path / "targets.csv"
    text = read_text(targets_path)
    rows = list(csv.DictReader(text.splitlines()))
    require(
        text.splitlines()[0] == "prog_name,prog_id",
        "macro targets.csv header 불일치",
    )
    require(len(rows) == len(expected_programs), "macro targets row 수 불일치")
    require({row["prog_name"] for row in rows} == expected_programs, "macro target program 불일치")
    target_ids: dict[str, int] = {}
    for row in rows:
        require(set(row) == {"prog_name", "prog_id"}, "macro targets column 불일치")
        target_ids[row["prog_name"]] = positive_int(row["prog_id"], "macro target prog_id")
    require(len(set(target_ids.values())) == len(target_ids), "macro target BPF ID 중복")
    stats = parse_env(path / "bpf-stats.env")
    require(stats.get("measurement") == "0", "macro bpf stats measurement가 0 아님")
    composites = list(path.glob("pts-result-*/composite.xml"))
    exports = list(path.glob("result-*.csv"))
    require(len(composites) == 1, f"macro composite.xml 수가 1이 아님: {len(composites)}")
    require(len(exports) == 1, f"macro CSV 수가 1이 아님: {len(exports)}")
    regenerated = run_current_validator(
        Path(__file__).resolve().parent / "ebpf-macro" / "validate-result.py",
        [
            str(composites[0]),
            str(exports[0]),
            str(runs),
            *expected_connections,
        ],
    )
    require(
        read_text(validation).strip() == regenerated.strip(),
        "Macro stored validation이 현재 raw 재검증 출력과 다름",
    )
    regenerated_summary = run_current_validator(
        Path(__file__).resolve().parent / "ebpf-macro" / "validate-result.py",
        [
            str(composites[0]),
            str(exports[0]),
            str(runs),
            *expected_connections,
            "--summary",
        ],
    ).splitlines()
    require(
        len(regenerated_summary) == len(expected_connections) + 1,
        "Macro regenerated summary 행 수 불일치",
    )
    expected_values = {
        fields[0]: fields[1]
        for fields in (line.split() for line in regenerated_summary[1:])
    }
    summary_lines = read_text(path / "summary.txt").splitlines()
    require(
        len(summary_lines) == len(expected_connections) + 2,
        "Macro summary.txt 행 수 불일치",
    )
    require(
        summary_lines[0]
        == (
            f"eBPF Macro PTS Nginx ({cell.condition}; mean of {runs} runs; "
            "higher is better)"
        ),
        "Macro summary.txt title 불일치",
    )
    require(
        summary_lines[1].split()
        == ["benchmark", "requests_per_sec"],
        "Macro summary.txt header 불일치",
    )
    observed_values: dict[str, str] = {}
    for number, line in enumerate(summary_lines[2:], 3):
        match = re.fullmatch(
            rf"{re.escape(cell.condition)}\s+-\s+([0-9]+)\s+(\S+)",
            line.strip(),
        )
        require(
            match is not None,
            f"Macro summary.txt:{number}: benchmark/value 형식 불일치",
        )
        assert match is not None
        connection, requests_per_sec = match.groups()
        require(
            connection in expected_connections,
            f"Macro summary.txt:{number}: 예상 밖 connection {connection}",
        )
        require(
            connection not in observed_values,
            f"Macro summary.txt:{number}: 중복 connection {connection}",
        )
        observed_values[connection] = requests_per_sec
    require(
        list(observed_values) == expected_connections,
        "Macro summary.txt connection 순서/집합 불일치",
    )
    require(
        observed_values == expected_values,
        "Macro summary.txt 값이 raw 재요약과 다름",
    )
    assert_bpf_measurement_snapshot(path / "bpf-measurement-end.json", target_ids)
    assert_bpf_targets_cleaned(path / "bpf-cleaned.json", set(target_ids.values()))


VALIDATORS: dict[str, Callable[[Path, Cell, dict[str, str]], None]] = {
    "pts": validate_pts,
    "lmbench": validate_lmbench,
    "spec": validate_spec,
    "fio": validate_fio,
    "load-all": validate_load,
    "memtier": validate_memtier,
    "micro": validate_micro,
    "macro": validate_macro,
}


def evaluate_standard(path: Path, cell: Cell) -> Candidate:
    try:
        validate_standard_timestamp(path.name)
        status_path = path / "run.status"
        if not status_path.is_file():
            return Candidate(path, INCOMPLETE, "run.status 없음")
        try:
            raw_status = parse_env(status_path).get("status", "")
        except InvalidResult as exc:
            return Candidate(path, INVALID, str(exc))
        if raw_status == "incomplete":
            return Candidate(path, INCOMPLETE, "run.status=incomplete")
        if raw_status != "completed":
            return Candidate(path, INVALID, f"알 수 없는 run status: {raw_status or 'missing'}")
        validate_run_integrity(path)
        kernel, uboot, config = validate_context(path, cell)
        VALIDATORS[cell.kind](path, cell, config)
        return Candidate(
            path,
            PASS,
            "completed + checksum + artifact 검증 통과",
            kernel,
            uboot,
            code_signature=parse_bench_code_signature(path),
            module_hashes=collect_module_hashes(path),
            binary_hashes=parse_dependency_binary_hashes(path, cell),
            config_hashes=collect_config_hashes(path, cell, config),
        )
    except (
        InvalidResult,
        OSError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        csv.Error,
        lzma.LZMAError,
    ) as exc:
        return Candidate(path, INVALID, str(exc))


def standard_candidates(root: Path, cell: Cell) -> list[Path]:
    base = root / cell.benchmark / cell.variant / cell.condition
    if not base.is_dir():
        return []
    return sorted(
        (
            path
            for path in base.iterdir()
            if path.is_dir() or path.is_symlink()
        ),
        key=lambda path: path.name,
        reverse=True,
    )


def status_value(path: Path, key: str = "status") -> str:
    return parse_env(path).get(key, "")


def verify_archive(parent: Path) -> None:
    run_id = parent.name
    archive = parent / f"client-{run_id}.tar.xz"
    checksum = parent / f"client-{run_id}.tar.xz.sha256"
    require(archive.is_file() and not archive.is_symlink(), f"{archive.name} 누락 또는 symlink")
    require(checksum.is_file() and not checksum.is_symlink(), f"{checksum.name} 누락 또는 symlink")
    lines = read_text(checksum).splitlines()
    require(len(lines) == 1, "MACB archive checksum line 수 불일치")
    match = re.fullmatch(r"([0-9a-fA-F]{64}) [ *](.+)", lines[0])
    require(bool(match), "MACB archive checksum 형식 불일치")
    assert match is not None
    digest, filename = match.groups()
    require(filename == archive.name, "MACB archive checksum 대상 불일치")
    require(sha256_file(archive) == digest.lower(), "MACB archive checksum 불일치")
    transfer_path = parent / "client-transfer.status"
    require(
        transfer_path.is_file() and not transfer_path.is_symlink(),
        "client-transfer.status 누락 또는 symlink",
    )
    transfer = parse_env(transfer_path)
    require(transfer.get("status") == "completed", "client transfer가 completed 아님")
    require(transfer.get("archive") == archive.name, "client transfer archive 이름 불일치")
    require(transfer.get("sha256") == digest.lower(), "client transfer SHA-256 불일치")

    try:
        with lzma.open(archive, "rb") as handle:
            while handle.read(1024 * 1024):
                pass
    except lzma.LZMAError as exc:
        invalid(f"MACB archive xz 검증 실패: {exc}")

    archive_dirs: set[str] = set()
    archive_files: dict[str, tuple[int, str]] = {}
    seen: set[str] = set()
    try:
        with tarfile.open(archive, mode="r:xz") as tar:
            for member in tar.getmembers():
                name = member.name.rstrip("/")
                pure = PurePosixPath(name)
                require(
                    bool(name)
                    and not pure.is_absolute()
                    and all(part not in {"", ".", ".."} for part in pure.parts)
                    and pure.parts[0] == "client",
                    f"MACB archive의 안전하지 않은 member: {member.name!r}",
                )
                normalized = pure.as_posix()
                require(normalized not in seen, f"MACB archive 중복 member: {normalized}")
                seen.add(normalized)
                relative = PurePosixPath(*pure.parts[1:]).as_posix()
                if relative == ".":
                    relative = ""
                if member.isdir():
                    archive_dirs.add(relative)
                    continue
                require(member.isreg(), f"MACB archive non-regular member: {normalized}")
                stream = tar.extractfile(member)
                require(stream is not None, f"MACB archive member 읽기 실패: {normalized}")
                member_digest = hashlib.sha256()
                assert stream is not None
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    member_digest.update(chunk)
                archive_files[relative] = (member.size, member_digest.hexdigest())
    except (tarfile.TarError, OSError, lzma.LZMAError) as exc:
        invalid(f"MACB tar archive 검증 실패: {exc}")

    client = parent / "client"
    disk_dirs = {""}
    disk_files: dict[str, tuple[int, str]] = {}
    for entry in client.rglob("*"):
        relative = entry.relative_to(client).as_posix()
        if entry.is_symlink():
            invalid(f"MACB client tree symlink: {relative}")
        if entry.is_dir():
            disk_dirs.add(relative)
        elif entry.is_file():
            disk_files[relative] = (entry.stat().st_size, sha256_file(entry))
        else:
            invalid(f"MACB client tree non-regular entry: {relative}")
    require(archive_dirs == disk_dirs, "MACB archive/client directory member 집합 불일치")
    require(archive_files == disk_files, "MACB archive/client file size 또는 SHA-256 불일치")


def validate_macb_pair(
    parent: Path, cell: Cell
) -> tuple[
    str,
    str,
    str,
    dict[str, str],
    dict[str, str],
    dict[str, str],
]:
    server = parent / "server"
    client = parent / "client"
    allowed = {
        "server",
        "client",
        f"client-{parent.name}.tar.xz",
        f"client-{parent.name}.tar.xz.sha256",
        "client-transfer.status",
        "session.status",
        "session-validation.env",
    }
    observed = {entry.name for entry in parent.iterdir()}
    require(observed == allowed, "MACB parent artifact 집합 불일치")
    for entry in parent.iterdir():
        require(not entry.is_symlink(), f"MACB parent symlink: {entry.name}")
        require(
            entry.is_dir() if entry.name in {"server", "client"} else entry.is_file(),
            f"MACB parent non-regular artifact: {entry.name}",
        )
    require(server.is_dir() and client.is_dir(), "server/client result 쌍 누락")
    validate_run_integrity(server)
    validate_run_integrity(client)
    kernel, uboot, server_config = validate_context(server, cell)
    validate_module_evidence(server, "macb")
    require(status_value(server / "session.status") == "completed", "server session.status가 completed 아님")

    # The paired verifier owns this parent-level marker.  It is deliberately
    # outside the immutable/checksummed server and client raw result trees.
    parent_status = parse_env(parent / "session.status")
    validation_summary = parse_env(parent / "session-validation.env")
    require(parent_status.get("status") == "completed", "paired session.status가 completed 아님")
    require(validation_summary.get("status") == "completed", "session-validation.env가 completed 아님")
    require(parent_status.get("run_id") == parent.name, "paired session.status run_id 불일치")
    require(validation_summary.get("run_id") == parent.name, "session-validation.env run_id 불일치")
    require(
        parent_status.get("validation_sha256")
        == sha256_file(parent / "session-validation.env"),
        "session.status의 validation SHA-256 불일치",
    )

    server_session = parse_env(server / "session.env")
    client_metadata = parse_env(client / "metadata.txt")
    client_config = parse_env(client / "resolved-config.env")
    run_id = parent.name
    require(server_session.get("run_id") == run_id, "server run_id 불일치")
    require(client_metadata.get("run_id") == run_id, "client run_id 불일치")
    require(server_session.get("board_variant") == cell.variant, "server variant 불일치")
    require(client_metadata.get("board_variant") == cell.variant, "client variant 불일치")
    require(
        client_metadata.get("board_target")
        == f"{server_session.get('bind_ip')}:{server_session.get('port')}",
        "client target과 server bind 주소 불일치",
    )
    mappings = {
        "runs": ("RUNS", "runs"),
        "memtier_threads": ("MEMTIER_THREADS", "threads"),
        "memtier_clients_per_thread": ("MEMTIER_CLIENTS", "clients_per_thread"),
        "memtier_requests_per_client": ("MEMTIER_REQUESTS", "requests_per_client"),
        "memtier_ratio": ("MEMTIER_RATIO", "ratio"),
        "memtier_data_size": ("MEMTIER_DATA_SIZE", "data_size"),
        "port": ("MEMCACHED_PORT", None),
    }
    for server_key, (client_key, metadata_key) in mappings.items():
        server_value = server_session.get(server_key, "")
        require(bool(server_value), f"server session {server_key} 누락")
        require(client_config.get(client_key) == server_value, f"server/client {server_key} 불일치")
        if metadata_key:
            require(client_metadata.get(metadata_key) == server_value, f"client metadata {metadata_key} 불일치")
    require(server_session.get("runs") == "3", "MACB RUNS가 3이 아님")
    require(server_session.get("port") == "11211", "MACB memcached port가 11211이 아님")
    require(server_session.get("memory_mb") == "256", "MACB memcached memory가 256MB가 아님")
    require(
        server_config.get("MEMCACHED_MEMORY_MB") == server_session.get("memory_mb"),
        "memcached memory와 server resolved config 불일치",
    )
    positive_int(server_session.get("memory_mb", ""), "MACB memory_mb")
    for summary_key, expected_value in (
        ("board_variant", cell.variant),
        (
            "board_target",
            f"{server_session.get('bind_ip')}:{server_session.get('port')}",
        ),
        ("runs", server_session.get("runs", "")),
        ("threads", server_session.get("memtier_threads", "")),
        (
            "clients_per_thread",
            server_session.get("memtier_clients_per_thread", ""),
        ),
        (
            "requests_per_client",
            server_session.get("memtier_requests_per_client", ""),
        ),
        ("ratio", server_session.get("memtier_ratio", "")),
        ("data_size", server_session.get("memtier_data_size", "")),
    ):
        require(
            validation_summary.get(summary_key) == expected_value,
            f"session-validation {summary_key} 불일치",
        )

    # Server capture_metadata and session.env must describe one workload.
    for key, session_key in (
        ("RUNS", "runs"),
        ("MEMTIER_THREADS", "memtier_threads"),
        ("MEMTIER_CLIENTS", "memtier_clients_per_thread"),
        ("MEMTIER_REQUESTS", "memtier_requests_per_client"),
        ("MEMTIER_RATIO", "memtier_ratio"),
        ("MEMTIER_DATA_SIZE", "memtier_data_size"),
        ("MEMCACHED_PORT", "port"),
    ):
        require(server_config.get(key) == server_session.get(session_key), f"server resolved/session {key} 불일치")

    client_sets, client_gets, client_total = validate_memtier_summary(
        client,
        client_config,
        allowed_runs=frozenset({3}),
    )
    workload = parse_env(server / "workload-validation.env")
    require(
        workload.get("actual_total_ops") == workload.get("expected_total_ops"),
        "MACB server actual/expected total ops 불일치",
    )
    expected_per_run = (
        positive_int(client_config["MEMTIER_THREADS"], "threads")
        * positive_int(client_config["MEMTIER_CLIENTS"], "clients")
        * positive_int(client_config["MEMTIER_REQUESTS"], "requests")
    )
    expected_total = 3 * expected_per_run
    require(
        workload.get("expected_total_ops") == str(expected_total),
        "MACB server expected total이 client config와 다름",
    )
    delta_get = positive_int(workload.get("delta_cmd_get", ""), "delta_cmd_get")
    delta_set = positive_int(workload.get("delta_cmd_set", ""), "delta_cmd_set")
    require(
        delta_get == client_gets
        and delta_set == client_sets
        and delta_get + delta_set == client_total == expected_total,
        "MACB server counter와 client JSON 합계 불일치",
    )
    set_ratio, get_ratio = map(int, client_config["MEMTIER_RATIO"].split(":"))
    ratio_delta = abs(client_sets * get_ratio - client_gets * set_ratio)
    ratio_tolerance = (
        3
        * positive_int(client_config["MEMTIER_THREADS"], "threads")
        * positive_int(client_config["MEMTIER_CLIENTS"], "clients")
        * (set_ratio + get_ratio)
    )
    require(
        nonnegative_int(workload.get("ratio_cross_delta", ""), "ratio_cross_delta")
        == ratio_delta
        and positive_int(workload.get("ratio_tolerance", ""), "ratio_tolerance")
        == ratio_tolerance
        and ratio_delta <= ratio_tolerance,
        "MACB server SET:GET ratio validation 불일치",
    )
    verify_archive(parent)
    require(
        validation_summary.get("expected_total_ops") == str(expected_total),
        "session-validation expected total 불일치",
    )
    require(
        validation_summary.get("server_delta_cmd_get") == str(delta_get)
        and validation_summary.get("server_delta_cmd_set") == str(delta_set)
        and validation_summary.get("server_total_ops") == str(expected_total),
        "session-validation server counter 불일치",
    )
    require(
        validation_summary.get("client_set_ops") == str(client_sets)
        and validation_summary.get("client_get_ops") == str(client_gets)
        and validation_summary.get("client_total_ops") == str(client_total),
        "session-validation client counter 불일치",
    )
    require(
        validation_summary.get("ratio_cross_delta") == str(ratio_delta)
        and validation_summary.get("ratio_tolerance") == str(ratio_tolerance),
        "session-validation ratio summary 불일치",
    )
    archive = parent / f"client-{parent.name}.tar.xz"
    require(
        validation_summary.get("archive") == archive.name
        and validation_summary.get("archive_sha256") == sha256_file(archive),
        "session-validation archive 정보 불일치",
    )
    require(
        validation_summary.get("server_result_manifest_sha256")
        == sha256_file(server / "result-files.sha256")
        and validation_summary.get("client_result_manifest_sha256")
        == sha256_file(client / "result-files.sha256"),
        "session-validation result manifest hash 불일치",
    )
    server_code = parse_bench_code_signature(server)
    client_code = parse_bench_code_signature(client)
    require(server_code == client_code, "MACB server/client measurement code cohort 불일치")
    verifier_relative = "module/macb/verify-session.sh"
    server_verifier = bench_file_digest(server, verifier_relative)
    client_verifier = bench_file_digest(client, verifier_relative)
    summary_verifier = validation_summary.get("verifier_sha256", "")
    require(
        bool(re.fullmatch(r"[0-9a-f]{64}", summary_verifier))
        and server_verifier == summary_verifier
        and client_verifier == summary_verifier,
        "MACB server/client/verifier summary SHA-256 불일치",
    )
    server_binaries = parse_dependency_binary_hashes(server, cell)
    client_binaries = parse_dependency_binary_hashes(client, cell)
    server_memcached = server_binaries["macb-server-memcached"]
    client_memtier = client_binaries["macb-client-memtier"]
    pins = pinned_commits()
    require(
        client_metadata.get("git_memtier") == pins["git_memtier"],
        "MACB client memtier commit이 pinned revision과 다름",
    )
    require(
        client_metadata.get("memtier_sha256") == client_memtier,
        "MACB client metadata/dependency memtier hash 불일치",
    )
    require(
        validation_summary.get("server_memcached_sha256") == server_memcached
        and validation_summary.get("client_memtier_sha256") == client_memtier,
        "MACB verifier executable provenance summary 불일치",
    )
    require(
        validation_summary.get("server_git_memtier") == pins["git_memtier"]
        and validation_summary.get("client_git_memtier") == pins["git_memtier"],
        "MACB verifier memtier source provenance summary 불일치",
    )
    server_kernel_config = normalized_kernel_config_hash(server)
    return (
        kernel,
        uboot,
        server_code,
        collect_module_hashes(server),
        {
            "macb-server-memcached": server_memcached,
            "macb-client-memtier": client_memtier,
        },
        {"kernel-base-config": server_kernel_config},
    )


def evaluate_macb(path: Path, cell: Cell) -> Candidate:
    server_status = path / "server" / "run.status"
    client_status = path / "client" / "run.status"
    statuses: list[str] = []
    for marker in (server_status, client_status):
        if marker.is_file():
            try:
                statuses.append(status_value(marker))
            except InvalidResult:
                statuses.append("invalid")
        else:
            statuses.append("missing")
    if any(status in {"missing", "incomplete"} for status in statuses):
        return Candidate(path, INCOMPLETE, f"server/client status={','.join(statuses)}")
    try:
        (
            kernel,
            uboot,
            code_signature,
            module_hashes,
            binary_hashes,
            config_hashes,
        ) = validate_macb_pair(path, cell)
        return Candidate(
            path,
            PASS,
            "paired-session 검증 통과",
            kernel,
            uboot,
            code_signature=code_signature,
            module_hashes=module_hashes,
            binary_hashes=binary_hashes,
            config_hashes=config_hashes,
        )
    except (
        InvalidResult,
        OSError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        csv.Error,
        lzma.LZMAError,
    ) as exc:
        return Candidate(path, INVALID, str(exc))


def evaluate_cell(root: Path, cell: Cell) -> CellResult:
    base = root / cell.benchmark / cell.variant / cell.condition
    try:
        validate_path_chain(root, base)
    except InvalidResult as exc:
        return CellResult(
            cell,
            INVALID,
            base.relative_to(root).as_posix(),
            str(exc),
        )
    paths = standard_candidates(root, cell)
    if not paths:
        return CellResult(cell, MISSING, "-", "result directory 없음")
    evaluator = evaluate_macb if cell.kind == "macb" else evaluate_standard
    evaluated = []
    for path in paths:
        try:
            validate_path_chain(root, path)
        except InvalidResult as exc:
            evaluated.append(Candidate(path, INVALID, str(exc)))
        else:
            evaluated.append(evaluator(path, cell))
    valid = next((candidate for candidate in evaluated if candidate.state == PASS), None)
    incomplete_count = sum(candidate.state == INCOMPLETE for candidate in evaluated)
    invalid_count = sum(candidate.state == INVALID for candidate in evaluated)
    if valid is not None:
        newer = evaluated[: evaluated.index(valid)]
        newer_note = ""
        if newer:
            newer_note = (
                f"; 더 최신 실패 result {len(newer)}개 무시"
                f"(incomplete={sum(item.state == INCOMPLETE for item in newer)},"
                f" invalid={sum(item.state == INVALID for item in newer)})"
            )
        return CellResult(
            cell=cell,
            status=PASS,
            selected=valid.path.relative_to(root).as_posix(),
            reason=valid.reason + newer_note,
            kernel_label=valid.kernel_label,
            uboot_label=valid.uboot_label,
            ignored_incomplete=incomplete_count,
            ignored_invalid=invalid_count,
            code_signature=valid.code_signature,
            module_hashes=valid.module_hashes,
            binary_hashes=valid.binary_hashes,
            config_hashes=valid.config_hashes,
        )
    if incomplete_count and invalid_count:
        status = MIXED
    elif incomplete_count:
        status = INCOMPLETE
    else:
        status = INVALID
    newest = evaluated[0]
    reason = (
        f"유효 completed 없음(incomplete={incomplete_count}, invalid={invalid_count}); "
        f"newest: {newest.reason}"
    )
    return CellResult(
        cell,
        status,
        newest.path.relative_to(root).as_posix(),
        reason,
        ignored_incomplete=incomplete_count,
        ignored_invalid=invalid_count,
    )


def apply_cohort_checks(results: list[CellResult]) -> tuple[set[str], dict[str, set[str]]]:
    passing = [result for result in results if result.status == PASS]
    # Labels are rendered as optional provenance only.  Missing or differing
    # labels do not turn otherwise valid benchmark evidence into MIXED.
    uboot_labels = {result.uboot_label for result in passing if result.uboot_label}
    kernel_labels = {
        variant: {
            result.kernel_label
            for result in passing
            if result.cell.variant == variant and result.kernel_label
        }
        for variant in ("org", "pts", "pts_mod", "pts_bpf")
    }

    code_signatures = {result.code_signature for result in passing}
    if len(code_signatures) > 1:
        for result in passing:
            result.status = MIXED
            result.reason += "; measurement runner/lib/validator code cohort 혼합"

    def check_hash_maps(
        attribute: str,
        reason_label: str,
        *,
        include_variant: bool = False,
    ) -> None:
        grouped: dict[tuple[str, str] | str, set[str]] = {}
        for result in passing:
            values: dict[str, str] = getattr(result, attribute)
            for name, digest in values.items():
                key: tuple[str, str] | str
                key = (result.cell.variant, name) if include_variant else name
                grouped.setdefault(key, set()).add(digest)
        for key, digests in grouped.items():
            if len(digests) <= 1:
                continue
            name = key[1] if isinstance(key, tuple) else key
            variant = key[0] if isinstance(key, tuple) else ""
            for result in passing:
                values = getattr(result, attribute)
                if name not in values:
                    continue
                if variant and result.cell.variant != variant:
                    continue
                result.status = MIXED
                prefix = f"{variant} " if variant else ""
                result.reason += f"; {prefix}{reason_label} cohort 혼합({name})"

    check_hash_maps("module_hashes", "module binary", include_variant=True)
    check_hash_maps("binary_hashes", "dependency binary")
    check_hash_maps("config_hashes", "kernel/benchmark config")

    return uboot_labels, kernel_labels


def render_text(
    root: Path,
    results: list[CellResult],
    uboot_labels: set[str],
    kernel_labels: dict[str, set[str]],
) -> None:
    print(f"results_root={root}")
    print(f"{'#':>2}  {'STATUS':<10} {'VARIANT':<8} {'CELL':<32} SELECTED")
    for index, result in enumerate(results, 1):
        print(
            f"{index:>2}  {result.status:<10} {result.cell.variant:<8} "
            f"{result.cell.name:<32} {result.selected}"
        )
        if result.status != PASS or "무시" in result.reason:
            print(f"    reason: {result.reason}")
    counts = Counter(result.status for result in results)
    print()
    print(
        "summary="
        f"{counts[PASS]}/{len(results)} "
        + " ".join(f"{status}={counts[status]}" for status in STATUSES)
    )
    print(
        "uboot_cohort="
        + (",".join(sorted(uboot_labels)) if uboot_labels else "none")
    )
    for variant in ("org", "pts", "pts_mod", "pts_bpf"):
        labels = kernel_labels[variant]
        print(
            f"kernel_cohort[{variant}]="
            + (",".join(sorted(labels)) if labels else "none")
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "results/에서 ARM 논문 필수 25개 cell의 완료 marker, checksum, "
            "artifact와 build cohort를 읽기 전용으로 검증합니다."
        )
    )
    parser.add_argument(
        "--results-root",
        type=Path,
        default=Path(__file__).resolve().parent / "results",
        help="검사할 results directory (기본: bench/results)",
    )
    parser.add_argument("--json", action="store_true", help="JSON으로 출력")
    args = parser.parse_args()
    root = args.results_root.expanduser().absolute()
    results = [evaluate_cell(root, cell) for cell in CELLS]
    uboot_labels, kernel_labels = apply_cohort_checks(results)
    counts = Counter(result.status for result in results)
    complete = counts[PASS] == len(CELLS)
    if args.json:
        payload = {
            "results_root": str(root),
            "complete": complete,
            "passed": counts[PASS],
            "required": len(CELLS),
            "counts": {status: counts[status] for status in STATUSES},
            "cohort": {
                "uboot_build_labels": sorted(uboot_labels),
                "kernel_build_labels": {
                    variant: sorted(labels)
                    for variant, labels in kernel_labels.items()
                },
            },
            "cells": [
                {
                    **asdict(result),
                    "cell": asdict(result.cell),
                }
                for result in results
            ],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        render_text(root, results, uboot_labels, kernel_labels)
    return 0 if complete else 1


if __name__ == "__main__":
    sys.exit(main())
