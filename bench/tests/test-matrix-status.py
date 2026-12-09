#!/usr/bin/env python3
"""Fast synthetic/integration regression test for matrix-status.py."""

from __future__ import annotations

import csv
import gzip
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tarfile
import tempfile
from copy import deepcopy
from pathlib import Path


BENCH_ROOT = Path(__file__).resolve().parents[1]
MATRIX_PATH = BENCH_ROOT / "matrix-status.py"
VERIFY_MACB = BENCH_ROOT / "module" / "macb" / "verify-session.sh"
VERIFY_MACB_SHA256 = hashlib.sha256(VERIFY_MACB.read_bytes()).hexdigest()
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("matrix_status_tested", MATRIX_PATH)
assert spec and spec.loader
matrix = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = matrix
spec.loader.exec_module(matrix)


STAMP = "20260724-120000-000000001"
PINS = matrix.pinned_commits()


def required_cell(
    kind: str,
    variant: str,
    condition: str,
    *,
    name: str | None = None,
) -> object:
    matches = [
        cell
        for cell in matrix.CELLS
        if (cell.kind, cell.variant, cell.condition)
        == (kind, variant, condition)
        and (name is None or cell.name == name)
    ]
    assert len(matches) == 1, (kind, variant, condition, name, matches)
    return matches[0]


def optional_macb_cell(variant: str) -> object:
    matches = [
        cell
        for cell in matrix.OPTIONAL_MACB_CELLS
        if cell.variant == variant
    ]
    assert len(matches) == 1, (variant, matches)
    return matches[0]


def fake_digest(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def common_config(variant: str) -> dict[str, str]:
    return {
        "KERNEL_VARIANT": variant,
        "RUNS": "3",
        "FIO_RUNTIME": "30",
        "FIO_BS": "4k 16k 64k 256k 1m",
        "MEMTIER_THREADS": "4",
        "MEMTIER_CLIENTS": "50",
        "MEMTIER_REQUESTS": "10000",
        "MEMTIER_RATIO": "1:10",
        "MEMTIER_DATA_SIZE": "32",
        "MEMCACHED_PORT": "11211",
        "MEMCACHED_MEMORY_MB": "256",
        "MACB_IFACE": "end0",
        "MACB_EXPECTED_LINK_SPEED_MBPS": "1000",
        "NET_IFACE": "lo",
        "NET_PEER": "127.0.0.1",
        "FORWARD_IFACES": "lo",
        "XDP_MODE": "skb",
        "TRAFFIC_SECONDS": "30",
        "VFS_READ_COUNT": "100000",
        "PTS_PROFILE": "pts/nginx-3.0.1",
        "PTS_RUNS": "3",
        "PTS_NGINX_CONNECTIONS": "100 200 500 1000",
        "MACRO_COOLDOWN_SECONDS": "60",
        "SPEC_TUNE": "base",
        "SPEC_COPIES": "1",
    }


def write_env(path: Path, values: dict[str, str]) -> None:
    write(path, "".join(f"{key}={value}\n" for key, value in values.items()))


def write_kernel_config_artifact(
    run: Path,
    text: str,
    *,
    mtime: int = 0,
) -> None:
    compressed = gzip.compress(text.encode(), mtime=mtime)
    config_path = run / "kernel-config.gz"
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_bytes(compressed)
    write(
        run / "kernel-config.gz.sha256",
        f"{hashlib.sha256(compressed).hexdigest()}  kernel-config.gz\n",
    )


def write_board_context(
    run: Path,
    variant: str,
    extra_config: dict[str, str] | None = None,
) -> None:
    config = common_config(variant)
    if extra_config:
        config.update(extra_config)
    write_env(run / "resolved-config.env", config)
    write_env(
        run / "metadata.txt",
        {
            "kernel_variant": variant,
            "uname": f"Linux fixture 6.8.0-{variant} #1 SMP",
            "git_pts": PINS["git_pts"],
            "git_pts_state": "clean",
            "git_xdp_tools": PINS["git_xdp_tools"],
            "git_xdp_tools_state": "clean",
            "git_libbpf_bootstrap": PINS["git_libbpf_bootstrap"],
            "git_libbpf_bootstrap_state": "clean",
            "git_lmbench": PINS["git_lmbench"],
            "git_lmbench_state": "dirty",
            "git_memtier": PINS["git_memtier"],
            "git_memtier_state": "clean",
            "package_python3_bpfcc": "0.29.1-fixture",
        },
    )
    pts_values = {
        "org": (
            "# CONFIG_PTS is not set\n"
            "# CONFIG_PTS_LKM is not set\n"
            "# CONFIG_PTS_BPF is not set\n"
        ),
        "pts": (
            "CONFIG_PTS=y\n"
            "# CONFIG_PTS_LKM is not set\n"
            "# CONFIG_PTS_BPF is not set\n"
        ),
        "pts_mod": (
            "CONFIG_PTS=y\n"
            "CONFIG_PTS_LKM=y\n"
            "# CONFIG_PTS_BPF is not set\n"
        ),
        "pts_bpf": (
            "CONFIG_PTS=y\n"
            "# CONFIG_PTS_LKM is not set\n"
            "CONFIG_PTS_BPF=y\n"
        ),
    }[variant]
    base_symbols = "".join(
        f"CONFIG_FIXTURE_{index:03d}=y\n" for index in range(120)
    )
    kernel_config = (
        "# fixture kernel config\n"
        f'CONFIG_LOCALVERSION="-{variant}"\n'
        "# CONFIG_LOCALVERSION_AUTO is not set\n"
        "CONFIG_64BIT=y\n"
        "CONFIG_BPF=y\n"
        "CONFIG_BPF_JIT=y\n"
        "CONFIG_FTRACE=y\n"
        "CONFIG_KPROBE_EVENTS=y\n"
        "CONFIG_BPF_EVENTS=y\n"
        "CONFIG_I2C_MUX_PCA954x=y\n"
        f"{pts_values}"
        f"{base_symbols}"
    )
    write_kernel_config_artifact(run, kernel_config)
    write_bench_provenance(run)


def write_bench_provenance(run: Path) -> None:
    write(
        run / "bench-files.sha256",
        "".join(
            f"{VERIFY_MACB_SHA256 if name == 'module/macb/verify-session.sh' else fake_digest(name)}"
            f"  ./{name}\n"
            for name in sorted(matrix.MEASUREMENT_CODE_PATHS)
        ),
    )
    labels = (
        "phoronix-test-suite",
        "bpftool",
        "xdp-filter",
        "xdp-forward",
        "xdp-loader",
        "sockfilter",
        "memtier_benchmark",
        "lmbench/lat_syscall",
        "spec-runcpu",
        "fio",
        "module-load-python3",
        "module-load-bash",
        "module-load-modprobe",
        "module-load-rmmod",
        "memcached-server",
        "macb-server-memcached",
        "macb-client-memtier",
        "netperf-client",
        "netserver-listener",
        "vfs-dd",
        "vfs-python3-loader",
        "pts-nginx-wrapper",
        "pts-nginx-server",
        "pts-nginx-wrk",
        "pts-nginx-guard",
        "pts-nginx-guard-python3",
        "pts-nginx-profile-pre",
        "pts-nginx-profile-post",
        "pts-nginx-test-definition",
        "pts-nginx-config",
        "pts-nginx-mime-types",
        "pts-nginx-test-body",
        "pts-nginx-tls-cert",
        "pts-nginx-tls-key",
    )
    nginx_install = "/fixture/pts-nginx"
    nginx_paths = {
        "pts-nginx-wrapper": f"{nginx_install}/nginx",
        "pts-nginx-server": f"{nginx_install}/nginx_/sbin/nginx",
        "pts-nginx-wrk": f"{nginx_install}/wrk-4.2.0/wrk",
        "pts-nginx-config": f"{nginx_install}/nginx_/conf/nginx.conf",
        "pts-nginx-mime-types": f"{nginx_install}/nginx_/conf/mime.types",
        "pts-nginx-test-body": f"{nginx_install}/nginx_/html/test.html",
        "pts-nginx-tls-cert": f"{nginx_install}/localhost.cert",
        "pts-nginx-tls-key": f"{nginx_install}/localhost.key",
        "pts-nginx-guard": "/fixture/pts-nginx-guard",
        "pts-nginx-guard-python3": "/fixture/python3",
    }
    write(
        run / "dependency-binaries.sha256",
        "".join(f"{fake_digest(label)}  {label}\n" for label in labels),
    )
    write(
        run / "dependency-files.tsv",
        "".join(
            f"{label}\t{nginx_paths.get(label, f'/fixture/{label}')}\n"
            for label in labels
        ),
    )


def rewrite_manifest(run: Path) -> None:
    rows = []
    for path in sorted(run.rglob("*"), key=lambda item: item.as_posix()):
        if (
            path.is_file()
            and path.relative_to(run).as_posix()
            not in {"run.status", "result-files.sha256"}
        ):
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            rows.append(f"{digest}  ./{path.relative_to(run).as_posix()}\n")
    write(run / "result-files.sha256", "".join(rows))


def complete(run: Path) -> None:
    rewrite_manifest(run)
    write(
        run / "run.status",
        "status=completed\n"
        "started_at=2026-07-24T12:00:00+09:00\n"
        "completed_at=2026-07-24T12:00:01+09:00\n"
        "pid=1\n",
    )


def read_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        assert separator and key and key not in values
        values[key] = value
    return values


def refresh_macb_integrity(parent: Path) -> None:
    server = parent / "server"
    client = parent / "client"
    rewrite_manifest(server)
    rewrite_manifest(client)

    archive = parent / f"client-{parent.name}.tar.xz"
    archive.unlink()
    with tarfile.open(archive, "w:xz") as tar:
        tar.add(client, arcname="client", recursive=True)
    archive_sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    write(parent / f"{archive.name}.sha256", f"{archive_sha}  {archive.name}\n")
    write(
        parent / "client-transfer.status",
        "status=completed\n"
        f"archive={archive.name}\n"
        f"sha256={archive_sha}\n"
        "completed_at=fixture\n",
    )

    summary_path = parent / "session-validation.env"
    summary = read_env(summary_path)
    summary["server_link_speed_mbps"] = "100"
    summary["server_link_duplex"] = "half"
    summary["client_platform_sha256"] = hashlib.sha256(
        (client / "client-platform.env").read_bytes()
    ).hexdigest()
    summary["archive_sha256"] = archive_sha
    summary["server_result_manifest_sha256"] = hashlib.sha256(
        (server / "result-files.sha256").read_bytes()
    ).hexdigest()
    summary["client_result_manifest_sha256"] = hashlib.sha256(
        (client / "result-files.sha256").read_bytes()
    ).hexdigest()
    write_env(summary_path, summary)
    validation_sha = hashlib.sha256(summary_path.read_bytes()).hexdigest()
    write(
        parent / "session.status",
        "status=completed\n"
        "checked_at=fixture\n"
        f"run_id={parent.name}\n"
        f"validation_sha256={validation_sha}\n",
    )


def validator_output(script: Path, arguments: list[str]) -> str:
    process = subprocess.run(
        [sys.executable, "-B", str(script), *arguments],
        cwd=BENCH_ROOT,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return process.stdout


def write_module_evidence(run: Path, module: str, variant: str) -> None:
    safe = module.replace("-", "_")
    filename = f"{module}.ko"
    write(
        run / "modules" / f"{safe}.modinfo.txt",
        f"filename:       /lib/modules/6.8.0-{variant}/kernel/{filename}\n"
        "license:        GPL\n"
        f"name:           {safe}\n"
        f"vermagic:       6.8.0-{variant} SMP mod_unload aarch64\n",
    )
    write(
        run / "modules" / f"{safe}.sha256",
        f"{hashlib.sha256(module.encode()).hexdigest()}  {filename}\n",
    )


def standard_run(root: Path, cell: object) -> Path:
    run = root / cell.benchmark / cell.variant / cell.condition / STAMP
    run.mkdir(parents=True)
    write_board_context(run, cell.variant)
    return run


def make_pts(root: Path, cell: object) -> Path:
    run = standard_run(root, cell)
    labels = (
        "Base",
        "Exception Base",
        "Exception Handling",
        "Exception Prologue",
        "Dummy func",
        "PTS Call",
        "PTBR Add",
        "PTBR Free",
        "PTBR Switch",
        "TTBR Switch",
        "TCR_EL1 Switch",
    )
    lines = [
        (
            "[2026-07-24T12:00:00] "
            f"PTS_TEST: {label} : min 10 | [MED 20] | "
            "aver 21 | max 30 cycles"
        )
        for label in labels
    ]
    raw = "\n".join(lines) + "\n"
    result = run / "primitive-result-lines.log"
    write(run / "dmesg-new.log", raw)
    write(result, raw)
    formatter = BENCH_ROOT / "pts-primitive" / "format-result.py"
    write(
        run / "result-validation.txt",
        "validation=OK\n"
        "iterations=1000\n"
        "capture=dmesg-before-after\n"
        "result_selector=format-result.py:CYCLE_LINE\n"
        f"matched_lines={len(lines)}\n"
        + validator_output(formatter, [str(result), "--validation"]),
    )
    write(
        run / "summary.txt",
        validator_output(formatter, [str(result)]),
    )
    complete(run)
    return run


def make_lmbench(root: Path, cell: object) -> Path:
    run = standard_run(root, cell)
    write(run / "lmbench-git-status.txt", " M src/memsize.c\n")
    write(
        run / "lmbench-src-memsize.diff",
        (BENCH_ROOT / "dependencies/patches/lmbench-memsize-timeout.patch").read_text(),
    )
    all_sizes = (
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
    half_sizes = all_sizes[:-1]
    lines = [
        "[lmbench3.0 results for Linux fixture]",
        "[BENCHMARK_OS: YES]",
        "[MB: 512]",
        "[USER: root]",
        f"[ALL: {' '.join(all_sizes)}]",
        f"[HALF: {' '.join(half_sizes)}]",
        "[Thu Jul 23 00:00:00 KST 2026]",
    ]
    scalar_labels = (
        "Simple syscall",
        "Simple read",
        "Simple write",
        "Simple stat",
        "Simple fstat",
        "Simple open/close",
        "Select on 10 fd's",
        "Select on 100 fd's",
        "Select on 250 fd's",
        "Select on 500 fd's",
        "Select on 10 tcp fd's",
        "Select on 100 tcp fd's",
        "Select on 250 tcp fd's",
        "Select on 500 tcp fd's",
        "Signal handler installation",
        "Signal handler overhead",
        "Protection fault",
        "Pipe latency",
        "AF_UNIX sock stream latency",
        "Process fork+exit",
        "Process fork+execve",
        "Process fork+/bin/sh -c",
    )
    lines.extend(f"{label}: 1 microseconds" for label in scalar_labels)
    lines.extend(
        [
            "File /var/tmp/XXX write bandwidth: 1 KB/sec",
            "Pagefaults on /var/tmp/XXX: 1 microseconds",
        ]
    )

    def table(heading: str, count: int) -> None:
        lines.append(heading)
        lines.extend(f"{index} {index + 10}" for index in range(1, count + 1))
        lines.append("")

    table('"mappings', len(all_sizes) - all_sizes.index("512k"))
    lines.extend(
        [
            '"File system latency',
            "0k 1 2 3",
            "1k 1 2 3",
            "4k 1 2 3",
            "10k 1 2 3",
            "",
            "UDP latency using localhost: 1 microseconds",
            "TCP latency using localhost: 1 microseconds",
            "RPC/udp latency using localhost: 1 microseconds",
            "RPC/tcp latency using localhost: 1 microseconds",
            "TCP/IP connection cost to localhost: 1 microseconds",
            "",
            "Socket bandwidth using localhost",
        ]
    )
    lines.extend(f"{index} {index + 10} MB/sec" for index in range(1, 9))
    lines.extend(
        [
            "",
            "Avg xfer: 1KB, 2KB in 3 millisecs, 4 MB/sec",
            "AF_UNIX sock stream bandwidth: 1 MB/sec",
            "Pipe bandwidth: 1 MB/sec",
            "",
        ]
    )
    for heading, count in (
        ('"read bandwidth', len(all_sizes)),
        ('"read open2close bandwidth', len(all_sizes)),
        ('"Mmap read bandwidth', len(all_sizes)),
        ('"Mmap read open2close bandwidth', len(all_sizes)),
        ('"libc bcopy unaligned', len(half_sizes)),
        ('"libc bcopy aligned', len(half_sizes)),
        ("Memory bzero bandwidth", len(all_sizes)),
        ('"unrolled bcopy unaligned', len(half_sizes)),
        ('"unrolled partial bcopy unaligned', len(half_sizes)),
        ("Memory read bandwidth", len(all_sizes)),
        ("Memory partial read bandwidth", len(all_sizes)),
        ("Memory write bandwidth", len(all_sizes)),
        ("Memory partial write bandwidth", len(all_sizes)),
        ("Memory partial read/write bandwidth", len(all_sizes)),
    ):
        table(heading, count)
    for size in ("0k", "4k", "8k", "16k", "32k", "64k"):
        lines.append(f'"size={size} ovr=1')
        lines.extend(f"{processes} 1" for processes in (2, 4, 8, 16, 24, 32, 64, 96))
        lines.append("")
    lines.append("[Thu Jul 23 00:01:00 KST 2026]")
    result = run / "results" / "fixture" / "result.txt"
    write(result, "\n".join(lines) + "\n")
    write(
        run / "result-validation.txt",
        validator_output(
            BENCH_ROOT / "lmbench" / "validate-result.py",
            [str(result)],
        ),
    )
    write(
        run / "summary.txt",
        validator_output(
            BENCH_ROOT / "lmbench" / "validate-result.py",
            [str(result), "--summary"],
        ),
    )
    write(run / "lmbench.log", "")
    write(run / "CONFIG.fixture", "MB=512\n")
    complete(run)
    return run


def make_spec(root: Path, cell: object) -> Path:
    run = standard_run(root, cell)
    suites = (
        ("intrate", "ref", (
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
        )),
        ("intspeed", "ref", (
            "600.perlbench_s",
            "620.omnetpp_s",
            "623.xalancbmk_s",
            "625.x264_s",
            "641.leela_s",
            "648.exchange2_s",
        )),
        ("intspeed", "train", (
            "602.gcc_s",
            "605.mcf_s",
            "657.xz_s",
        )),
    )
    rsfs: list[Path] = []
    for index, (suite, input_size, benchmarks) in enumerate(suites, 1):
        lines = [
            f"spec.cpu2017.name: {suite}",
            (
                "spec.cpu2017.size: reference workload (ref)"
                if input_size == "ref"
                else "spec.cpu2017.size: train"
            ),
            "spec.cpu2017.tunelist000: base",
            f"spec.cpu2017.suitehash: {fake_digest('spec-suite') * 2}",
            "spec.cpu2017.suitever: 1.1.9",
            "spec.cpu2017.toolset: linux-aarch64",
        ]
        for benchmark in benchmarks:
            key = benchmark.replace(".", "_")
            stem = f"spec.cpu2017.results.{key}.base.000"
            status = "RE" if benchmark == "605.mcf_s" else "S"
            lines.extend(
                [
                    f"{stem}.benchmark: {benchmark}",
                    f"{stem}.copies: 1",
                    f"{stem}.iteration: 0",
                    f"{stem}.reported_time: 1.25",
                    f"{stem}.ratio: {'0.8' if input_size == 'ref' else '--'}",
                    f"{stem}.valid: {status}",
                    f"{stem}.exehash: {fake_digest(benchmark)}",
                ]
            )
        rsf = (
            run
            / "spec-result"
            / f"CPU2017.00{index}.{suite}.{input_size}.rsf"
        )
        write(rsf, "\n".join(lines) + "\n")
        rsfs.append(rsf)
    validator_args = [
        "--exclude-631",
        "mixed",
        "base",
        "1",
        *(str(rsf) for rsf in rsfs),
    ]
    write(
        run / "result-validation.txt",
        validator_output(
            BENCH_ROOT / "spec2017" / "validate-rsf.py",
            ["--format", "validation", *validator_args],
        ),
    )
    write(
        run / "summary.tsv",
        validator_output(
            BENCH_ROOT / "spec2017" / "validate-rsf.py",
            ["--format", "tsv", *validator_args],
        ),
    )
    write(
        run / "summary.txt",
        validator_output(
            BENCH_ROOT / "spec2017" / "validate-rsf.py",
            ["--format", "text", *validator_args],
        ),
    )
    write(run / "spec-config.cfg", "fixture SPEC config\n")
    write(run / "runcpu.log", "Out of memory: Killed process 1234 (gcc_s)\n")
    write(run / "runcpu.exit-status", "0\n")
    write(run / "oom-detection.txt", "oom_detected=yes\n")
    write(
        run / "run-health.txt",
        "oom_detected=yes\n"
        "runcpu_exit_status=0\n"
        "benchmark_failures=1\n"
        "spec_run_proper=no\n"
        "reasons=oom,benchmark_failures_1\n",
    )
    summary = (run / "summary.txt").read_text().rstrip()
    summary += (
        "\n\nWARNING: OOM 또는 benchmark 실행 오류가 감지되어 "
        "SPEC이 제대로 실행되지 않았습니다.\n"
        "reasons=oom,benchmark_failures_1\n"
    )
    write(run / "summary.txt", summary)
    complete(run)
    return run


def make_fio(root: Path, cell: object, runs: int = 3) -> Path:
    run = standard_run(root, cell)
    config = read_env(run / "resolved-config.env")
    config["RUNS"] = str(runs)
    write_env(run / "resolved-config.env", config)
    block_sizes = ["4k", "16k", "64k", "256k", "1m"]
    jobs = [
        f"{operation}_{block_size}"
        for operation in ("randread", "randwrite")
        for block_size in block_sizes
    ]
    device_paths = {
        "dm-zero": "/dev/mapper/dmzero0",
        "null_blk": "/dev/nullb0",
    }
    for device, device_path in device_paths.items():
        write_module_evidence(run, device, cell.variant)
        fio_lines = []
        for job in jobs:
            operation, block_size = job.split("_", 1)
            fio_lines.extend(
                [
                    f"[{job}]",
                    f"filename={device_path}",
                    "direct=1",
                    "ioengine=libaio",
                    f"rw={operation}",
                    f"bs={block_size}",
                    "iodepth=1",
                    "numjobs=1",
                    "time_based=1",
                    "runtime=30",
                    "group_reporting=1",
                    "stonewall=1",
                    "",
                ]
            )
        write(run / f"{device}.fio", "\n".join(fio_lines))
        with (run / f"{device}-summary.csv").open("w", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(matrix.FIO_HEADER)
            for repeat in range(1, runs + 1):
                for job in jobs:
                    is_read = job.startswith("randread_")
                    writer.writerow(
                        [
                            repeat,
                            device,
                            "randread" if is_read else "randwrite",
                            job.split("_", 1)[1],
                            100,
                            10,
                        ]
                    )
                payload = {
                    "jobs": [
                        {
                            "jobname": job,
                            "error": 0,
                            "read": {
                                "io_bytes": 4096 if job.startswith("randread_") else 0,
                                "iops": 100 if job.startswith("randread_") else 0,
                                "bw": 100 if job.startswith("randread_") else 0,
                                "lat_ns": {
                                    "mean": 10 if job.startswith("randread_") else 0
                                },
                            },
                            "write": {
                                "io_bytes": 4096 if job.startswith("randwrite_") else 0,
                                "iops": 100 if job.startswith("randwrite_") else 0,
                                "bw": 100 if job.startswith("randwrite_") else 0,
                                "lat_ns": {
                                    "mean": 10 if job.startswith("randwrite_") else 0
                                },
                            },
                        }
                        for job in jobs
                    ]
                }
                write(run / f"{device}-run{repeat}.json", json.dumps(payload))
    summary_lines = [
        f"FIO latency (mean of {runs} runs; lower is better)",
        "device operation block latency_ns",
    ]
    for device in device_paths:
        for job in jobs:
            operation, block_size = job.split("_", 1)
            summary_lines.append(
                f"{device} {operation} {block_size} {10:.3f}"
            )
    write(run / "summary.txt", "\n".join(summary_lines) + "\n")
    complete(run)
    return run


def make_load(root: Path, cell: object) -> Path:
    run = standard_run(root, cell)
    assert cell.kind == "load-all"
    modules = ("veth", "null_blk", "dm-zero")
    with (run / "summary.csv").open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(matrix.LOAD_HEADER)
        for module in modules:
            write_module_evidence(run, module, cell.variant)
            safe = module.replace("-", "_")
            write_env(
                run / "modules" / f"{safe}.file-identity.env",
                {
                    "module": module,
                    "canonical_path": (
                        f"/lib/modules/6.8.0-{cell.variant}/kernel/{module}.ko"
                    ),
                    "pre_dev": "2049",
                    "pre_inode": "100",
                    "pre_size": "4096",
                    "pre_mtime_ns": "123456789",
                    "post_dev": "2049",
                    "post_inode": "100",
                    "post_size": "4096",
                    "post_mtime_ns": "123456789",
                    "identity_match": "yes",
                },
            )
            for iteration in range(1, 102):
                writer.writerow([module, iteration, 1000 + iteration, 2000 + iteration])
    identity = (
        "dev=2049 inode=200 size=8192 mtime_seconds=1721786400 "
        "mtime=2026-07-24 12:00:00.000000000 +0900"
    )
    for label, command in (
        ("module-load-python3", "python3"),
        ("module-load-bash", "bash"),
        ("module-load-modprobe", "modprobe"),
        ("module-load-rmmod", "rmmod"),
    ):
        write_env(
            run / "executables" / f"{label}.file-identity.env",
            {
                "label": label,
                "command": command,
                "canonical_path": f"/fixture/{label}",
                "pre_identity": identity,
                "post_identity": identity,
                "identity_match": "yes",
            },
        )
    write(
        run / "summary.txt",
        "Module load/unload latency (mean of 101 iterations; lower is better)\n"
        "module samples avg_load_ns avg_unload_ns\n"
        "veth 101 1051.000 2051.000\n"
        "null_blk 101 1051.000 2051.000\n"
        "dm-zero 101 1051.000 2051.000\n",
    )
    complete(run)
    return run


def memtier_payload() -> dict[str, object]:
    return {
        "ALL STATS": {
            "Sets": {
                "Count": 181819,
                "Ops/sec": 100.5,
                "Average Latency": 1.1,
            },
            "Gets": {
                "Count": 1818181,
                "Ops/sec": 900.0,
                "Average Latency": 1.3,
            },
            "Totals": {
                "Count": 2000000,
                "Ops/sec": 1000.5,
                "Average Latency": 1.2,
                "Percentile Latencies": {"p99.000": 2.3},
                "KB/sec": 400.0,
                "Hits/sec": 1.0,
                "Misses/sec": 2.0,
                "Connection Errors": 0,
            },
        }
    }


def write_memtier_result(run: Path, runs: int = 3) -> None:
    with (run / "summary.csv").open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(matrix.MEMTIER_HEADER)
        for repeat in range(1, runs + 1):
            writer.writerow(
                [
                    repeat,
                    100.5,
                    1.1,
                    900.0,
                    1.3,
                ]
            )
            write(
                run / f"run-{repeat}.json",
                json.dumps(memtier_payload(), separators=(",", ":")),
            )
    write(
        run / "summary.txt",
        f"Memcached SET/GET latency (mean of {runs} runs; lower is better)\n"
        "operation latency_ms\n"
        "SET 1.100\n"
        "GET 1.300\n",
    )


def make_memtier(root: Path, cell: object, runs: int = 3) -> Path:
    run = standard_run(root, cell)
    config = read_env(run / "resolved-config.env")
    config["RUNS"] = str(runs)
    write_env(run / "resolved-config.env", config)
    write_module_evidence(run, "veth", cell.variant)
    write_memtier_result(run, runs)
    write(run / "cleanup.env", "memcached_wait_status=143\n")
    write(run / "lsmod-after-cleanup.txt", "")
    complete(run)
    return run


def make_micro(root: Path, cell: object, runs: int = 3, traffic_seconds: int = 30) -> Path:
    run = standard_run(root, cell)
    config = read_env(run / "resolved-config.env")
    config["RUNS"] = str(runs)
    config["TRAFFIC_SECONDS"] = str(traffic_seconds)
    write_env(run / "resolved-config.env", config)
    program = "xdpfilt_alw_all"
    prog_id = 42
    write(run / "targets.csv", f"prog_name,prog_id\n{program},{prog_id}\n")
    write(run / "bpf-stats.env", "before=0\nmeasurement=1\n")
    with (run / "summary.csv").open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(matrix.MICRO_HEADER)
        for repeat in range(1, runs + 1):
            write(
                run / f"workload-run-{repeat}.command",
                f"netperf -H 127.0.0.1 -t TCP_STREAM -l {traffic_seconds}\n",
            )
            before_time = 10_000_000_000_000_000 + repeat * 1000
            before_count = 10_000_000_000_000_000 + repeat * 100
            after_time = before_time + 3000
            after_count = before_count + 100
            writer.writerow(
                [
                    "xdp-filter",
                    repeat,
                    program,
                    prog_id,
                    3000,
                    100,
                ]
            )
            before = {
                "id": prog_id,
                "name": program,
                "run_time_ns": before_time,
                "run_cnt": before_count,
            }
            after = {
                "id": prog_id,
                "name": program,
                "run_time_ns": after_time,
                "run_cnt": after_count,
            }
            prefix = run / f"run-{repeat}-{program}-{prog_id}"
            write(Path(f"{prefix}-before.json"), json.dumps([before]))
            write(Path(f"{prefix}-after.json"), json.dumps([after]))
    write(
        run / "measurement-end.json",
        json.dumps([{"id": prog_id, "name": program}]),
    )
    write(run / "cleaned.json", "[]\n")
    summary = (
        "eBPF Micro mean call cost (sum of workload deltas; "
        "ns_per_call=sum(run_time_ns)/sum(run_cnt), "
        "3 decimals round-half-up)\n"
        "benchmark samples run_time_ns run_cnt ns_per_call\n"
        f"xdp-filter {runs} {runs * 3000} {runs * 100} 30.000\n"
    )
    if runs >= 100:
        for output_format in ("csv", "text"):
            stats = subprocess.check_output(
                [
                    "bash", "-c", 'source "$1" && write_micro_repetition_stats "$2" "$3"',
                    "bash", str(BENCH_ROOT / "ebpf-micro" / "stat-parser.sh"),
                    str(run / "summary.csv"), output_format,
                ],
                text=True,
            )
            if output_format == "csv":
                write(run / "repetition-stats.csv", stats)
            else:
                summary += "\n" + stats
    write(run / "summary.txt", summary)
    listener_identity = (
        "dev=2049 inode=300 size=16384 mtime_seconds=1721786400 "
        "mtime=2026-07-24 12:00:00.000000000 +0900"
    )
    write_env(
        run / "tcp-listener.env",
        {
            "label": "netserver-listener",
            "owner_pids": "1234",
            "port": "12865",
            "canonical_path": "/fixture/netserver-listener",
            "endpoints": "0100007F:3241",
            "pre_identity": listener_identity,
            "post_endpoints": "0100007F:3241",
            "post_identity": listener_identity,
            "identity_match": "yes",
        },
    )
    complete(run)
    return run


def make_macro(root: Path, cell: object, runs: int = 3) -> Path:
    run = standard_run(root, cell)
    config = read_env(run / "resolved-config.env")
    config["PTS_RUNS"] = str(runs)
    write_env(run / "resolved-config.env", config)
    write_env(
        run / "cooldown.env",
        {
            "seconds": "60",
            "started_at": "2026-07-24T12:00:00.000000000+09:00",
            "completed_at": "2026-07-24T12:05:00.000000000+09:00",
        },
    )
    copied_dependencies = (
        ("pts-nginx-profile-pre", "nginx-profile-pre.sh"),
        ("pts-nginx-profile-post", "nginx-profile-post.sh"),
        ("pts-nginx-test-definition", "nginx-test-definition.xml"),
        ("pts-nginx-config", "nginx.conf"),
        ("pts-nginx-mime-types", "nginx-mime.types"),
        ("pts-nginx-test-body", "nginx-test.html"),
        ("pts-nginx-tls-cert", "nginx-localhost.cert"),
    )
    for label, filename in copied_dependencies:
        write(run / filename, label)
        if label.startswith("pts-nginx-") and label not in {
            "pts-nginx-profile-pre",
            "pts-nginx-profile-post",
            "pts-nginx-test-definition",
        }:
            (run / filename).chmod(0o444)
    program = "xdpfilt_alw_all"
    prog_id = 43
    write(run / "targets.csv", f"prog_name,prog_id\n{program},{prog_id}\n")
    write(run / "bpf-stats.env", "before=1\nmeasurement=0\n")
    write_env(
        run / "nginx-probe.env",
        {
            "port": "8089",
            "canonical_path": "/fixture/pts-nginx/nginx_/sbin/nginx",
            "owner_pids": "1234,1235",
            "master_pid": "1234",
            "uid": "1000",
            "endpoints": "0100007F:1F99",
            "pre_identity": (
                "dev=2049 inode=400 size=1048576 mtime_seconds=1721786400 "
                "mtime=2026-07-24 12:00:00.000000000 +0900"
            ),
            "generated_files_removed": "3",
            "logs_clean": "yes",
            "started_at": "2026-07-24T12:00:00.000000000+09:00",
            "stopped_at": "2026-07-24T12:00:01.000000000+09:00",
            "stopped": "yes",
        },
    )
    write_env(
        run / "nginx-post.env",
        {
            "post_pts_quiescent": "yes",
            "logs_empty": "yes",
            "checked_at": "2026-07-24T12:10:00.000000000+09:00",
        },
    )
    guard_events = []
    sequence = 0
    connections = (100, 200, 500, 1000)
    for group, connection in enumerate(connections, start=1):
        master_pid = 2000 + group * 10
        starttime = 100000 + group * 1000
        for repeat in range(1, runs + 1):
            sequence += 1
            guard_events.append(
                {
                    "sequence": sequence,
                    "connection": connection,
                    "run": repeat,
                    "master_pid": master_pid,
                    "master_starttime_ticks": starttime,
                    "master_cmdline": (
                        "nginx: master process ./nginx_/sbin/nginx "
                        "-g worker_processes auto;"
                    ),
                    "listener_owner_pids": [master_pid, master_pid + 1],
                    "listener_endpoints": ["0100007F:1F99"],
                    "checked_at": (
                        f"2026-07-24T03:{group:02d}:{repeat:02d}.000000+00:00"
                    ),
                    "checked_monotonic_ns": 1_000_000_000 + sequence,
                }
            )
    guard_state = {
        "schema": "pts-nginx-exec-guard-v1",
        "expected_connections": list(connections),
        "runs_per_connection": runs,
        "expected_total_events": len(connections) * runs,
        "nginx_executable": "/fixture/pts-nginx/nginx_/sbin/nginx",
        "nginx_uid": 1000,
        "nginx_pid_file": "/fixture/pts-nginx/nginx_/logs/nginx.pid",
        "wrapper_executable": "/fixture/pts-nginx/nginx",
        "boot_id": "11111111-2222-3333-8444-555555555555",
        "events": guard_events,
    }
    guard_state_path = run / "nginx-guard-state.json"
    write(guard_state_path, json.dumps(guard_state, sort_keys=True) + "\n")
    guard_state_path.chmod(0o444)
    write(
        run / "nginx-guard-validation.txt",
        validator_output(
            BENCH_ROOT / "ebpf-macro" / "nginx-guard.py",
            [
                "--validate-state",
                "--state",
                str(guard_state_path),
                "--nginx-executable",
                guard_state["nginx_executable"],
                "--nginx-pid-file",
                guard_state["nginx_pid_file"],
                "--uid",
                str(guard_state["nginx_uid"]),
                "--wrapper",
                guard_state["wrapper_executable"],
                "--connections",
                "100,200,500,1000",
                "--runs-per-connection",
                str(runs),
            ],
        ),
    )
    write(
        run / "bpf-measurement-end.json",
        json.dumps([{"id": prog_id, "name": program}]),
    )
    write(run / "bpf-cleaned.json", "[]\n")
    result_nodes = []
    csv_lines = []
    for connection in ("100", "200", "500", "1000"):
        result_nodes.append(
            "<Result>"
            "<Identifier>pts/nginx-3.0.1</Identifier>"
            f"<Arguments>-c {connection}</Arguments>"
            "<Scale>Requests Per Second</Scale>"
            "<Proportion>HIB</Proportion>"
            "<Data><Entry><Value>2</Value>"
            f"<RawString>{'2' if runs == 1 else '1:2:3'}</RawString>"
            "</Entry></Data>"
            "</Result>"
        )
        csv_lines.append(f'"nginx - Connections: {connection} (Reqs/sec)",HIB,2')
    composite = run / "pts-result-fixture" / "composite.xml"
    export = run / "result-fixture.csv"
    write(
        composite,
        "<PhoronixTestSuite>" + "".join(result_nodes) + "</PhoronixTestSuite>\n",
    )
    write(export, "\n".join(csv_lines) + "\n")
    write(
        run / "result-validation.txt",
        validator_output(
            BENCH_ROOT / "ebpf-macro" / "validate-result.py",
            [
                str(composite),
                str(export),
                str(runs),
                "100",
                "200",
                "500",
                "1000",
            ],
        ),
    )
    validator_summary = validator_output(
        BENCH_ROOT / "ebpf-macro" / "validate-result.py",
        [
            str(composite),
            str(export),
            str(runs),
            "100",
            "200",
            "500",
            "1000",
            "--summary",
        ],
    ).splitlines()
    summary_lines = [
        f"eBPF Macro PTS Nginx ({cell.condition}; mean of {runs} runs; higher is better)",
        "benchmark requests_per_sec",
    ]
    for line in validator_summary[1:]:
        connection, requests_per_sec, _raw_runs = line.split()
        summary_lines.append(
            f"{cell.condition} - {connection} {requests_per_sec}"
        )
    write(run / "summary.txt", "\n".join(summary_lines) + "\n")
    complete(run)
    return run


def make_macb(root: Path, cell: object) -> Path:
    run_id = "20260724-130000-000000001"
    parent = root / "module-memcached" / cell.variant / "macb" / run_id
    server = parent / "server"
    client = parent / "client"
    server.mkdir(parents=True)
    client.mkdir()
    write_board_context(server, cell.variant)
    write_module_evidence(server, "macb", cell.variant)
    write_env(
        server / "session.env",
        {
            "run_id": run_id,
            "board_variant": cell.variant,
            "interface": "end0",
            "driver": "macb",
            "link_speed_mbps": "1000",
            "expected_link_speed_mbps": "1000",
            "link_duplex": "full",
            "link_mtu": "1500",
            "bind_ip": "192.0.2.10",
            "port": "11211",
            "memory_mb": "256",
            "wait_mode": "interactive",
            "server_seconds": "1800",
            "runs": "3",
            "memtier_threads": "4",
            "memtier_clients_per_thread": "50",
            "memtier_requests_per_client": "10000",
            "memtier_ratio": "1:10",
            "memtier_data_size": "32",
        },
    )
    write(server / "session.status", "status=completed\ncompleted_at=fixture\n")
    write_env(
        server / "workload-validation.env",
        {
            "before_cmd_get": "100",
            "before_cmd_set": "50",
            "after_cmd_get": "5454643",
            "after_cmd_set": "545507",
            "delta_cmd_get": "5454543",
            "delta_cmd_set": "545457",
            "actual_total_ops": "6000000",
            "expected_total_ops": "6000000",
            "ratio": "1:10",
            "ratio_cross_delta": "27",
            "ratio_tolerance": "6600",
        },
    )
    complete(server)

    write_env(
        client / "metadata.txt",
        {
            "run_id": run_id,
            "board_variant": cell.variant,
            "board_target": "192.0.2.10:11211",
            "client_uname": "Linux external-client fixture",
            "client_hostname": "external-client",
            "client_interface": "enp1s0",
            "client_driver": "igc",
            "git_memtier": PINS["git_memtier"],
            "memtier_sha256": fake_digest("macb-client-memtier"),
            "runs": "3",
            "threads": "4",
            "clients_per_thread": "50",
            "requests_per_client": "10000",
            "ratio": "1:10",
            "data_size": "32",
        },
    )
    write_bench_provenance(client)
    write_env(
        client / "resolved-config.env",
        {
            "RUNS": "3",
            "MEMCACHED_PORT": "11211",
            "MEMTIER_THREADS": "4",
            "MEMTIER_CLIENTS": "50",
            "MEMTIER_REQUESTS": "10000",
            "MEMTIER_RATIO": "1:10",
            "MEMTIER_DATA_SIZE": "32",
            "MACB_EXPECTED_LINK_SPEED_MBPS": "1000",
        },
    )
    write_env(
        client / "client-platform.env",
        {
            "cpu_online": "0-7",
            "cpufreq_policy_count": "1",
            "cpufreq_policy0_name": "policy0",
            "cpufreq_policy0_scaling_driver": "intel_pstate",
            "cpufreq_policy0_scaling_governor": "performance",
            "cpufreq_policy0_scaling_min_freq": "1200000",
            "cpufreq_policy0_scaling_max_freq": "3600000",
            "nic_interface": "enp1s0",
            "nic_driver": "igc",
            "nic_speed_mbps": "1000",
            "nic_expected_speed_mbps": "1000",
            "nic_duplex": "full",
            "nic_mtu": "1500",
        },
    )
    write_memtier_result(client)
    complete(client)

    archive = parent / f"client-{run_id}.tar.xz"
    with tarfile.open(archive, "w:xz") as tar:
        tar.add(client, arcname="client", recursive=True)
    archive_sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    write(parent / f"{archive.name}.sha256", f"{archive_sha}  {archive.name}\n")
    write(
        parent / "client-transfer.status",
        "status=completed\n"
        f"archive={archive.name}\n"
        f"sha256={archive_sha}\n"
        "completed_at=fixture\n",
    )
    verification = subprocess.run(
        [str(VERIFY_MACB), str(parent)],
        cwd=BENCH_ROOT,
        env={
            **os.environ,
            "BENCH_RESULT_LOCK_FILE": str(root.parent / "result.lock"),
        },
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert verification.returncode == 0, verification.stderr
    return parent


def assert_pass(root: Path, cell: object) -> object:
    result = matrix.evaluate_cell(root, cell)
    assert result.status == matrix.PASS, (cell, result)
    return result


def assert_summary_tamper_invalid(
    run: Path,
    cells: list[object],
    old: str,
    new: str,
) -> None:
    summary = run / "summary.txt"
    original = summary.read_text()
    assert old in original and new not in original
    write(summary, original.replace(old, new, 1))
    rewrite_manifest(run)
    try:
        for cell in cells:
            candidate = matrix.evaluate_standard(run, cell)
            assert candidate.state == matrix.INVALID, (cell, candidate)
    finally:
        write(summary, original)
        rewrite_manifest(run)
    for cell in cells:
        candidate = matrix.evaluate_standard(run, cell)
        assert candidate.state == matrix.PASS, (cell, candidate)


def kernel_config_text(run: Path) -> str:
    return gzip.decompress((run / "kernel-config.gz").read_bytes()).decode()


def replace_kernel_config(run: Path, old: str, new: str) -> None:
    original = kernel_config_text(run)
    assert old in original and new not in original
    write_kernel_config_artifact(run, original.replace(old, new, 1))
    rewrite_manifest(run)


def main() -> None:
    assert matrix.format_micro_ns_per_call(3000, 100) == "30.000"
    assert matrix.format_micro_ns_per_call(1, 3) == "0.333"
    assert matrix.format_micro_ns_per_call(2, 3) == "0.667"
    assert matrix.format_micro_ns_per_call(2469, 2000) == "1.235"
    try:
        matrix.format_micro_ns_per_call(1, 10000)
    except matrix.InvalidResult:
        pass
    else:
        raise AssertionError("rounded-zero eBPF micro ns_per_call was accepted")

    with tempfile.TemporaryDirectory(prefix="matrix-status-test.") as temporary:
        root = Path(temporary) / "results"
        # module-load remains independently validated, but it is no longer
        # one of the ARM spreadsheet's required result cells.
        load_cell = matrix.Cell(
            "Module load all-safe",
            "module-load",
            "org",
            "all-safe",
            "load-all",
        )
        selected = [
            required_cell("pts", "pts", "1000"),
            required_cell("lmbench", "org", "zynqmp"),
            required_cell("spec", "org", "integer-mixed-no-631"),
            required_cell(
                "fio",
                "org",
                "fio",
                name="Module fio dm-zero",
            ),
            # Both fio cells share their immutable result directory; their
            # semantic names distinguish the two logical cells.
            required_cell(
                "fio",
                "org",
                "fio",
                name="Module fio null_blk",
            ),
            load_cell,  # optional standalone validator coverage
            required_cell("memtier", "org", "veth"),
            optional_macb_cell("org"),  # optional legacy paired validator
            required_cell("micro", "org", "xdp-filter"),
            required_cell("macro", "org", "xdp-filter"),
        ]
        makers = {
            "pts": make_pts,
            "lmbench": make_lmbench,
            "spec": make_spec,
            "fio": make_fio,
            "load-all": make_load,
            "memtier": make_memtier,
            "macb": make_macb,
            "micro": make_micro,
            "macro": make_macro,
        }
        runs: dict[str, Path] = {}
        for cell in selected:
            if cell.kind not in runs:
                runs[cell.kind] = makers[cell.kind](root, cell)
            assert_pass(root, cell)

        # Time-limited runs are valid paper-matrix candidates when the four
        # repeat-controlled workloads explicitly record one run.  Values
        # other than the supported quick/canonical pair (1 or 3) remain
        # invalid, rather than being inferred from the files on disk.
        quick_root = Path(temporary) / "quick-results"
        quick_cases = (
            (make_fio, selected[3], "RUNS"),
            (make_memtier, selected[6], "RUNS"),
            (make_micro, selected[8], "RUNS"),
            (make_macro, selected[9], "PTS_RUNS"),
        )
        quick_runs: dict[str, Path] = {}
        for maker, cell, config_key in quick_cases:
            quick_run = maker(quick_root, cell, 1)
            quick_runs[cell.kind] = quick_run
            candidate = matrix.evaluate_standard(quick_run, cell)
            assert candidate.state == matrix.PASS, (cell, candidate)

            quick_config = read_env(quick_run / "resolved-config.env")
            quick_config[config_key] = "2"
            write_env(quick_run / "resolved-config.env", quick_config)
            rewrite_manifest(quick_run)
            candidate = matrix.evaluate_standard(quick_run, cell)
            assert candidate.state == matrix.INVALID, (cell, candidate)

            quick_config[config_key] = "1"
            write_env(quick_run / "resolved-config.env", quick_config)
            rewrite_manifest(quick_run)
            candidate = matrix.evaluate_standard(quick_run, cell)
            assert candidate.state == matrix.PASS, (cell, candidate)

        # The external MACB pair keeps its canonical three-run contract even
        # though its shared memtier parser also serves the one-run veth mode.
        try:
            matrix.validate_memtier_summary(
                quick_runs["memtier"],
                read_env(quick_runs["memtier"] / "resolved-config.env"),
                allowed_runs=frozenset({3}),
            )
        except matrix.InvalidResult:
            pass
        else:
            raise AssertionError("one-run memtier result was accepted as MACB")

        # A newer incomplete directory must not hide the older valid result.
        pts_cell = selected[0]
        newer = (
            root
            / pts_cell.benchmark
            / pts_cell.variant
            / pts_cell.condition
            / "20260724-120001-000000001"
        )
        newer.mkdir()
        write(
            newer / "run.status",
            "status=incomplete\nstarted_at=2026-07-24T12:00:01+09:00\npid=2\n",
        )
        fallback = matrix.evaluate_cell(root, pts_cell)
        assert fallback.status == matrix.PASS
        assert fallback.ignored_incomplete == 1
        assert "더 최신" in fallback.reason

        # Tampering makes the old completed result invalid; together with the
        # incomplete candidate this cell is MIXED.
        with (runs["pts"] / "dmesg-new.log").open("a") as handle:
            handle.write("tampered\n")
        tampered = matrix.evaluate_cell(root, pts_cell)
        assert tampered.status == matrix.MIXED
        assert tampered.ignored_invalid == 1
        assert tampered.ignored_incomplete == 1

        # Restore integrity for CLI and cohort checks.
        write(
            runs["pts"] / "dmesg-new.log",
            (runs["pts"] / "primitive-result-lines.log").read_text(),
        )
        rewrite_manifest(runs["pts"])
        passing = [assert_pass(root, cell) for cell in selected]
        kernel_hashes = {
            result.config_hashes["kernel-base-config"]
            for result in passing
        }
        assert len(kernel_hashes) == 1
        same_base_config = deepcopy(passing)
        matrix.apply_cohort_checks(same_base_config)
        assert all(result.status == matrix.PASS for result in same_base_config)

        # Canonical kernel config hashing ignores order, line endings,
        # gzip metadata, LOCALVERSION and PTS-only options.
        canonical_fixture = gzip.decompress(
            runs["pts"].joinpath("kernel-config.gz").read_bytes()
        ).decode()
        reordered_fixture = "\r\n".join(
            reversed(canonical_fixture.splitlines())
        )
        reordered_fixture = reordered_fixture.replace(
            'CONFIG_LOCALVERSION="-pts"',
            'CONFIG_LOCALVERSION="-different-build-label"',
        )
        reordered = root.parent / "kernel-config-reordered"
        reordered.mkdir()
        write_kernel_config_artifact(
            reordered,
            reordered_fixture + "\r\nCONFIG_ARCH_HAS_PTS_DMA_MONITOR=y\r\n",
            mtime=123456789,
        )
        assert matrix.normalized_kernel_config_hash(reordered) in kernel_hashes

        duplicate = root.parent / "kernel-config-duplicate"
        duplicate.mkdir()
        write_kernel_config_artifact(
            duplicate,
            canonical_fixture + "CONFIG_BPF=y\n",
        )
        try:
            matrix.normalized_kernel_config_hash(duplicate)
        except matrix.InvalidResult:
            pass
        else:
            raise AssertionError("duplicate kernel config symbol was accepted")

        malformed = root.parent / "kernel-config-malformed"
        malformed.mkdir()
        write_kernel_config_artifact(
            malformed,
            canonical_fixture + "# CONFIG_BROKEN has invalid syntax\n",
        )
        try:
            matrix.normalized_kernel_config_hash(malformed)
        except matrix.InvalidResult:
            pass
        else:
            raise AssertionError("malformed kernel config line was accepted")

        corrupt = root.parent / "kernel-config-corrupt"
        corrupt.mkdir()
        corrupt_bytes = b"not-a-gzip-kernel-config"
        corrupt.joinpath("kernel-config.gz").write_bytes(corrupt_bytes)
        write(
            corrupt / "kernel-config.gz.sha256",
            f"{hashlib.sha256(corrupt_bytes).hexdigest()}  kernel-config.gz\n",
        )
        try:
            matrix.normalized_kernel_config_hash(corrupt)
        except matrix.InvalidResult:
            pass
        else:
            raise AssertionError("corrupt kernel config gzip was accepted")

        # The checksummed kernel config must satisfy the same PTS variant
        # semantics as the live preflight.  PTS-only changes deliberately do
        # not alter the normalized base-config cohort hash, so each candidate
        # still needs this independent semantic validation.
        semantic_root = root.parent / "kernel-variant-semantics"
        semantic_cases = (
            (
                "org",
                required_cell("lmbench", "org", "zynqmp"),
                make_lmbench,
                "# CONFIG_PTS is not set\n",
                "CONFIG_PTS=y\n",
            ),
            (
                "pts",
                required_cell("pts", "pts", "1000"),
                make_pts,
                "CONFIG_PTS=y\n",
                "# CONFIG_PTS is not set\n",
            ),
            (
                "pts_mod",
                matrix.Cell(
                    "Module load all-safe",
                    "module-load",
                    "pts_mod",
                    "all-safe",
                    "load-all",
                ),
                make_load,
                "CONFIG_PTS_LKM=y\n",
                "# CONFIG_PTS_LKM is not set\n",
            ),
            (
                "pts_bpf",
                required_cell("micro", "pts_bpf", "xdp-filter"),
                make_micro,
                "CONFIG_PTS_BPF=y\n",
                "# CONFIG_PTS_BPF is not set\n",
            ),
        )
        semantic_runs: dict[str, Path] = {}
        for variant, cell, maker, old, new in semantic_cases:
            run = maker(semantic_root, cell)
            semantic_runs[variant] = run
            candidate = matrix.evaluate_standard(run, cell)
            assert candidate.state == matrix.PASS, (cell, candidate)
            original = kernel_config_text(run)
            normalized_before = matrix.normalized_kernel_config_hash(run)
            replace_kernel_config(run, old, new)
            assert matrix.normalized_kernel_config_hash(run) == normalized_before
            candidate = matrix.evaluate_standard(run, cell)
            assert candidate.state == matrix.INVALID, (cell, candidate)
            assert "contract" in candidate.reason, (cell, candidate)
            write_kernel_config_artifact(run, original)
            rewrite_manifest(run)
            candidate = matrix.evaluate_standard(run, cell)
            assert candidate.state == matrix.PASS, (cell, candidate)

        # CONFIG tristates y and m are both enabled, matching common.sh.
        pts_semantic_run = semantic_runs["pts"]
        pts_original = kernel_config_text(pts_semantic_run)
        replace_kernel_config(
            pts_semantic_run,
            "CONFIG_PTS=y\n",
            "CONFIG_PTS=m\n",
        )
        assert (
            matrix.evaluate_standard(
                pts_semantic_run,
                required_cell("pts", "pts", "1000"),
            ).state
            == matrix.PASS
        )
        write_kernel_config_artifact(pts_semantic_run, pts_original)
        rewrite_manifest(pts_semantic_run)

        # org only constrains CONFIG_PTS itself.  The child symbols may be
        # completely absent, matching real configs where their Kconfig menu
        # is not emitted at all.
        org_semantic_run = semantic_runs["org"]
        org_original = kernel_config_text(org_semantic_run)
        org_without_children = org_original.replace(
            "# CONFIG_PTS_LKM is not set\n", ""
        ).replace("# CONFIG_PTS_BPF is not set\n", "")
        assert org_without_children != org_original
        write_kernel_config_artifact(
            org_semantic_run,
            org_without_children,
        )
        rewrite_manifest(org_semantic_run)
        assert (
            matrix.evaluate_standard(
                org_semantic_run,
                required_cell("lmbench", "org", "zynqmp"),
            ).state
            == matrix.PASS
        )
        write_kernel_config_artifact(org_semantic_run, org_original)
        rewrite_manifest(org_semantic_run)

        # pts_bpf deliberately leaves CONFIG_PTS_LKM unconstrained.
        pts_bpf_semantic_run = semantic_runs["pts_bpf"]
        pts_bpf_original = kernel_config_text(pts_bpf_semantic_run)
        replace_kernel_config(
            pts_bpf_semantic_run,
            "# CONFIG_PTS_LKM is not set\n",
            "CONFIG_PTS_LKM=y\n",
        )
        assert (
            matrix.evaluate_standard(
                pts_bpf_semantic_run,
                required_cell("micro", "pts_bpf", "xdp-filter"),
            ).state
            == matrix.PASS
        )
        write_kernel_config_artifact(pts_bpf_semantic_run, pts_bpf_original)
        rewrite_manifest(pts_bpf_semantic_run)

        # A paired MACB result validates the under-test board's server
        # kernel config through the same path.  Its external client kernel is
        # intentionally not interpreted as the board variant.
        for macb_cell, old, new in (
            (
                optional_macb_cell("org"),
                "# CONFIG_PTS is not set\n",
                "CONFIG_PTS=y\n",
            ),
            (
                optional_macb_cell("pts_mod"),
                "CONFIG_PTS_LKM=y\n",
                "# CONFIG_PTS_LKM is not set\n",
            ),
        ):
            macb_parent = make_macb(semantic_root, macb_cell)
            server = macb_parent / "server"
            server_original = kernel_config_text(server)
            candidate = matrix.evaluate_macb(macb_parent, macb_cell)
            assert candidate.state == matrix.PASS, (macb_cell, candidate)
            replace_kernel_config(server, old, new)
            candidate = matrix.evaluate_macb(macb_parent, macb_cell)
            assert candidate.state == matrix.INVALID, (macb_cell, candidate)
            assert "contract" in candidate.reason, (macb_cell, candidate)
            write_kernel_config_artifact(server, server_original)
            rewrite_manifest(server)
            candidate = matrix.evaluate_macb(macb_parent, macb_cell)
            assert candidate.state == matrix.PASS, (macb_cell, candidate)

        # A checksummed but semantically altered human-readable summary must
        # be rejected by recomputing it from the raw/CSV evidence.
        assert_summary_tamper_invalid(
            runs["pts"],
            [selected[0]],
            "Base\t20\t21\tBase",
            "Base\t22\t21\tBase",
        )
        assert_summary_tamper_invalid(
            runs["lmbench"], [selected[1]], "1.0000", "2.0000"
        )
        assert_summary_tamper_invalid(
            runs["fio"], [selected[3], selected[4]], "10.000", "11.000"
        )
        assert_summary_tamper_invalid(
            runs["load-all"], [selected[5]], "1051.000", "1052.000"
        )
        assert_summary_tamper_invalid(
            runs["memtier"], [selected[6]], "1.100", "1.101"
        )
        assert_summary_tamper_invalid(
            runs["micro"], [selected[8]], "9000", "9001"
        )
        assert_summary_tamper_invalid(
            runs["micro"], [selected[8]], "30.000", "30.001"
        )

        # CPU snapshots and the post-board marker are optional metadata.  The
        # fixtures intentionally omit all three and must still pass.
        for run in runs.values():
            assert not (run / "cpufreq.txt").exists()
            assert not (run / "post-cpufreq.txt").exists()
            assert not (run / "post-board-state.env").exists()

        # Link speed/duplex and client CPU/NIC data remain checksummed
        # metadata, but their values do not decide matrix PASS.
        macb_parent = runs["macb"]
        server_session_path = macb_parent / "server" / "session.env"
        server_session = read_env(server_session_path)
        server_session["link_speed_mbps"] = "100"
        server_session["link_duplex"] = "half"
        write_env(server_session_path, server_session)
        client_platform_path = macb_parent / "client" / "client-platform.env"
        client_platform = read_env(client_platform_path)
        client_platform["cpufreq_policy0_scaling_min_freq"] = "3600000"
        client_platform["cpufreq_policy0_scaling_max_freq"] = "1200000"
        client_platform["nic_speed_mbps"] = "100"
        client_platform["nic_duplex"] = "half"
        write_env(client_platform_path, client_platform)
        refresh_macb_integrity(macb_parent)
        assert_pass(root, selected[7])

        # Updating only the verifier hash in the verifier-owned summary (and
        # its parent checksum) must not detach it from the two raw cohorts.
        validation_path = macb_parent / "session-validation.env"
        parent_status_path = macb_parent / "session.status"
        original_validation = validation_path.read_text()
        original_parent_status = parent_status_path.read_text()
        forged_verifier_sha = fake_digest("forged-macb-verifier")
        validation = read_env(validation_path)
        assert validation["verifier_sha256"] == VERIFY_MACB_SHA256
        validation["verifier_sha256"] = forged_verifier_sha
        write_env(validation_path, validation)
        parent_status = read_env(parent_status_path)
        parent_status["validation_sha256"] = hashlib.sha256(
            validation_path.read_bytes()
        ).hexdigest()
        write_env(parent_status_path, parent_status)
        candidate = matrix.evaluate_macb(macb_parent, selected[7])
        assert candidate.state == matrix.INVALID, candidate
        assert "verifier" in candidate.reason, candidate
        write(validation_path, original_validation)
        write(parent_status_path, original_parent_status)
        assert_pass(root, selected[7])

        # Forging the same verifier digest in both bench manifests, then
        # refreshing both result manifests and all parent archive hashes,
        # still cannot match the verifier-owned summary.
        bench_manifests = (
            macb_parent / "server" / "bench-files.sha256",
            macb_parent / "client" / "bench-files.sha256",
        )
        original_bench_manifests = {
            path: path.read_text() for path in bench_manifests
        }
        verifier_row = (
            f"{VERIFY_MACB_SHA256}  ./module/macb/verify-session.sh\n"
        )
        forged_row = (
            f"{forged_verifier_sha}  ./module/macb/verify-session.sh\n"
        )
        for path, original in original_bench_manifests.items():
            assert original.count(verifier_row) == 1
            write(path, original.replace(verifier_row, forged_row, 1))
        refresh_macb_integrity(macb_parent)
        candidate = matrix.evaluate_macb(macb_parent, selected[7])
        assert candidate.state == matrix.INVALID, candidate
        assert "verifier" in candidate.reason, candidate
        for path, original in original_bench_manifests.items():
            write(path, original)
        refresh_macb_integrity(macb_parent)
        assert_pass(root, selected[7])

        # Manifest aliases, nested control-file names, non-regular entries and
        # ancestor symlinks are all invalid result trees.
        manifest = runs["pts"] / "result-files.sha256"
        original_manifest = manifest.read_text()
        first_line = original_manifest.splitlines()[0]
        digest, filename = first_line.split("  ", 1)
        write(manifest, original_manifest + f"{digest}  {filename[2:]}\n")
        assert matrix.evaluate_standard(runs["pts"], pts_cell).state == matrix.INVALID
        write(manifest, original_manifest)

        nested_status = runs["pts"] / "nested" / "run.status"
        write(nested_status, "not-a-control-file\n")
        assert matrix.evaluate_standard(runs["pts"], pts_cell).state == matrix.INVALID
        nested_status.unlink()
        nested_status.parent.rmdir()

        fifo = runs["pts"] / "unexpected.fifo"
        os.mkfifo(fifo)
        assert matrix.evaluate_standard(runs["pts"], pts_cell).state == matrix.INVALID
        fifo.unlink()

        symlink_root = Path(temporary) / "symlink-results"
        symlink_root.mkdir()
        (symlink_root / "pts-primitive").symlink_to(
            root / "pts-primitive", target_is_directory=True
        )
        assert matrix.evaluate_cell(symlink_root, pts_cell).status == matrix.INVALID

        fio_run = runs["fio"]
        fio_raw = fio_run / "dm-zero-run1.json"
        original_fio_raw = fio_raw.read_text()
        fio_payload = json.loads(original_fio_raw)
        fio_payload["jobs"][0]["read"]["bw"] = 999
        write(fio_raw, json.dumps(fio_payload))
        rewrite_manifest(fio_run)
        assert matrix.evaluate_cell(root, selected[3]).status == matrix.INVALID
        assert matrix.evaluate_cell(root, selected[4]).status == matrix.INVALID
        write(fio_raw, original_fio_raw)
        rewrite_manifest(fio_run)

        dependency_manifest = fio_run / "dependency-binaries.sha256"
        original_dependencies = dependency_manifest.read_text()
        write(
            dependency_manifest,
            "".join(
                line
                for line in original_dependencies.splitlines(keepends=True)
                if not line.endswith("  fio\n")
            ),
        )
        rewrite_manifest(fio_run)
        assert matrix.evaluate_cell(root, selected[3]).status == matrix.INVALID
        assert matrix.evaluate_cell(root, selected[4]).status == matrix.INVALID
        write(dependency_manifest, original_dependencies)
        rewrite_manifest(fio_run)

        dependency_paths_manifest = fio_run / "dependency-files.tsv"
        original_dependency_paths_manifest = (
            dependency_paths_manifest.read_text()
        )
        write(
            dependency_manifest,
            original_dependencies
            + f"{fake_digest('hash-only-extra')}  hash-only-extra\n",
        )
        rewrite_manifest(fio_run)
        assert matrix.evaluate_cell(root, selected[3]).status == matrix.INVALID
        assert matrix.evaluate_cell(root, selected[4]).status == matrix.INVALID
        write(dependency_manifest, original_dependencies)
        rewrite_manifest(fio_run)

        write(
            dependency_paths_manifest,
            original_dependency_paths_manifest
            + "path-only-extra\t/fixture/path-only-extra\n",
        )
        rewrite_manifest(fio_run)
        assert matrix.evaluate_cell(root, selected[3]).status == matrix.INVALID
        assert matrix.evaluate_cell(root, selected[4]).status == matrix.INVALID
        write(dependency_paths_manifest, original_dependency_paths_manifest)
        rewrite_manifest(fio_run)

        listener = runs["micro"] / "tcp-listener.env"
        original_listener = listener.read_text()
        write(
            listener,
            original_listener.replace(
                "post_identity=dev=2049",
                "post_identity=dev=2050",
            ),
        )
        rewrite_manifest(runs["micro"])
        assert matrix.evaluate_cell(root, selected[8]).status == matrix.INVALID
        write(listener, original_listener)
        rewrite_manifest(runs["micro"])

        # bpftool omits both zero-valued runtime fields before a BPF
        # program's first invocation.  The pair is a valid 0/0 baseline,
        # while a partially present pair remains invalid.
        micro_before = next(runs["micro"].glob("run-1-*-before.json"))
        micro_after = Path(str(micro_before).replace("-before.json", "-after.json"))
        original_micro_before = micro_before.read_text()
        original_micro_after = micro_after.read_text()
        zero_baseline = json.loads(original_micro_before)
        zero_baseline[0].pop("run_time_ns")
        zero_baseline[0].pop("run_cnt")
        zero_after = json.loads(original_micro_after)
        zero_after[0]["run_time_ns"] = 3000
        zero_after[0]["run_cnt"] = 100
        write(micro_before, json.dumps(zero_baseline))
        write(micro_after, json.dumps(zero_after))
        rewrite_manifest(runs["micro"])
        assert_pass(root, selected[8])
        zero_baseline[0]["run_time_ns"] = 0
        write(micro_before, json.dumps(zero_baseline))
        rewrite_manifest(runs["micro"])
        assert matrix.evaluate_cell(root, selected[8]).status == matrix.INVALID
        write(micro_before, original_micro_before)
        write(micro_after, original_micro_after)
        rewrite_manifest(runs["micro"])

        micro_100_root = root.parent / "micro-100-results"
        micro_100 = make_micro(micro_100_root, selected[8], runs=100, traffic_seconds=5)
        assert_pass(micro_100_root, selected[8])
        micro_5s = matrix.evaluate_cell(micro_100_root, selected[8])
        micro_30s = matrix.evaluate_cell(root, selected[8])
        matrix.apply_cohort_checks([micro_5s, micro_30s])
        assert micro_5s.status == micro_30s.status == matrix.MIXED
        assert "ebpf-micro-xdp-filter-traffic-seconds" in micro_5s.reason

        workload_command = micro_100 / "workload-run-100.command"
        original_command = workload_command.read_text()
        write(workload_command, original_command.replace("-l 5", "-l 30"))
        rewrite_manifest(micro_100)
        assert matrix.evaluate_cell(micro_100_root, selected[8]).status == matrix.INVALID
        write(workload_command, original_command)
        rewrite_manifest(micro_100)
        # Keep both summaries consistent with each other but corrupt their
        # mean so the validator must detect it by comparing the raw counters.
        for name in ("summary.txt", "repetition-stats.csv"):
            path = micro_100 / name
            write(path, path.read_text().replace("30.000000", "31.000000"))
        rewrite_manifest(micro_100)
        assert matrix.evaluate_cell(micro_100_root, selected[8]).status == matrix.INVALID

        micro_1000_root = root.parent / "micro-1000-results"
        micro_1000 = make_micro(micro_1000_root, selected[8], runs=1000, traffic_seconds=5)
        assert "xdp-filter,1000,30.000000,0.000000" in (
            micro_1000 / "repetition-stats.csv"
        ).read_text().splitlines()
        assert_pass(micro_1000_root, selected[8])

        macro_run = runs["macro"]
        macro_config_path = macro_run / "resolved-config.env"
        original_macro_config = read_env(macro_config_path)
        for key, bad_value in (
            ("MACRO_COOLDOWN_SECONDS", "59"),
            ("NET_IFACE", "end0"),
            ("FORWARD_IFACES", "lo end0"),
            ("XDP_MODE", "native"),
        ):
            changed_config = dict(original_macro_config)
            changed_config[key] = bad_value
            write_env(macro_config_path, changed_config)
            rewrite_manifest(macro_run)
            assert (
                matrix.evaluate_cell(root, selected[9]).status
                == matrix.INVALID
            )
        write_env(macro_config_path, original_macro_config)
        rewrite_manifest(macro_run)

        composite = macro_run / "pts-result-fixture" / "composite.xml"
        original_composite = composite.read_text()
        write(
            composite,
            original_composite.replace(
                "<RawString>1:2:3</RawString>",
                "<RawString>nan:2:3</RawString>",
                1,
            ),
        )
        rewrite_manifest(macro_run)
        assert matrix.evaluate_cell(root, selected[9]).status == matrix.INVALID
        write(composite, original_composite)
        rewrite_manifest(macro_run)

        profile_pre = macro_run / "nginx-profile-pre.sh"
        original_profile_pre = profile_pre.read_text()
        write(profile_pre, original_profile_pre + "\ntampered\n")
        rewrite_manifest(macro_run)
        assert matrix.evaluate_cell(root, selected[9]).status == matrix.INVALID
        write(profile_pre, original_profile_pre)
        rewrite_manifest(macro_run)

        workload_copy = macro_run / "nginx-test.html"
        original_workload = workload_copy.read_bytes()
        original_workload_mode = workload_copy.stat().st_mode & 0o777

        # A checksummed result is still invalid when a copied workload input
        # is absent, differs from its dependency hash, or is left writable.
        workload_copy.unlink()
        rewrite_manifest(macro_run)
        assert matrix.evaluate_cell(root, selected[9]).status == matrix.INVALID
        workload_copy.write_bytes(original_workload)
        workload_copy.chmod(original_workload_mode)
        rewrite_manifest(macro_run)

        workload_copy.chmod(0o644)
        workload_copy.write_bytes(original_workload + b"\ntampered\n")
        workload_copy.chmod(0o444)
        rewrite_manifest(macro_run)
        assert matrix.evaluate_cell(root, selected[9]).status == matrix.INVALID
        workload_copy.chmod(0o644)
        workload_copy.write_bytes(original_workload)
        workload_copy.chmod(original_workload_mode)
        rewrite_manifest(macro_run)

        workload_copy.chmod(0o644)
        rewrite_manifest(macro_run)
        assert matrix.evaluate_cell(root, selected[9]).status == matrix.INVALID
        workload_copy.chmod(original_workload_mode)
        rewrite_manifest(macro_run)

        dependency_paths = macro_run / "dependency-files.tsv"
        original_dependency_paths = dependency_paths.read_text()
        write(
            dependency_paths,
            original_dependency_paths.replace(
                "pts-nginx-config\t/fixture/pts-nginx/nginx_/conf/nginx.conf\n",
                "pts-nginx-config\t/fixture/pts-nginx/other/nginx.conf\n",
            ),
        )
        rewrite_manifest(macro_run)
        assert matrix.evaluate_cell(root, selected[9]).status == matrix.INVALID
        write(dependency_paths, original_dependency_paths)
        rewrite_manifest(macro_run)

        write(
            dependency_paths,
            original_dependency_paths.replace(
                "pts-nginx-tls-key\t/fixture/pts-nginx/localhost.key\n",
                "pts-nginx-tls-key\t/fixture/pts-nginx/other.key\n",
            ),
        )
        rewrite_manifest(macro_run)
        assert matrix.evaluate_cell(root, selected[9]).status == matrix.INVALID
        write(dependency_paths, original_dependency_paths)
        rewrite_manifest(macro_run)

        macro_dependencies = macro_run / "dependency-binaries.sha256"
        original_macro_dependencies = macro_dependencies.read_text()
        write(
            macro_dependencies,
            "".join(
                line
                for line in original_macro_dependencies.splitlines(keepends=True)
                if not line.endswith("  pts-nginx-tls-key\n")
            ),
        )
        rewrite_manifest(macro_run)
        assert matrix.evaluate_cell(root, selected[9]).status == matrix.INVALID
        write(macro_dependencies, original_macro_dependencies)
        rewrite_manifest(macro_run)

        original_macro_candidate = assert_pass(root, selected[9])
        original_key_digest = fake_digest("pts-nginx-tls-key")
        tampered_key_digest = fake_digest("tampered-pts-nginx-tls-key")
        write(
            macro_dependencies,
            original_macro_dependencies.replace(
                f"{original_key_digest}  pts-nginx-tls-key\n",
                f"{tampered_key_digest}  pts-nginx-tls-key\n",
            ),
        )
        rewrite_manifest(macro_run)
        tampered_macro_candidate = assert_pass(root, selected[9])
        key_cohort = [original_macro_candidate, tampered_macro_candidate]
        matrix.apply_cohort_checks(key_cohort)
        assert all(result.status == matrix.MIXED for result in key_cohort)
        assert all("pts-nginx-tls-key" in result.reason for result in key_cohort)
        write(macro_dependencies, original_macro_dependencies)
        rewrite_manifest(macro_run)

        guard_state_path = macro_run / "nginx-guard-state.json"
        original_guard_state = guard_state_path.read_text()
        guard_state_path.chmod(0o600)
        rewrite_manifest(macro_run)
        assert matrix.evaluate_cell(root, selected[9]).status == matrix.INVALID
        guard_state_path.chmod(0o444)
        rewrite_manifest(macro_run)

        tampered_guard_state = json.loads(original_guard_state)
        tampered_guard_state["events"][3]["master_pid"] = (
            tampered_guard_state["events"][0]["master_pid"]
        )
        tampered_guard_state["events"][3]["master_starttime_ticks"] = (
            tampered_guard_state["events"][0]["master_starttime_ticks"]
        )
        guard_state_path.chmod(0o644)
        write(guard_state_path, json.dumps(tampered_guard_state))
        guard_state_path.chmod(0o444)
        rewrite_manifest(macro_run)
        assert matrix.evaluate_cell(root, selected[9]).status == matrix.INVALID
        guard_state_path.chmod(0o644)
        write(guard_state_path, original_guard_state)
        guard_state_path.chmod(0o444)
        rewrite_manifest(macro_run)

        nonconsecutive_guard_reuse = json.loads(original_guard_state)
        for event in nonconsecutive_guard_reuse["events"][6:9]:
            event["master_pid"] = (
                nonconsecutive_guard_reuse["events"][0]["master_pid"]
            )
            event["master_starttime_ticks"] = (
                nonconsecutive_guard_reuse["events"][0][
                    "master_starttime_ticks"
                ]
            )
            event["listener_owner_pids"] = (
                nonconsecutive_guard_reuse["events"][0][
                    "listener_owner_pids"
                ]
            )
        guard_state_path.chmod(0o644)
        write(guard_state_path, json.dumps(nonconsecutive_guard_reuse))
        guard_state_path.chmod(0o444)
        rewrite_manifest(macro_run)
        assert matrix.evaluate_cell(root, selected[9]).status == matrix.INVALID
        guard_state_path.chmod(0o644)
        write(guard_state_path, original_guard_state)
        guard_state_path.chmod(0o444)
        rewrite_manifest(macro_run)

        # PTS/localversion differences are intentionally ignored, but a
        # generic kernel option mismatch must poison every affected cohort.
        macro_kernel = macro_run / "kernel-config.gz"
        original_kernel = macro_kernel.read_bytes()
        original_kernel_checksum = (
            macro_run / "kernel-config.gz.sha256"
        ).read_text()
        kernel_text = gzip.decompress(original_kernel).decode()
        assert "CONFIG_BPF_JIT=y" in kernel_text
        changed_kernel = gzip.compress(
            kernel_text.replace("CONFIG_BPF_JIT=y", "# CONFIG_BPF_JIT is not set").encode(),
            mtime=0,
        )
        macro_kernel.write_bytes(changed_kernel)
        write(
            macro_run / "kernel-config.gz.sha256",
            f"{hashlib.sha256(changed_kernel).hexdigest()}  kernel-config.gz\n",
        )
        rewrite_manifest(macro_run)
        changed_macro = assert_pass(root, selected[9])
        kernel_mixed = [
            assert_pass(root, cell)
            for cell in selected
        ]
        assert changed_macro.config_hashes["kernel-base-config"] != (
            kernel_mixed[0].config_hashes["kernel-base-config"]
        )
        matrix.apply_cohort_checks(kernel_mixed)
        assert all(result.status == matrix.MIXED for result in kernel_mixed)
        macro_kernel.write_bytes(original_kernel)
        write(
            macro_run / "kernel-config.gz.sha256",
            original_kernel_checksum,
        )
        rewrite_manifest(macro_run)

        spec_rsf = next((runs["spec"] / "spec-result").glob("*.rsf"))
        original_spec_rsf = spec_rsf.read_text()
        write(
            spec_rsf,
            original_spec_rsf.replace(
                f"spec.cpu2017.suitehash: {fake_digest('spec-suite') * 2}",
                "spec.cpu2017.suitehash: invalid",
            ),
        )
        rewrite_manifest(runs["spec"])
        assert matrix.evaluate_cell(root, selected[2]).status == matrix.INVALID
        write(spec_rsf, original_spec_rsf)
        rewrite_manifest(runs["spec"])

        load_checksum = runs["load-all"] / "modules" / "veth.sha256"
        original_module_checksum = load_checksum.read_text()
        write(load_checksum, "garbage\n")
        rewrite_manifest(runs["load-all"])
        assert matrix.evaluate_cell(root, selected[5]).status == matrix.INVALID
        write(load_checksum, original_module_checksum)
        rewrite_manifest(runs["load-all"])

        module_identity = (
            runs["load-all"] / "modules" / "veth.file-identity.env"
        )
        original_identity = module_identity.read_text()
        write(module_identity, original_identity.replace("identity_match=yes", "identity_match=no"))
        rewrite_manifest(runs["load-all"])
        assert matrix.evaluate_cell(root, selected[5]).status == matrix.INVALID
        write(module_identity, original_identity)
        rewrite_manifest(runs["load-all"])

        lmbench_status = runs["lmbench"] / "lmbench-git-status.txt"
        write(lmbench_status, " M src/memsize.c\n M src/lat_syscall.c\n")
        rewrite_manifest(runs["lmbench"])
        assert matrix.evaluate_cell(root, selected[1]).status == matrix.INVALID
        write(lmbench_status, " M src/memsize.c\n")
        rewrite_manifest(runs["lmbench"])

        lmbench_paths = runs["lmbench"] / "dependency-files.tsv"
        original_lmbench_paths = lmbench_paths.read_text()
        write(
            lmbench_paths,
            "".join(
                line
                for line in original_lmbench_paths.splitlines(keepends=True)
                if not line.startswith("lmbench/")
            ),
        )
        rewrite_manifest(runs["lmbench"])
        assert matrix.evaluate_cell(root, selected[1]).status == matrix.INVALID
        write(lmbench_paths, original_lmbench_paths)
        rewrite_manifest(runs["lmbench"])

        build_labels_are_metadata = deepcopy(passing)
        build_labels_are_metadata[0].uboot_label = "uboot-a"
        build_labels_are_metadata[1].uboot_label = "uboot-b"
        build_labels_are_metadata[0].kernel_label = "kernel-a"
        build_labels_are_metadata[1].kernel_label = "kernel-b"
        matrix.apply_cohort_checks(build_labels_are_metadata)
        assert all(
            result.status == matrix.PASS
            for result in build_labels_are_metadata
        )

        code_mixed = deepcopy(passing)
        code_mixed[0].code_signature = fake_digest("different-code")
        matrix.apply_cohort_checks(code_mixed)
        assert all(result.status == matrix.MIXED for result in code_mixed)

        binary_mixed = deepcopy(passing)
        binary_mixed[-1].binary_hashes["xdp-filter"] = fake_digest(
            "different-xdp-filter"
        )
        matrix.apply_cohort_checks(binary_mixed)
        assert binary_mixed[-2].status == matrix.MIXED
        assert binary_mixed[-1].status == matrix.MIXED

        module_mixed = deepcopy(passing)
        module_mixed[5].module_hashes["veth"] = fake_digest("different-veth")
        matrix.apply_cohort_checks(module_mixed)
        assert module_mixed[5].status == matrix.MIXED
        assert module_mixed[6].status == matrix.MIXED

        config_mixed = deepcopy(passing)
        lmbench_peer = deepcopy(config_mixed[1])
        lmbench_peer.cell = required_cell("lmbench", "pts", "zynqmp")
        lmbench_peer.config_hashes["lmbench-config"] = fake_digest(
            "different-lmbench-config"
        )
        config_mixed.append(lmbench_peer)
        matrix.apply_cohort_checks(config_mixed)
        assert config_mixed[1].status == matrix.MIXED
        assert config_mixed[-1].status == matrix.MIXED

        # org/pts_mod MACB cells do not form a platform cohort.  Their
        # workload/binary checks remain per-result, but simply spanning both
        # variants must not turn either result into MIXED.
        macb_cross_variant = deepcopy(passing)
        macb_peer = deepcopy(macb_cross_variant[7])
        macb_peer.cell = optional_macb_cell("pts_mod")
        macb_cross_variant.append(macb_peer)
        matrix.apply_cohort_checks(macb_cross_variant)
        assert macb_cross_variant[7].status == matrix.PASS
        assert macb_cross_variant[-1].status == matrix.PASS

        completed = [
            matrix.CellResult(
                cell,
                matrix.PASS,
                "fixture",
                "ok",
            )
            for cell in matrix.CELLS
        ]
        matrix.apply_cohort_checks(completed)
        assert all(result.status == matrix.PASS for result in completed)

        process = subprocess.run(
            [
                sys.executable,
                "-B",
                str(MATRIX_PATH),
                "--results-root",
                str(root),
                "--json",
            ],
            cwd=BENCH_ROOT,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert process.returncode == 1, process.stderr
        payload = json.loads(process.stdout)
        required_selected = [
            cell for cell in selected if cell in matrix.CELLS
        ]
        assert payload["required"] == 25
        assert payload["passed"] == len(required_selected)
        assert payload["counts"]["MISSING"] == 25 - len(required_selected)

    print("matrix_status_tests=OK required=25 pass_cells=8")


if __name__ == "__main__":
    main()
