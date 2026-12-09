#!/usr/bin/env python3
"""Run and account for the ARM64 PTS diagnostic-root experiment.

Kernel counts are evidence; this program never infers PTBR writes from elapsed
time, attempted calls, successful normal PTScalls, or stress-ng metrics.
"""

import argparse
import csv
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import struct
import subprocess
import sys
import time
import uuid


DEFAULT_SYSFS = Path("/sys/kernel/pts_test/pts_retention")
COUNTERS = ("attempted", "n_main", "expected_rejects", "decoy_detections",
            "unexpected_exceptions", "incomplete_or_unclassified")
TERMINAL = {"complete", "stopped", "failed", "error"}
HEARTBEAT_SECONDS = 1800
RUN_OPTIONS = ("local", "multi", "both")
FAR_BRANCH_COMM_PREFIX = "stress-ng-far"
DEFAULT_FAR_BRANCH_PAGES = 1024
DEFAULT_HUGE_FAR_PAGES = 16
EXTERNAL_HUGE_SCHEMA = 2
MIXED_PRESSURE_SCHEMA = 2
MIXED_PROFILE_KEYS = ("pages_4k", "pages_2m")


def utc_now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def read_text(path, default="unavailable"):
    try:
        return Path(path).read_text().strip()
    except (OSError, UnicodeError):
        return default


def command_output(args, timeout=20):
    try:
        result = subprocess.run(args, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True,
                                timeout=timeout, check=False)
        return {"argv": args, "returncode": result.returncode,
                "output": result.stdout}
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"argv": args, "error": str(error)}


def parse_status(text):
    """Accept one key=value per line, or space separated kernel fields."""
    result = {}
    for token in text.split():
        if "=" not in token:
            continue
        key, value = token.split("=", 1)
        if not re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]*", key):
            raise ValueError("invalid status field: " + key)
        if key in result:
            raise ValueError("duplicate status field: " + key)
        if re.fullmatch(r"-?(?:0x[0-9a-fA-F]+|[0-9]+)", value):
            result[key] = int(value, 16 if "x" in value else 10)
        else:
            result[key] = value
    if "state" not in result:
        raise ValueError("kernel status has no state")
    return result


def read_status(path):
    raw = Path(path).read_text()
    return raw, parse_status(raw)


def write_command(path, command):
    with Path(path).open("w") as stream:
        stream.write(command + "\n")


def cpu_list(text):
    result = set()
    for item in text.strip().split(","):
        if not item:
            continue
        if "-" in item:
            first, last = map(int, item.split("-", 1))
            if first > last:
                raise ValueError("reversed CPU range")
            result.update(range(first, last + 1))
        else:
            result.add(int(item))
    return sorted(result)


def topology():
    root = Path("/sys/devices/system/cpu")
    online = cpu_list((root / "online").read_text())
    cpus = []
    for cpu in online:
        directory = root / ("cpu%d/topology" % cpu)
        cpus.append({"cpu": cpu,
                     "package": read_text(directory / "physical_package_id"),
                     "core": read_text(directory / "core_id"),
                     "siblings": cpu_list(read_text(directory / "thread_siblings_list", str(cpu)))})
    control = read_text(root / "smt/control")
    active = read_text(root / "smt/active")
    multiple = any(len(set(row["siblings"]) & set(online)) > 1 for row in cpus)
    if multiple or active == "1":
        state = "enabled"
    elif control in ("off", "forceoff"):
        state = "disabled"
    elif control == "notsupported" or (platform.machine() in ("aarch64", "arm64") and
                                         all(len(row["siblings"]) == 1 for row in cpus)):
        state = "not_present"
    else:
        state = "unverified"
    return {"online": online, "cpus": cpus, "smt": state,
            "smt_control": control, "smt_active": active,
            "runner_affinity": sorted(os.sched_getaffinity(0))}


def background_cpus(topo, worker):
    require_worker_topology(topo, worker)
    allowed = set(topo["runner_affinity"])
    seen = set()
    selected = []
    worker_row = next(row for row in topo["cpus"] if row["cpu"] == worker)
    for row in topo["cpus"]:
        same_core = (row["package"], row["core"]) == (worker_row["package"], worker_row["core"])
        # On machines lacking core IDs, sibling sets still identify a core.
        if "unavailable" in (row["package"], row["core"]):
            same_core = worker in row["siblings"]
            core = tuple(row["siblings"])
        else:
            core = (row["package"], row["core"])
        if same_core or row["cpu"] not in allowed or core in seen:
            continue
        seen.add(core)
        selected.append(row["cpu"])
    if not selected:
        raise ValueError("no other permitted physical core for stress-ng")
    return selected


def require_worker_topology(topo, worker):
    if worker not in topo["online"]:
        raise ValueError("worker CPU is offline")
    if topo["smt"] not in ("disabled", "not_present"):
        raise ValueError("SMT must be disabled, or absent, before running")


def requested_seconds(args):
    """Keep a single integer-second duration for kernel, stress and evidence."""
    hours = getattr(args, "time", None)
    seconds = args.seconds
    if hours is not None and seconds is not None:
        raise ValueError("--time and --seconds are mutually exclusive")
    if hours is not None:
        if hours < 1 or hours > 168:
            raise ValueError("--time must be 1..168 whole hours")
        return hours * 3600
    seconds = 30 if seconds is None else seconds
    if seconds < 1 or seconds > 7 * 86400:
        raise ValueError("--seconds must be 1..604800")
    return seconds


def main_run_command(args):
    """Expose absent local pressure in the kernel profile, not just the runner."""
    local = args.option in ("local", "both")
    if args.option not in RUN_OPTIONS:
        raise ValueError("unknown run option")
    if args.pages_2m:
        if not local:
            raise ValueError("--pages-2m applies only with local pressure")
        return "run_mixed %d %d %d %d %d %d 1" % (
            args.cpu, args.seconds, args.pages, args.pages_2m,
            int(args.shuffle), args.seed)
    return "run %d %d %d %d %d %d %d" % (
        args.cpu, args.seconds, args.pages if local else 0,
        int(args.shuffle) if local else 0, args.seed,
        args.leaf_bytes if local else 0, int(local))


def requested_control_profile(args):
    mixed = args.pages_2m > 0
    profile = {"cpu": args.cpu, "pages": args.pages + args.pages_2m if mixed else args.pages,
               "shuffle": int(args.shuffle), "seed": args.seed,
               "leaf_bytes": 0 if mixed else args.leaf_bytes, "local_pressure": 1}
    if mixed:
        profile.update(pages_4k=args.pages, pages_2m=args.pages_2m)
    return profile


def requested_main_profile(args):
    local = args.option in ("local", "both")
    mixed = local and args.pages_2m > 0
    profile = {"cpu": args.cpu,
               "pages": (args.pages + args.pages_2m if mixed else args.pages) if local else 0,
               "shuffle": int(args.shuffle) if local else 0, "seed": args.seed,
               "leaf_bytes": (0 if mixed else args.leaf_bytes) if local else 0,
               "local_pressure": int(local), "option": args.option,
               "requested_seconds": args.seconds,
               "requested_hours": getattr(args, "time", None)}
    if mixed:
        profile.update(pages_4k=args.pages, pages_2m=args.pages_2m)
    return profile


def validate_local_pressure_args(args):
    """Reject an unsupported mixed request before creating an evidence directory."""
    if args.pages_2m < 0 or args.pages_2m > 16:
        raise ValueError("--pages-2m must be 0..16")
    if args.pages_2m:
        if not 1 <= args.pages <= 2048:
            raise ValueError("mixed --pages must be 1..2048")
        if args.leaf_bytes != 4096:
            raise ValueError("--leaf-bytes=2097152 cannot be combined with --pages-2m")
        if args.command == "run" and args.option == "multi":
            raise ValueError("--pages-2m applies only with local pressure")


def control_command(args):
    if args.pages_2m:
        return "controls_mixed %d %d %d %d %d" % (
            args.cpu, args.pages, args.pages_2m, int(args.shuffle), args.seed)
    return "controls %d %d %d %d %d" % (
        args.cpu, args.pages, int(args.shuffle), args.seed, args.leaf_bytes)


def mixed_leaf_verification_errors(status, profile, prefix):
    """Require observed executable PTEs and block PMDs, not an aligned stride."""
    if not profile.get("pages_2m"):
        return []
    errors = []
    for leaf in ("4k", "2m"):
        key = "verified_pages_" + leaf
        if status.get(key) != profile.get("pages_" + leaf):
            errors.append(prefix + "_" + key + "_mismatch")
    for key, descriptor_type in (("chain_pte_first", 3), ("chain_pte_last", 3),
                                 ("chain_pmd_first", 1), ("chain_pmd_last", 1)):
        descriptor = status.get(key)
        if not isinstance(descriptor, int) or descriptor & 3 != descriptor_type:
            errors.append(prefix + "_" + key + "_invalid")
    return errors


def require_mixed_leaf_verification(status, profile, prefix):
    errors = mixed_leaf_verification_errors(status, profile, prefix)
    if errors:
        raise RuntimeError(errors[0])


def require_control_profile(status, profile):
    for key, expected in profile.items():
        if status.get(key) != expected:
            raise RuntimeError("control_profile_mismatch_" + key)
    require_mixed_leaf_verification(status, profile, "control")


def require_guarded_global_trp(status):
    """Check the running-kernel state required for a guarded run."""
    if status.get("remote_tlbi_control") != "host_el1_guarded":
        raise RuntimeError("host_el1_tlbi_guard_not_active")
    if status.get("control_direct_a2") != 1:
        raise RuntimeError("guarded_direct_a2_control_missing")
    for key in ("a_desc", "b_desc"):
        descriptor = status.get(key)
        if not isinstance(descriptor, int) or not descriptor or descriptor & (1 << 11):
            raise RuntimeError("trp_global_descriptor_not_verified_" + key)


def require_kernel_profile(status, profile):
    """Stop before a long run if the kernel did not select the requested mode."""
    keys = ("cpu", "pages", "shuffle", "seed", "leaf_bytes", "local_pressure")
    if profile.get("pages_2m"):
        keys += MIXED_PROFILE_KEYS
    for key in keys:
        if status.get(key) != profile.get(key):
            raise RuntimeError("kernel_profile_mismatch_" + key)
    if status.get("seconds") != profile.get("requested_seconds"):
        raise RuntimeError("kernel_profile_mismatch_seconds")


def vmstat():
    result = {}
    for line in Path("/proc/vmstat").read_text().splitlines():
        key, value = line.split()
        if key in ("oom_kill", "pgmajfault", "pswpin", "pswpout"):
            result[key] = int(value)
    return result


def available_memory():
    fields = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
    return int(fields["MemAvailable"].split()[0]) * 1024


def proc_record(path):
    """Read /proc stat without confusing a comm containing spaces or ')' ."""
    try:
        text = (path / "stat").read_text()
        left, right = text.index("("), text.rindex(")")
        fields = text[right + 2:].split()
        return {"pid": int(text[:left].strip()), "name": text[left + 1:right],
                "state": fields[0], "ppid": int(fields[1]),
                "ticks": int(fields[11]) + int(fields[12]),
                "start_ticks": int(fields[19]), "rss_pages": int(fields[21]),
                "affinity": sorted(os.sched_getaffinity(int(text[:left].strip())))}
    except (OSError, ValueError, IndexError):
        return None


def stress_snapshot(pid):
    records = {}
    for directory in Path("/proc").iterdir():
        if directory.name.isdigit():
            record = proc_record(directory)
            if record:
                records[record["pid"]] = record
    family = {pid}
    while True:
        expanded = family | {key for key, row in records.items() if row["ppid"] in family}
        if family == expanded:
            break
        family = expanded
    members = [records[key] for key in sorted(family) if key in records]
    groups = {}
    for kind, prefix in (("far_branch", FAR_BRANCH_COMM_PREFIX), ("vm", "stress-ng-vm")):
        group = [row for row in members if row["name"].startswith(prefix) and row["state"] != "Z"]
        groups[kind] = {"pids": [row["pid"] for row in group],
                        "ticks": sum(row["ticks"] for row in group),
                        "rss_bytes": sum(row["rss_pages"] for row in group) * os.sysconf("SC_PAGE_SIZE")}
    return {"members": members, "groups": groups, "vmstat": vmstat(),
            "mem_available_bytes": available_memory()}


def far_branch_rows(snapshot):
    return [row for row in snapshot["members"]
            if row["name"].startswith(FAR_BRANCH_COMM_PREFIX) and row["state"] != "Z"]


def pin_far_branch_workers(snapshot, cpus):
    """Pin every live far-branch process before main and record its identity."""
    rows = sorted(far_branch_rows(snapshot), key=lambda row: row["pid"])
    if len(rows) != len(cpus):
        raise RuntimeError("stress_far_branch_worker_count_mismatch")
    workers = {}
    for row, cpu in zip(rows, cpus):
        os.sched_setaffinity(row["pid"], {cpu})
        pinned = proc_record(Path("/proc") / str(row["pid"]))
        if (pinned is None or pinned["name"] != row["name"] or
                pinned["start_ticks"] != row["start_ticks"] or
                pinned["affinity"] != [cpu]):
            raise RuntimeError("stress_far_branch_pin_not_verified")
        workers[row["pid"]] = {"cpu": cpu, "start_ticks": row["start_ticks"]}
    return workers


def far_branch_command(stress_ng, cpus, pages, seconds, vm_bytes):
    return ["taskset", "-c", ",".join(map(str, cpus)), stress_ng,
            "--far-branch", str(len(cpus)), "--far-branch-pages", str(pages),
            "--vm", "1", "--vm-bytes", str(vm_bytes), "--vm-keep",
            "--vm-madvise", "normal",
            "--timeout", str(seconds + 3600) + "s", "--metrics-brief"]


def huge_far_command(binary, cpu, pages, seconds, ready_path):
    return ["taskset", "-c", str(cpu), binary, str(cpu), str(pages),
            str(seconds + 3600), str(ready_path)]


def require_huge_far_preflight(binary):
    if (not isinstance(binary, dict) or not binary.get("path") or
            not isinstance(binary.get("sha256"), str) or
            not Path(binary["path"]).is_file() or
            not os.access(binary["path"], os.X_OK) or
            sha256_file(binary["path"]) != binary["sha256"]):
        raise RuntimeError("huge_far_helper_preflight_failed")


def require_huge_far_ready(ready, pid, cpu, pages, seconds):
    if (not isinstance(ready, dict) or ready.get("schema") != 1 or
            ready.get("pid") != pid or ready.get("cpu") != cpu or
            ready.get("pages_2m") != pages or ready.get("verified_pages_2m") != pages or
            ready.get("anon_huge_kb") != pages * 2048 or
            ready.get("seconds") != seconds + 3600):
        raise RuntimeError("huge_far_ready_verification_failed")
    row = proc_record(Path("/proc") / str(pid))
    if (row is None or row["name"] != "pts-huge-far" or
            row["affinity"] != [cpu] or row["state"] == "Z"):
        raise RuntimeError("huge_far_affinity_not_verified")
    return {"pid": pid, "cpu": cpu, "start_ticks": row["start_ticks"],
            "pages_2m": pages, "verified_pages_2m": pages,
            "anon_huge_kb": ready["anon_huge_kb"]}


def huge_far_snapshot(workers):
    rows = []
    for worker in workers:
        row = proc_record(Path("/proc") / str(worker["pid"]))
        if row is not None:
            rows.append(row)
    return {"workers": rows}


def huge_far_health_errors(previous, current, workers, processes):
    if not workers:
        return ["huge_far_workers_missing"]
    errors = []
    prior = {row["pid"]: row for row in previous.get("workers", [])}
    observed = {row["pid"]: row for row in current.get("workers", [])}
    if len(observed) != len(workers) or set(observed) != {item["pid"] for item in workers}:
        errors.append("huge_far_worker_disappeared_or_replaced")
    for worker in workers:
        pid = worker["pid"]
        row = observed.get(pid)
        earlier = prior.get(pid)
        process = processes.get(worker["cpu"])
        if process is None or process.poll() is not None:
            errors.append("huge_far_worker_exited")
        if row is None:
            continue
        if row["start_ticks"] != worker["start_ticks"]:
            errors.append("huge_far_worker_replaced")
        if row["name"] != "pts-huge-far":
            errors.append("huge_far_worker_identity_changed")
        if row["affinity"] != [worker["cpu"]]:
            errors.append("huge_far_affinity_changed")
        if (earlier is None or earlier["start_ticks"] != worker["start_ticks"] or
                row["ticks"] <= earlier["ticks"]):
            errors.append("huge_far_worker_no_progress")
    return sorted(set(errors))


def start_huge_far_workers(args, manifest, output, cpus, recorder, processes,
                           stop_requested):
    """Launch one pinned helper per other core; return only after PMD proof."""
    binary = manifest["huge_far_helper_binary"]["path"]
    ready_paths = {}
    for cpu in cpus:
        ready_path = output / ("huge-far-cpu%d.ready.json" % cpu)
        log_path = output / ("huge-far-cpu%d.log" % cpu)
        command = huge_far_command(binary, cpu, args.huge_far_pages, args.seconds, ready_path)
        with log_path.open("w") as log:
            process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT,
                                       start_new_session=True)
        processes[cpu] = process
        ready_paths[cpu] = ready_path
        recorder.event("huge_far_started", cpu=cpu, pid=process.pid, argv=command)
    deadline = time.monotonic() + args.stress_start_timeout
    workers = {}
    while len(workers) != len(cpus):
        if stop_requested:
            raise RuntimeError("runner_interrupted")
        for cpu, process in processes.items():
            if process.poll() is not None:
                raise RuntimeError("huge_far_worker_exited_during_startup_cpu_%d" % cpu)
            if cpu in workers or not ready_paths[cpu].is_file():
                continue
            try:
                ready = json.loads(ready_paths[cpu].read_text())
            except (OSError, ValueError) as error:
                raise RuntimeError("huge_far_ready_unreadable_cpu_%d:%s" % (cpu, error)) from error
            worker = require_huge_far_ready(ready, process.pid, cpu,
                                            args.huge_far_pages, args.seconds)
            worker["ready_file"] = ready_paths[cpu].name
            workers[cpu] = worker
            recorder.event("huge_far_ready", worker=worker)
        if len(workers) == len(cpus):
            break
        if time.monotonic() > deadline:
            raise RuntimeError("huge_far_startup_timed_out")
        time.sleep(min(args.poll, 3))
    return [workers[cpu] for cpu in cpus]


def combined_stress_snapshot(stress_pid, huge_workers):
    snapshot = stress_snapshot(stress_pid)
    snapshot["huge_far"] = huge_far_snapshot(huge_workers)
    return snapshot


def health_errors(previous, current, cpus, workers, vm_bytes, oom_start):
    errors = []
    allowed = set(cpus)
    for row in current["members"]:
        if not set(row["affinity"]).issubset(allowed):
            errors.append("stress_affinity_escaped")
    prior = {row["pid"]: row for row in previous["members"] if row["pid"] in workers}
    current_rows = {row["pid"]: row for row in far_branch_rows(current)}
    if (len(current_rows) != len(workers) or
            set(current_rows) != set(workers)):
        errors.append("stress_far_branch_worker_disappeared_or_replaced")
    if sorted(item["cpu"] for item in workers.values()) != sorted(cpus):
        errors.append("stress_far_branch_cpu_coverage_lost")
    for pid, expected in workers.items():
        row = current_rows.get(pid)
        earlier = prior.get(pid)
        if row is None:
            continue
        if row["start_ticks"] != expected["start_ticks"]:
            errors.append("stress_far_branch_worker_replaced")
        if row["affinity"] != [expected["cpu"]]:
            errors.append("stress_far_branch_affinity_changed")
        if (earlier is None or earlier["start_ticks"] != expected["start_ticks"] or
                row["ticks"] <= earlier["ticks"]):
            errors.append("stress_far_branch_worker_no_progress")
    vm_before = previous["groups"]["vm"]
    vm_after = current["groups"]["vm"]
    if not vm_after["pids"] or vm_after["ticks"] <= vm_before["ticks"]:
        errors.append("stress_vm_no_progress")
    if vm_before["pids"] and not set(vm_before["pids"]).issubset(vm_after["pids"]):
        errors.append("stress_vm_worker_disappeared")
    if vm_after["rss_bytes"] < min(vm_bytes // 2, 16 * 1024 * 1024):
        errors.append("stress_vm_rss_too_small")
    if current["vmstat"].get("oom_kill", 0) != oom_start:
        errors.append("oom_kill_observed")
    return sorted(set(errors))


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def live_build_id(path=Path("/sys/kernel/notes")):
    try:
        data = Path(path).read_bytes()
        offset = 0
        while offset + 12 <= len(data):
            namesz, descsz, kind = struct.unpack_from("<III", data, offset)
            offset += 12
            name = data[offset:offset + namesz].rstrip(b"\0")
            offset += (namesz + 3) & ~3
            description = data[offset:offset + descsz]
            offset += (descsz + 3) & ~3
            if name == b"GNU" and kind == 3:
                return description.hex()
    except (OSError, ValueError, struct.error):
        pass
    return None


def collect_manifest(args, topo, output):
    source = Path(args.source).resolve()
    option = getattr(args, "option", "both")
    stress_requested = option in ("multi", "both")
    stress_path = shutil.which(args.stress_ng) if stress_requested else None
    stress_binary = ({"path": str(Path(stress_path).resolve()),
                      "sha256": sha256_file(stress_path)} if stress_path else None)
    huge_path = shutil.which(args.huge_far_branch) if stress_requested else None
    huge_binary = ({"path": str(Path(huge_path).resolve()),
                    "sha256": sha256_file(huge_path)} if huge_path else None)
    git = command_output(["git", "-C", str(source), "rev-parse", "HEAD"])
    diff = command_output(["git", "-C", str(source), "diff", "--binary", "HEAD"], timeout=60)
    patch = diff.get("output", "")
    (output / "source.diff").write_text(patch)
    source_files = {}
    for filename in ("arch/arm64_pts/pts_test.c", "arch/arm64_pts/arm_trp.S",
                     "tools/pts/trp-retention.py", "README.md",
                     "tools/pts/trp-huge-far-branch.c"):
        path = source / filename
        if path.exists():
            source_files[filename] = sha256_file(path)
    config = None
    config_candidates = [Path(args.kernel_config)] if args.kernel_config else [
        Path("/proc/config.gz"), Path("/boot/config-" + platform.release())]
    for path in config_candidates:
        if path.is_file():
            destination = output / ("kernel.config.gz" if path.suffix == ".gz" else "kernel.config")
            shutil.copyfile(path, destination)
            config = {"path": str(path), "sha256": sha256_file(path), "saved_as": destination.name}
            break
    build_manifest = None
    build_path = Path(args.build_manifest) if args.build_manifest else Path(__file__).with_name("build-manifest.json")
    if build_path.is_file():
        build_manifest = json.loads(build_path.read_text())
        shutil.copyfile(build_path, output / "build-manifest.json")
    audit = build_manifest.get("critical_audit") if build_manifest else None
    if args.critical_audit:
        audit_path = Path(args.critical_audit).resolve()
        shutil.copyfile(audit_path, output / "critical-audit.json")
        audit = json.loads(audit_path.read_text())
    firmware = {}
    for filename in ("/sys/firmware/devicetree/base/model",
                     "/sys/firmware/devicetree/base/compatible",
                     "/sys/class/dmi/id/sys_vendor", "/sys/class/dmi/id/product_name",
                     "/sys/class/dmi/id/bios_version", "/sys/class/dmi/id/bios_date"):
        firmware[filename] = read_text(filename).replace("\x00", ";")
    virtual = command_output(["systemd-detect-virt", "--vm"])
    return {"schema": 1, "created_utc": utc_now(), "created_monotonic_ns": time.monotonic_ns(),
            "platform_description": args.platform, "bare_metal_attested": args.bare_metal,
            "uname": list(platform.uname()), "boot_id": read_text("/proc/sys/kernel/random/boot_id"),
            "kernel_version": read_text("/proc/version"),
            "kernel_build_id": live_build_id(), "build_manifest": build_manifest,
            "kernel_cmdline": read_text("/proc/cmdline"), "kernel_config": config,
            "cpuinfo": read_text("/proc/cpuinfo"), "meminfo": read_text("/proc/meminfo"),
            "lscpu": command_output(["lscpu", "--json"]), "firmware": firmware,
            "virtualization_probe": virtual, "topology": topo,
            "source": {"directory": str(source), "commit": git,
                       "tracked_patch_sha256": hashlib.sha256(patch.encode()).hexdigest(),
                       "status": command_output(["git", "-C", str(source), "status", "--porcelain"]),
                       "files_sha256": source_files},
            "compiler": command_output([args.compiler, "--version"]),
            "stress_ng": (command_output([args.stress_ng, "--version"])
                          if stress_requested else {"state": "not_requested"}),
            "stress_ng_binary": stress_binary,
            "huge_far_helper_binary": huge_binary,
            "critical_audit": audit,
            "pressure_profile_schema": MIXED_PRESSURE_SCHEMA if args.pages_2m else 1,
            "profile": requested_main_profile(args),
            "control_profile": requested_control_profile(args),
            "sampling_interval_seconds": args.poll,
            "health_limit": ("Periodic CPU-time, RSS and affinity sampling cannot prove absence of sub-sample gaps."
                             if stress_requested else
                             "Only kernel progress is sampled; other-core stress was not requested.")}


def save_json(path, value):
    path = Path(path)
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def evaluate(manifest, controls, final, observations, errors):
    """Conservative verdict; missing prerequisites never become a PASS."""
    fail, missing = list(errors), []
    profile = manifest.get("profile", {})
    option = profile.get("option", "both")
    pressure_schema = manifest.get("pressure_profile_schema", 1)
    mixed = pressure_schema == MIXED_PRESSURE_SCHEMA
    if pressure_schema not in (1, MIXED_PRESSURE_SCHEMA):
        fail.append("unknown_pressure_profile_schema")
    if not mixed and profile.get("pages_2m", 0):
        fail.append("mixed_pressure_schema_missing")
    if option not in RUN_OPTIONS:
        fail.append("unknown_run_option")
    if option == "multi":
        if (profile.get("local_pressure"), profile.get("pages"),
                profile.get("shuffle"), profile.get("leaf_bytes")) != (0, 0, 0, 0):
            fail.append("mode_profile_inconsistent")
        if mixed or profile.get("pages_4k", 0) or profile.get("pages_2m", 0):
            fail.append("mode_profile_inconsistent")
    elif option in ("local", "both"):
        pages = profile.get("pages")
        if mixed:
            pages_4k, pages_2m = profile.get("pages_4k"), profile.get("pages_2m")
            if (profile.get("local_pressure") != 1 or
                    not isinstance(pages_4k, int) or not 1 <= pages_4k <= 2048 or
                    not isinstance(pages_2m, int) or not 1 <= pages_2m <= 16 or
                    pages != pages_4k + pages_2m or
                    profile.get("shuffle") not in (0, 1) or profile.get("leaf_bytes") != 0):
                fail.append("mode_profile_inconsistent")
        elif (profile.get("local_pressure") != 1 or
                not isinstance(pages, int) or not 1 <= pages <= 2048 or
                profile.get("shuffle") not in (0, 1) or
                profile.get("leaf_bytes") not in (4096, 2097152)):
            fail.append("mode_profile_inconsistent")
    if option == "local":
        missing.append("multicore_pressure_not_requested")
    elif option == "multi":
        missing.append("local_itlb_pressure_not_requested")
    external = manifest.get("external_stress") or {}
    external_schema = manifest.get("external_stress_schema", 1)
    if external_schema not in (1, EXTERNAL_HUGE_SCHEMA):
        fail.append("unknown_external_stress_schema")
    if external.get("kind") == "far_branch_vm_huge" and external_schema != EXTERNAL_HUGE_SCHEMA:
        fail.append("huge_far_schema_missing")
    if option in ("multi", "both") and external.get("kind") in (
            "far_branch", "far_branch_vm", "far_branch_vm_huge"):
        pinned = manifest.get("far_branch_workers") or []
        background = manifest.get("background_cpus") or []
        valid_pinned = (isinstance(pinned, list) and all(
            isinstance(row, dict) and isinstance(row.get("pid"), int) and
            isinstance(row.get("cpu"), int) and isinstance(row.get("start_ticks"), int)
            for row in pinned))
        if (not background or not valid_pinned or len(pinned) != len(background) or
                sorted(row["cpu"] for row in pinned) != sorted(background) or
                len({row["pid"] for row in pinned}) != len(pinned)):
            fail.append("far_branch_cpu_placement_missing")
    if option in ("multi", "both") and external_schema == EXTERNAL_HUGE_SCHEMA:
        background = manifest.get("background_cpus") or []
        huge_workers = manifest.get("huge_far_workers") or []
        huge_binary = manifest.get("huge_far_helper_binary") or {}
        pages_2m = external.get("huge_pages_2m")
        if (external.get("kind") != "far_branch_vm_huge" or
                not isinstance(pages_2m, int) or not 1 <= pages_2m <= 32 or
                not isinstance(huge_binary.get("sha256"), str) or
                not re.fullmatch(r"[0-9a-f]{64}", huge_binary["sha256"])):
            fail.append("huge_far_profile_invalid")
        valid_huge_workers = (isinstance(pages_2m, int) and 1 <= pages_2m <= 32 and
            isinstance(huge_workers, list) and
            len(huge_workers) == len(background) and bool(background) and
            all(isinstance(row, dict) and isinstance(row.get("pid"), int) and
                isinstance(row.get("cpu"), int) and isinstance(row.get("start_ticks"), int) and
                row.get("pages_2m") == pages_2m and
                row.get("verified_pages_2m") == pages_2m and
                row.get("anon_huge_kb") == pages_2m * 2048
                for row in huge_workers) and
            sorted(row["cpu"] for row in huge_workers) == sorted(background) and
            len({row["pid"] for row in huge_workers}) == len(huge_workers))
        if not valid_huge_workers:
            fail.append("huge_far_cpu_placement_or_leaf_evidence_missing")
        else:
            expected = {row["pid"]: row for row in huge_workers}
            prior_ticks = {}
            for observation in observations:
                rows = ((observation.get("health") or {}).get("huge_far") or {}).get("workers")
                if not isinstance(rows, list) or len(rows) != len(expected) or {row.get("pid") for row in rows
                        if isinstance(row, dict)} != set(expected):
                    fail.append("huge_far_health_missing")
                    break
                for row in rows:
                    worker = expected[row["pid"]]
                    if (row.get("start_ticks") != worker["start_ticks"] or
                            row.get("name") != "pts-huge-far" or
                            row.get("affinity") != [worker["cpu"]] or
                            row.get("state") == "Z"):
                        fail.append("huge_far_health_identity_mismatch")
                        break
                    ticks = row.get("ticks")
                    if (not isinstance(ticks, int) or ticks < 0 or
                            (row["pid"] in prior_ticks and ticks <= prior_ticks[row["pid"]])):
                        fail.append("huge_far_health_no_progress")
                    else:
                        prior_ticks[row["pid"]] = ticks
    for key in COUNTERS:
        value = final.get(key)
        if not isinstance(value, int) or value < 0:
            missing.append("missing_or_invalid_" + key)
    if not any(reason.startswith("missing_or_invalid_") for reason in missing):
        # completed expected rejects and decoys establish that the diagnostic
        # write happened. Interrupted/exception trials remain unclassified.
        if final["n_main"] != final["expected_rejects"] + final["decoy_detections"]:
            fail.append("write_accounting_mismatch")
        if final["attempted"] != final["n_main"] + final["incomplete_or_unclassified"]:
            fail.append("attempt_accounting_mismatch")
        for key in ("decoy_detections", "unexpected_exceptions", "incomplete_or_unclassified"):
            if final[key]:
                fail.append(key)
        if final["n_main"] == 0:
            missing.append("no_diagnostic_writes")
    if not controls:
        missing.append("controls_not_run")
    elif controls.get("controls_ok") != 1 or controls.get("control_baseline", 0) < 1 or (
            controls.get("control_positive", 0) < 1 or
            controls.get("control_positive") != controls.get("control_expected")):
        fail.append("controls_not_passed")
    control_profile = manifest.get("control_profile")
    control_keys = ("cpu", "pages", "shuffle", "seed", "leaf_bytes", "local_pressure")
    if mixed:
        control_keys += MIXED_PROFILE_KEYS
    if not isinstance(control_profile, dict) or any(key not in control_profile for key in control_keys):
        missing.append("control_profile_missing")
    else:
        if mixed and (not isinstance(control_profile["pages_4k"], int) or
                      not isinstance(control_profile["pages_2m"], int) or
                      control_profile["pages"] != control_profile["pages_4k"] + control_profile["pages_2m"] or
                      control_profile["leaf_bytes"] != 0 or
                      any(control_profile[key] != profile.get(key) for key in MIXED_PROFILE_KEYS)):
            fail.append("mixed_control_main_profile_mismatch")
        if controls:
            for key in control_keys:
                if controls.get(key) != control_profile[key]:
                    fail.append("control_profile_mismatch_" + key)
            if mixed:
                fail.extend(mixed_leaf_verification_errors(controls, control_profile, "control"))
    if final.get("state") != "complete":
        missing.append("worker_not_complete")
    if final.get("elapsed_ns", 0) < 86400 * 1000000000:
        missing.append("less_than_continuous_24h")
    if final.get("trial_active", 0):
        fail.append("trial_still_active")
    if final.get("remote_tlbi_control") != "verified":
        missing.append("remote_tlbi_control_absent_or_unverified")
    if not manifest.get("bare_metal_attested"):
        missing.append("bare_metal_not_attested")
    probe = manifest.get("virtualization_probe", {})
    firmware = " ".join(manifest.get("firmware", {}).values()).lower()
    if probe.get("returncode") == 0 or any(word in firmware for word in ("qemu", "dummy-virt", "kvm", "vmware")):
        missing.append("emulated_or_virtual_platform")
    if manifest.get("topology", {}).get("smt") not in ("disabled", "not_present"):
        missing.append("smt_not_disabled_or_absent")
    audit = manifest.get("critical_audit") or {}
    if audit.get("guarded_variant_audit_pass") is True and audit.get("critical_sequence_preserved") is False:
        missing.append("guarded_gate_differs_from_original")
    elif audit.get("critical_sequence_preserved") is not True:
        missing.append("critical_sequence_audit_missing")
    if not manifest.get("kernel_config"):
        missing.append("kernel_config_missing")
    build = manifest.get("build_manifest")
    if build:
        if build.get("kernel_release") != manifest.get("uname", [None, None, None])[2]:
            fail.append("booted_kernel_release_differs_from_build_manifest")
        if not build.get("kernel_build_id") or not manifest.get("kernel_build_id"):
            missing.append("booted_build_id_unavailable")
        elif build["kernel_build_id"] != manifest["kernel_build_id"]:
            fail.append("booted_kernel_build_id_differs_from_artifact")
    if final:
        final_keys = ("cpu", "pages", "shuffle", "seed", "leaf_bytes", "local_pressure")
        if mixed:
            final_keys += MIXED_PROFILE_KEYS
        for key in final_keys:
            if key in profile and final.get(key) != profile[key]:
                fail.append("kernel_profile_mismatch_" + key)
        if ("requested_seconds" in profile and
                final.get("seconds") != profile["requested_seconds"]):
            fail.append("kernel_profile_mismatch_seconds")
        if mixed:
            fail.extend(mixed_leaf_verification_errors(final, profile, "kernel"))
    if profile.get("requested_seconds", 0) < 86400:
        missing.append("requested_duration_less_than_24h")
    if option in ("multi", "both"):
        if not observations:
            missing.append("stress_health_missing")
        if len(observations) < 2:
            missing.append("insufficient_health_intervals")
    elif len(observations) < 2:
        missing.append("insufficient_main_health_intervals")
    if final.get("last_error", 0) not in (0, "0", "none"):
        fail.append("kernel_last_error")
    verdict = "FAIL" if fail else "INCONCLUSIVE" if missing else "PASS"
    elapsed = final.get("elapsed_ns", 0) / 1e9
    result = {"schema": 1, "verdict": verdict, "failure_reasons": sorted(set(fail)),
              "incomplete_prerequisites": sorted(set(missing)), "final": final,
              "controls": controls, "elapsed_seconds": elapsed,
              "trial_rate": final.get("n_main", 0) / elapsed if elapsed else None,
              "health_samples": len(observations), "option": option,
              "platform": manifest.get("platform_description"),
              "profile": manifest.get("profile"),
              "external_stress": external,
              "huge_far_workers": manifest.get("huge_far_workers", []),
              "accounting_definition":
              "n_main=expected_rejects+decoy_detections; attempted=n_main+incomplete_or_unclassified; unexpected_exceptions is a subset of incomplete_or_unclassified"}
    if verdict == "PASS":
        external_description = (
            "one pinned 4 KiB far-branch worker and one verified 2 MiB far-branch worker per other physical core, with concurrent bounded memory pressure"
            if external.get("kind") == "far_branch_vm_huge" else
            "one pinned far-branch worker per other physical core and concurrent bounded memory pressure"
            if external.get("kind") == "far_branch_vm" else
            "one pinned far-branch worker per other physical core"
            if external.get("kind") == "far_branch" else
            "concurrent CPU and memory pressure on other cores")
        local_description = (
            "same-core pre-entry execution across %d verified 4 KiB PTE and %d verified 2 MiB PMD leaves" %
            (profile["pages_4k"], profile["pages_2m"]) if mixed else
            "same-core pre-entry instruction-translation pressure")
        result["supported_statement"] = ("With SMT %s, a 24-hour test observed no remapped-TRP execution over %d PTBR switches "
            "under %s and %s "
            "on %s." % ("not present" if manifest["topology"]["smt"] == "not_present" else "disabled",
                          final["n_main"], local_description, external_description,
                          manifest["platform_description"]))
    else:
        result["supported_statement"] = "No 24-hour retention claim is supported by this run."
    return result


def write_summary(output, summary):
    save_json(output / "summary.json", summary)
    fields = (["verdict", "elapsed_seconds", "trial_rate"] + list(COUNTERS) +
              ["requested_pages_4k", "requested_pages_2m", "pages_4k", "pages_2m",
               "verified_pages_4k", "verified_pages_2m",
               "external_far_pages_4k_per_worker", "external_far_pages_2m_per_worker",
               "external_verified_pages_2m_total"])
    with (output / "summary.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        row = {key: summary.get(key, summary["final"].get(key, "")) for key in fields}
        for leaf in ("4k", "2m"):
            row["requested_pages_" + leaf] = (summary.get("profile") or {}).get("pages_" + leaf, "")
        external = summary.get("external_stress") or {}
        row["external_far_pages_4k_per_worker"] = external.get("pages", "")
        row["external_far_pages_2m_per_worker"] = external.get("huge_pages_2m", "")
        workers = summary.get("huge_far_workers") or []
        row["external_verified_pages_2m_total"] = (
            sum(item["verified_pages_2m"] for item in workers)
            if isinstance(workers, list) and workers and
            all(isinstance(item, dict) and isinstance(item.get("verified_pages_2m"), int)
                for item in workers) else "")
        writer.writerow(row)


class Recorder:
    def __init__(self, output):
        self.output = output
        self.file = (output / "events.jsonl").open("a", buffering=1)
        self.owned_id = None

    def event(self, kind, **data):
        row = {"event": kind, "utc": utc_now(), "monotonic_ns": time.monotonic_ns(), **data}
        self.file.write(json.dumps(row, sort_keys=True) + "\n")
        self.file.flush()
        os.fsync(self.file.fileno())
        save_json(self.output / "checkpoint.json", row)

    def status(self, path, phase):
        raw, state = read_status(path)
        self.event("status", phase=phase, raw=raw, status=state)
        return state


def wait_controls(args, recorder):
    before = read_status(args.sysfs)[1]
    write_command(args.sysfs, control_command(args))
    started = time.monotonic()
    while True:
        state = recorder.status(args.sysfs, "controls")
        if state.get("id") == before.get("id"):
            raise RuntimeError("kernel command did not start a new run")
        recorder.owned_id = state.get("id")
        if state["state"] in TERMINAL:
            if state["state"] != "complete" or state.get("controls_ok") != 1:
                raise RuntimeError("diagnostic controls did not pass")
            if state.get("control_baseline", 0) < 1 or state.get("control_positive", 0) < 1 or (
                    state.get("control_positive") != state.get("control_expected")):
                raise RuntimeError("positive/baseline coverage counters are incomplete")
            require_control_profile(state, requested_control_profile(args))
            require_guarded_global_trp(state)
            return state
        if time.monotonic() - started > args.control_timeout:
            raise RuntimeError("controls timed out")
        time.sleep(min(args.poll, 1))


def controls_only(args):
    if platform.machine() not in ("aarch64", "arm64") or os.geteuid() != 0:
        raise ValueError("controls requires root on the arm64 target")
    validate_local_pressure_args(args)
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    with open("/run/lock/pts-trp-retention.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        recorder = Recorder(output)
        manifest = collect_manifest(args, topology(), output)
        manifest["kind"] = "controls_only"
        save_json(output / "manifest.json", manifest)
        passed, error = False, None
        def interrupted(number, frame):
            raise KeyboardInterrupt("controls interrupted by signal %d" % number)
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(signum, interrupted)
        try:
            controls = wait_controls(args, recorder)
            passed = True
        except (OSError, ValueError, RuntimeError, KeyboardInterrupt) as exception:
            error = str(exception)
            recorder.event("error", message=error)
            controls = read_status(args.sysfs)[1]
            if controls["state"] not in TERMINAL and controls.get("id") == recorder.owned_id:
                write_command(args.sysfs, "stop")
        save_json(output / "controls.json", controls)
        summary = {"schema": 1, "verdict": "CONTROL_PASS" if passed else "CONTROL_FAIL",
                   "controls": controls, "error": error,
                   "scope": "Detector controls only; no main run or retention result."}
        save_json(output / "summary.json", summary)
        recorder.event("finished", verdict=summary["verdict"])
        recorder.file.close()
        print(json.dumps(summary, indent=2))
        print("Results:", output)
        return 0 if passed else 2


def terminate_stress(process):
    if process is None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=5)


def require_stress_preflight(probe):
    """Reject missing/unloadable stress-ng before touching kernel controls."""
    if probe.get("returncode") != 0:
        raise RuntimeError("stress_ng_preflight_failed")


def run_experiment(args):
    if platform.machine() not in ("aarch64", "arm64"):
        raise ValueError("run requires an arm64 target; use collect for host metadata")
    if os.geteuid() != 0:
        raise ValueError("run requires root for the kernel sysfs interface")
    validate_local_pressure_args(args)
    args.seconds = requested_seconds(args)
    if args.poll < 1 or args.poll > 60:
        raise ValueError("poll must be 1..60 seconds")
    main_poll = min(args.poll, args.seconds)
    option = args.option
    if option not in RUN_OPTIONS:
        raise ValueError("unknown run option")
    has_local = option in ("local", "both")
    has_multi = option in ("multi", "both")
    if not has_local and (args.shuffle or args.leaf_bytes != 4096):
        raise ValueError("--shuffle and --leaf-bytes apply only with local pressure")
    if args.far_branch_pages < 64 or args.far_branch_pages > 2048:
        raise ValueError("--far-branch-pages must be 64..2048")
    if args.huge_far_pages < 1 or args.huge_far_pages > 32:
        raise ValueError("--huge-far-pages must be 1..32")
    if not has_multi and args.far_branch_pages != DEFAULT_FAR_BRANCH_PAGES:
        raise ValueError("--far-branch-pages applies only with multi pressure")
    if not has_multi and args.huge_far_pages != DEFAULT_HUGE_FAR_PAGES:
        raise ValueError("--huge-far-pages applies only with multi pressure")
    if not has_multi and args.vm_mib:
        raise ValueError("--vm-mib applies only with multi pressure")
    topo = topology()
    require_worker_topology(topo, args.cpu)
    cpus = background_cpus(topo, args.cpu) if has_multi else []
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    lock = open("/run/lock/pts-trp-retention.lock", "w")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    recorder = Recorder(output)
    stop_requested = []
    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, lambda number, frame: stop_requested.append(number))
    manifest = collect_manifest(args, topo, output)
    manifest["background_cpus"] = cpus
    manifest["heartbeat_interval_seconds"] = HEARTBEAT_SECONDS
    manifest["sampling_interval_seconds"] = main_poll
    stress_command = None
    vm_bytes = 0
    if has_multi:
        vm_bytes = args.vm_mib * 1024 * 1024 if args.vm_mib else min(512 * 1024 * 1024, available_memory() // 4)
        vm_bytes = (vm_bytes // (1024 * 1024)) * 1024 * 1024
        if vm_bytes < 16 * 1024 * 1024 or vm_bytes > available_memory() // 2:
            raise ValueError("VM load must be >=16 MiB and <= half current MemAvailable")
        stress_command = far_branch_command(args.stress_ng, cpus,
                                            args.far_branch_pages, args.seconds, vm_bytes)
    manifest["external_stress_schema"] = EXTERNAL_HUGE_SCHEMA if has_multi else 1
    manifest["external_stress"] = ({"kind": "far_branch_vm_huge", "pages": args.far_branch_pages,
                                    "huge_pages_2m": args.huge_far_pages,
                                    "placement": "one_per_other_physical_core", "vm_bytes": vm_bytes}
                                   if has_multi else {"kind": "none"})
    manifest["stress_command"] = stress_command
    manifest["vm_bytes"] = vm_bytes
    save_json(output / "manifest.json", manifest)
    owner = proc_record(Path("/proc") / str(os.getpid()))
    save_json(output / "runner.json", {"pid": os.getpid(), "start_ticks": owner["start_ticks"],
                                      "sysfs": str(args.sysfs), "output": str(output)})
    controls, final, observations, errors = {}, {}, [], []
    process, run_id, main_started, last_health = None, None, None, None
    huge_processes, huge_workers = {}, []
    far_workers = {}
    oom_start = vmstat().get("oom_kill", 0) if has_multi else None
    try:
        if has_multi:
            recorder.event("dependency_preflight", dependency="stress-ng", result=manifest["stress_ng"])
            require_stress_preflight(manifest["stress_ng"])
            require_huge_far_preflight(manifest["huge_far_helper_binary"])
            recorder.event("dependency_preflight", dependency="huge_far_helper",
                           result=manifest["huge_far_helper_binary"])
        controls = wait_controls(args, recorder)
        save_json(output / "controls.json", controls)
        if stop_requested:
            raise RuntimeError("runner_interrupted")
        previous = None
        if has_multi:
            huge_workers = start_huge_far_workers(args, manifest, output, cpus,
                                                   recorder, huge_processes,
                                                   stop_requested)
            manifest["huge_far_workers"] = huge_workers
            save_json(output / "manifest.json", manifest)
            stress_log = (output / "stress-ng.log").open("w")
            process = subprocess.Popen(stress_command, stdout=stress_log, stderr=subprocess.STDOUT,
                                       start_new_session=True)
            stress_log.close()
            recorder.event("stress_started", pid=process.pid, argv=stress_command)
            # No main clock is running during background-load startup.
            deadline = time.monotonic() + args.stress_start_timeout
            while True:
                time.sleep(min(args.poll, 3))
                if process.poll() is not None:
                    raise RuntimeError("stress_ng_exited_during_startup")
                current = combined_stress_snapshot(process.pid, huge_workers)
                if not far_workers:
                    if len(far_branch_rows(current)) != len(cpus):
                        problems = ["stress_far_branch_worker_count_mismatch"]
                    else:
                        far_workers = pin_far_branch_workers(current, cpus)
                        manifest["far_branch_workers"] = [
                            {"pid": pid, **details} for pid, details in sorted(far_workers.items())]
                        save_json(output / "manifest.json", manifest)
                        recorder.event("stress_pinned", workers=manifest["far_branch_workers"])
                        previous = combined_stress_snapshot(process.pid, huge_workers)
                        problems = ["stress_far_branch_waiting_for_progress"]
                else:
                    problems = health_errors(previous, current, cpus, far_workers, vm_bytes, oom_start)
                    problems += huge_far_health_errors(previous["huge_far"],
                                                       current["huge_far"], huge_workers,
                                                       huge_processes)
                if any(item.poll() is not None for item in huge_processes.values()):
                    problems.append("huge_far_worker_exited_during_startup")
                recorder.event("stress_warmup", health=current, errors=problems)
                if not problems:
                    previous = current
                    break
                if stop_requested or time.monotonic() > deadline:
                    raise RuntimeError("stress_startup_not_healthy:" + ",".join(problems))
                if far_workers:
                    previous = current
        else:
            recorder.event("stress_not_requested", option=option)
        before = read_status(args.sysfs)[1]
        write_command(args.sysfs, main_run_command(args))
        main_started = time.monotonic()
        last_health = main_started
        final = recorder.status(args.sysfs, "main")
        run_id = final.get("id")
        if run_id is None or run_id == before.get("id"):
            raise RuntimeError("main_command_did_not_start_new_run")
        require_kernel_profile(final, manifest["profile"])
        if final.get("state") in ("running", "complete"):
            require_mixed_leaf_verification(final, manifest["profile"], "kernel")
        last_attempted = final.get("attempted", 0)
        last_completed = final.get("n_main", 0)
        last_progress = main_started
        next_heartbeat = main_started + HEARTBEAT_SECONDS
        while True:
            if stop_requested:
                raise RuntimeError("runner_interrupted")
            time.sleep(main_poll)
            sample_started_ns = time.monotonic_ns()
            sample_utc = utc_now()
            current = combined_stress_snapshot(process.pid, huge_workers) if has_multi else {}
            problems = (health_errors(previous, current, cpus, far_workers, vm_bytes, oom_start)
                        if has_multi else [])
            if has_multi:
                problems += huge_far_health_errors(previous["huge_far"], current["huge_far"],
                                                   huge_workers, huge_processes)
            if has_multi and process.poll() is not None:
                problems.append("stress_ng_exited_before_main_finished")
            final = recorder.status(args.sysfs, "main")
            if final.get("state") in ("running", "complete"):
                require_mixed_leaf_verification(final, manifest["profile"], "kernel")
            now = time.monotonic()
            if now - last_health > max(main_poll * 3, 10):
                problems.append("health_log_gap")
            observations.append({"monotonic_ns": time.monotonic_ns(),
                                 "sample_monotonic_ns": sample_started_ns, "sample_utc": sample_utc,
                                 "health": current,
                                 "errors": problems})
            recorder.event("stress_health" if has_multi else "main_health", **observations[-1])
            # Include a stalled log/checkpoint write in the health-gap check.
            now = time.monotonic()
            if now - last_health > max(main_poll * 3, 10) and "health_log_gap" not in problems:
                problems.append("health_log_gap")
                recorder.event("error", message="health_log_gap")
            if final.get("id") != run_id:
                problems.append("kernel_run_replaced")
            if final.get("cpu") != args.cpu:
                problems.append("kernel_worker_cpu_changed")
            if final.get("attempted", 0) < last_attempted:
                problems.append("kernel_counter_regressed")
            if final.get("attempted", 0) != last_attempted:
                last_progress = now
            elif now - last_progress > args.progress_timeout and final["state"] not in TERMINAL:
                problems.append("kernel_worker_no_progress")
            if read_text("/proc/sys/kernel/random/boot_id") != manifest["boot_id"]:
                problems.append("boot_id_changed")
            if problems:
                errors.extend(problems)
                raise RuntimeError("main_health_failed")
            if now >= next_heartbeat:
                heartbeat = format_run_heartbeat(final, current, problems,
                    previous_n_main=last_completed, sample_monotonic_ns=sample_started_ns,
                    elapsed_seconds=time.monotonic() - main_started,
                    max_sample_age=max(main_poll * 3, 10), require_stress=has_multi,
                    require_huge=has_multi)
                if heartbeat:
                    print(heartbeat, flush=True)
                    next_heartbeat = heartbeat_deadline(main_started, time.monotonic())
            if final["state"] in TERMINAL:
                break
            if now - main_started > args.seconds + args.progress_timeout:
                raise RuntimeError("main_worker_timed_out")
            previous, last_health = current, now
            last_attempted = final.get("attempted", 0)
            last_completed = final.get("n_main", 0)
    except (OSError, ValueError, RuntimeError) as error:
        errors.append(str(error))
        recorder.event("error", message=str(error))
    finally:
        # Stop only our active kernel run; never stop a replacement owner's run.
        try:
            latest = read_status(args.sysfs)[1]
            owned_id = run_id if run_id is not None else recorder.owned_id
            if latest["state"] not in TERMINAL and owned_id is not None and latest.get("id") == owned_id:
                write_command(args.sysfs, "stop")
                latest = recorder.status(args.sysfs, "stopped")
            if run_id is not None and latest.get("id") == run_id:
                final = latest
        except (OSError, ValueError) as error:
            errors.append("final_kernel_status:" + str(error))
        exited_huge = [cpu for cpu, helper in huge_processes.items()
                       if helper.poll() is not None]
        if exited_huge and not any(reason.startswith("huge_far_worker_exited") for reason in errors):
            errors.append("huge_far_worker_exited_before_cleanup")
            recorder.event("error", message="huge_far_worker_exited_before_cleanup",
                           cpus=exited_huge)
        terminate_stress(process)
        for huge_process in huge_processes.values():
            terminate_stress(huge_process)
        bad_huge_exits = {str(cpu): helper.returncode for cpu, helper in huge_processes.items()
                          if helper.returncode != 0}
        if bad_huge_exits:
            errors.append("huge_far_nonzero_exit")
            recorder.event("error", message="huge_far_nonzero_exit", returncodes=bad_huge_exits)
        if has_multi:
            recorder.event("stress_stopped", returncode=process.returncode if process else None)
            recorder.event("huge_far_stopped", returncodes={str(cpu): proc.returncode
                           for cpu, proc in huge_processes.items()}, early_exits=exited_huge)
        summary = evaluate(manifest, controls, final, observations, errors)
        summary["runner_wall_seconds"] = time.monotonic() - main_started if main_started else 0
        summary["ended_utc"] = utc_now()
        write_summary(output, summary)
        recorder.event("finished", verdict=summary["verdict"])
        recorder.file.close()
        lock.close()
    print(json.dumps(summary, indent=2))
    print("Results:", output)
    return 0 if summary["verdict"] == "PASS" else 2


def report(directory):
    directory = Path(directory)
    manifest = json.loads((directory / "manifest.json").read_text())
    if manifest.get("kind") == "controls_only":
        # This is deliberately a controls report, never a main-run verdict.
        summary = json.loads((directory / "summary.json").read_text())
        print(json.dumps(summary, indent=2))
        return 0 if summary.get("verdict") == "CONTROL_PASS" else 2
    controls, final, observations, errors = {}, {}, [], []
    finished, stress_stopped, huge_stopped = False, False, False
    requires_stress = manifest.get("profile", {}).get("option", "both") in ("multi", "both")
    expected_health_event = "stress_health" if requires_stress else "main_health"
    with (directory / "events.jsonl").open() as stream:
        for line in stream:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                errors.append("truncated_or_invalid_event_log")
                continue
            if event["event"] == "status":
                if event["phase"] == "controls":
                    controls = event["status"]
                elif event["phase"] in ("main", "stopped"):
                    final = event["status"]
            elif event["event"] in ("stress_health", "main_health"):
                if event["event"] == expected_health_event:
                    observations.append(event)
                else:
                    errors.append("health_event_mode_mismatch")
                errors.extend(event.get("errors", []))
            elif event["event"] == "error":
                errors.append(event["message"])
            elif event["event"] == "finished":
                finished = True
            elif event["event"] == "stress_stopped":
                stress_stopped = True
            elif event["event"] == "huge_far_stopped":
                huge_stopped = True
                returncodes = event.get("returncodes")
                if (manifest.get("external_stress_schema") == EXTERNAL_HUGE_SCHEMA and
                        (not isinstance(returncodes, dict) or
                         set(returncodes) != {str(cpu) for cpu in manifest.get("background_cpus", [])} or
                         any(value != 0 for value in returncodes.values()))):
                    errors.append("huge_far_nonzero_exit")
    if not finished or (requires_stress and not stress_stopped):
        errors.append("runner_log_not_finished")
    if (requires_stress and manifest.get("external_stress_schema") == EXTERNAL_HUGE_SCHEMA and
            not huge_stopped):
        errors.append("huge_far_shutdown_not_recorded")
    summary = evaluate(manifest, controls, final, observations, errors)
    write_summary(directory, summary)
    print(json.dumps(summary, indent=2))
    return 0 if summary["verdict"] == "PASS" else 2



def heartbeat_deadline(main_started, now):
    """Advance to the next interval anchored to this main run's start."""
    interval = int(max(0, now - main_started) // HEARTBEAT_SECONDS) + 1
    return main_started + interval * HEARTBEAT_SECONDS


def format_run_heartbeat(status, health, errors, *, previous_n_main=None,
                         sample_monotonic_ns=None, elapsed_seconds=None, max_sample_age=15,
                         require_stress=True, require_huge=False):
    """Compact liveness line after a fresh, valid sample; no retention verdict."""
    current_ns = time.monotonic_ns()
    age = (current_ns - sample_monotonic_ns) / 1e9 if sample_monotonic_ns is not None else 0
    active = status.get("trial_active")
    pending = status.get("incomplete_or_unclassified")
    if (errors or status.get("state") != "running" or
            (active, pending) not in ((0, 0), (1, 1)) or
            status.get("decoy_detections") != 0 or status.get("unexpected_exceptions") != 0 or
            status.get("last_error") != 0 or age < 0 or age > max_sample_age):
        return None
    completed = status.get("n_main")
    if (not isinstance(completed, int) or completed <= 0 or
            status.get("expected_rejects") != completed or status.get("attempted") != completed + pending or
            (previous_n_main is not None and completed <= previous_n_main)):
        return None
    if require_stress:
        far = health.get("groups", {}).get("far_branch", {})
        vm = health.get("groups", {}).get("vm", {})
        if not far.get("pids") or not vm.get("pids"):
            return None
    if require_huge and not health.get("huge_far", {}).get("workers"):
        return None
    elapsed = elapsed_seconds if elapsed_seconds is not None else status.get("elapsed_ns", 0) / 1e9
    if elapsed < 0:
        return None
    hours, minutes = divmod(int(elapsed) // 60, 60)
    return "[%02d:%02d] Heartbeat: OK" % (hours, minutes)


def parser():
    root = argparse.ArgumentParser(description=__doc__)
    sub = root.add_subparsers(dest="command", required=True)
    script_directory = Path(__file__).resolve().parent
    packaged_source = script_directory / "source"
    default_source = packaged_source if packaged_source.is_dir() else script_directory.parents[1]
    for name in ("run", "collect", "controls"):
        help_text = {"run": "run controls and load", "collect": "collect host/source metadata only",
                     "controls": "run detector controls only, without stress or main counts"}[name]
        item = sub.add_parser(name, help=help_text)
        item.add_argument("--output", required=True, help="new output directory; existing results are never overwritten")
        item.add_argument("--platform", required=True, help="exact board/CPU/platform description")
        item.add_argument("--bare-metal", action="store_true", help="attest that this target is physical hardware")
        item.add_argument("--cpu", type=int, default=0)
        if name == "run":
            duration = item.add_mutually_exclusive_group()
            duration.add_argument("--seconds", type=int, help="duration in seconds (default 30)")
            duration.add_argument("--time", type=int, metavar="HOURS",
                                  help="duration in whole hours, 1..168 (for example --time=12)")
            item.add_argument("--option", choices=RUN_OPTIONS, default="both",
                              help="local iTLB pressure, other-core stress-ng, or both (default both)")
        else:
            item.add_argument("--seconds", type=int, default=30)
            item.set_defaults(time=None, option="both")
        item.add_argument("--pages", type=int, default=128)
        item.add_argument("--pages-2m", type=int, default=0,
                          help="actual 2 MiB executable PMD leaves mixed with --pages 4 KiB PTE leaves (0..16)")
        item.add_argument("--leaf-bytes", type=int, choices=(4096, 2097152), default=4096,
                          help="legacy uniform pressure leaf size; use --pages-2m for a verified mixed chain")
        item.add_argument("--shuffle", action="store_true")
        item.add_argument("--seed", type=int, default=1)
        item.add_argument("--poll", type=float, default=60,
                          help="internal health/status sampling seconds (default 60; 1..60)")
        item.add_argument("--far-branch-pages", type=int, default=DEFAULT_FAR_BRANCH_PAGES,
                          help="executable pages per external far-branch worker (default 1024; 64..2048)")
        item.add_argument("--huge-far-pages", type=int, default=DEFAULT_HUGE_FAR_PAGES,
                          help="verified 2 MiB executable leaves per external huge far-branch worker (default 16; 1..32)")
        item.add_argument("--huge-far-branch", default=str(script_directory / "trp-huge-far-branch"),
                          help="arm64 2 MiB far-branch helper binary (packaged beside this runner)")
        item.add_argument("--vm-mib", type=int, default=0,
                          help="external VM MiB (0 = min(512 MiB, MemAvailable/4))")
        item.add_argument("--source", default=str(default_source))
        item.add_argument("--compiler", default="aarch64-linux-gnu-gcc")
        item.add_argument("--kernel-config")
        item.add_argument("--critical-audit", help="JSON audit report from source/disassembly verification")
        item.add_argument("--build-manifest", help="packaged build-manifest.json; auto-detected beside this script")
        item.add_argument("--stress-ng", default="stress-ng")
        item.add_argument("--sysfs", type=Path, default=DEFAULT_SYSFS)
        item.add_argument("--control-timeout", type=float, default=180)
        item.add_argument("--stress-start-timeout", type=float, default=60)
        item.add_argument("--progress-timeout", type=float, default=60)
    for name in ("status", "stop"):
        item = sub.add_parser(name)
        item.add_argument("--sysfs", type=Path, default=DEFAULT_SYSFS)
        item.add_argument("--output", type=Path, help="also inspect/stop the runner recorded in this result directory")
    item = sub.add_parser("report", help="recompute summary from raw events")
    item.add_argument("directory")
    return root


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "run":
            return run_experiment(args)
        if args.command == "controls":
            return controls_only(args)
        if args.command == "collect":
            output = Path(args.output).resolve()
            output.mkdir(parents=True, exist_ok=False)
            save_json(output / "manifest.json", collect_manifest(args, topology(), output))
            print(output / "manifest.json")
        elif args.command == "status":
            print(read_status(args.sysfs)[0], end="")
            if args.output:
                print(read_text(args.output / "checkpoint.json"))
        elif args.command == "stop":
            if args.output:
                owner = json.loads((args.output / "runner.json").read_text())
                record = proc_record(Path("/proc") / str(owner["pid"]))
                if record and record["start_ticks"] == owner["start_ticks"]:
                    os.kill(owner["pid"], signal.SIGTERM)
                    print("Stop requested for runner", owner["pid"])
                else:
                    raise RuntimeError("recorded runner is absent; use stop without --output for the kernel worker")
            else:
                write_command(args.sysfs, "stop")
                print(read_status(args.sysfs)[0], end="")
        elif args.command == "report":
            return report(args.directory)
        return 0
    except (OSError, ValueError, RuntimeError, KeyError) as error:
        print("trp-retention:", error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
