#!/usr/bin/env python3
"""Run and account for the Intel x86-64 PTS diagnostic-root experiment.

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


def smt_layout(topo, worker, sibling=None):
    online = set(topo["online"])
    if topo["smt"] != "enabled" or worker not in online:
        raise ValueError("SMT test requires SMT enabled and an online victim CPU")
    if not online.issubset(set(topo["runner_affinity"])):
        raise ValueError("SMT test requires affinity access to every online logical CPU")
    row = next(row for row in topo["cpus"] if row["cpu"] == worker)
    candidates = (set(row["siblings"]) & online) - {worker}
    if sibling is None:
        if len(candidates) != 1:
            raise ValueError("select --sibling-cpu explicitly for this topology")
        sibling = next(iter(candidates))
    if sibling not in candidates:
        raise ValueError("--sibling-cpu must be an online SMT sibling of the victim")
    peer = next(row for row in topo["cpus"] if row["cpu"] == sibling)
    if worker not in peer["siblings"]:
        raise ValueError("inconsistent SMT topology")
    memory_cpus = sorted(online - {worker, sibling})
    if not memory_cpus:
        raise ValueError("SMT profile needs other logical CPUs for memory pressure")
    return {"victim": worker, "sibling": sibling, "memory_cpus": memory_cpus,
            "online": sorted(online)}


def prepare_topology(args, topo):
    if getattr(args, "smt_test", False):
        if platform.machine() != "x86_64":
            raise ValueError("SMT test is implemented only for x86-64")
        if args.command == "run" and args.option not in ("multi", "both"):
            raise ValueError("--smt-test requires --option=multi or both")
        layout = smt_layout(topo, args.cpu, args.sibling_cpu)
        args.sibling_cpu = layout["sibling"]
        return layout
    if getattr(args, "sibling_cpu", None) is not None:
        raise ValueError("sibling option requires --smt-test")
    require_worker_topology(topo, args.cpu)
    return None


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
    if getattr(args, "pages_2m", 0):
        if not local:
            raise ValueError("--pages-2m requires a local/both run")
        command = "run_mixed %d %d %d %d %d %d" % (
            args.cpu, args.seconds, args.pages, args.pages_2m, int(args.shuffle), args.seed)
        if getattr(args, "smt_test", False):
            command = command.replace("run_mixed ", "run_mixed_smt ", 1) + " %d" % args.sibling_cpu
        return command
    command = "run %d %d %d %d %d %d %d" % (
        args.cpu, args.seconds, args.pages if local else 0,
        int(args.shuffle) if local else 0, args.seed,
        args.leaf_bytes if local else 0, int(local))
    if getattr(args, "smt_test", False):
        command = command.replace("run ", "run_smt ", 1) + " %d" % args.sibling_cpu
    return command


def requested_control_profile(args):
    profile = {"cpu": args.cpu, "pages": args.pages, "shuffle": int(args.shuffle),
            "seed": args.seed, "leaf_bytes": args.leaf_bytes, "local_pressure": 1}
    if getattr(args, "pages_2m", 0):
        profile.update(pages=args.pages + args.pages_2m, pages_4k=args.pages,
                       pages_2m=args.pages_2m, leaf_bytes=0)
    if getattr(args, "smt_test", False):
        profile.update(smt_mode=1, smt_sibling=args.sibling_cpu)
    return profile


def mixed_leaf_errors(status, profile):
    if not profile.get("pages_2m"):
        return []
    errors = []
    for leaf in ("4k", "2m"):
        if status.get("pages_" + leaf) != profile["pages_" + leaf] or (
                status.get("verified_pages_" + leaf) != profile["pages_" + leaf]):
            errors.append("mixed_leaf_count_" + leaf)
    for key in ("chain_pte_first", "chain_pte_last", "chain_pmd_first", "chain_pmd_last"):
        desc = status.get(key)
        if not isinstance(desc, int) or not desc & 1 or desc & ((1 << 63) | 2 | 4) or (
                "pmd" in key and not desc & 128):
            errors.append("mixed_leaf_descriptor_" + key)
    return errors


def validate_pressure_options(args):
    if not 0 <= args.pages_2m <= 16 or not 1 <= args.pages <= 2048:
        raise ValueError("--pages must be 1..2048 and --pages-2m 0..16")
    if args.pages_2m and args.leaf_bytes != 4096:
        raise ValueError("--pages-2m cannot be combined with --leaf-bytes=2097152")
    if args.command == "run" and args.pages_2m and args.option == "multi":
        raise ValueError("--pages-2m requires local/both; multi has no main local chain")
    if not 1 <= args.huge_far_pages <= 32:
        raise ValueError("--huge-far-pages must be 1..32")


def require_control_profile(status, profile):
    for key, expected in profile.items():
        if status.get(key) != expected:
            raise RuntimeError("control_profile_mismatch_" + key)
    if status.get("smt_mode", 0) != profile.get("smt_mode", 0):
        raise RuntimeError("control_profile_mismatch_smt_mode")
    if mixed_leaf_errors(status, profile):
        raise RuntimeError("control_" + mixed_leaf_errors(status, profile)[0])


def require_kernel_profile(status, profile):
    """Stop before a long run if the kernel did not select the requested mode."""
    for key in ("cpu", "pages", "shuffle", "seed", "leaf_bytes", "local_pressure",
                *(("pages_4k", "pages_2m") if profile.get("pages_2m") else ())):
        if status.get(key) != profile.get(key):
            raise RuntimeError("kernel_profile_mismatch_" + key)
    if status.get("seconds") != profile.get("requested_seconds"):
        raise RuntimeError("kernel_profile_mismatch_seconds")
    for key in ("smt_mode", "smt_sibling"):
        if key in profile and status.get(key) != profile[key]:
            raise RuntimeError("kernel_profile_mismatch_" + key)
    if status.get("smt_mode", 0) != profile.get("smt_mode", 0):
        raise RuntimeError("kernel_profile_mismatch_smt_mode")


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


def process_records():
    records = {}
    for directory in Path("/proc").iterdir():
        if directory.name.isdigit():
            record = proc_record(directory)
            if record:
                records[record["pid"]] = record
    return records


def stress_snapshot(pid, records=None):
    if records is None:
        records = process_records()
    family = {pid}
    while True:
        expanded = family | {key for key, row in records.items() if row["ppid"] in family}
        if family == expanded:
            break
        family = expanded
    members = [records[key] for key in sorted(family) if key in records]
    groups = {}
    for kind in ("cpu", "vm", "far", "huge"):
        prefix = "pts-huge-far" if kind == "huge" else "stress-ng-" + kind
        group = [row for row in members if prefix in row["name"] and row["state"] != "Z"]
        groups[kind] = {"pids": [row["pid"] for row in group],
                        "ticks": sum(row["ticks"] for row in group),
                        "rss_bytes": sum(row["rss_pages"] for row in group) * os.sysconf("SC_PAGE_SIZE")}
    return {"members": members, "groups": groups, "vmstat": vmstat(),
            "mem_available_bytes": available_memory()}


def health_errors(previous, current, cpus, cpu_workers, vm_bytes, oom_start):
    errors = []
    allowed = set(cpus)
    for row in current["members"]:
        if not set(row["affinity"]).issubset(allowed):
            errors.append("stress_affinity_escaped")
    for kind in ("cpu", "vm"):
        before, after = previous["groups"][kind], current["groups"][kind]
        if not after["pids"] or after["ticks"] <= before["ticks"]:
            errors.append("stress_%s_no_progress" % kind)
        if before["pids"] and not set(before["pids"]).issubset(after["pids"]):
            errors.append("stress_%s_worker_disappeared" % kind)
    if len(current["groups"]["cpu"]["pids"]) < cpu_workers:
        errors.append("stress_cpu_worker_missing")
    prior_cpu = {row["pid"]: row for row in previous["members"]
                 if "stress-ng-cpu" in row["name"]}
    for row in current["members"]:
        if "stress-ng-cpu" not in row["name"]:
            continue
        prior = prior_cpu.get(row["pid"])
        if prior and (prior["start_ticks"] != row["start_ticks"] or
                      row["ticks"] <= prior["ticks"]):
            errors.append("stress_cpu_worker_no_progress")
    if current["groups"]["vm"]["rss_bytes"] < min(vm_bytes // 2, 16 * 1024 * 1024):
        errors.append("stress_vm_rss_too_small")
    if current["vmstat"].get("oom_kill", 0) != oom_start:
        errors.append("oom_kill_observed")
    return sorted(set(errors))


def base_pressure_plan(args, cpus, memory_available):
    cpus = sorted(set(cpus))
    if not cpus:
        raise ValueError("external pressure requires background CPUs")
    pages = args.far_branch_pages if args.far_branch_pages is not None else 1024
    vm_bytes = (args.vm_mib or 512) * 1024**2
    if not 1 <= pages <= 65536:
        raise ValueError("--far-branch-pages must be 1..65536")
    if vm_bytes < 16 * 1024**2 or vm_bytes + len(cpus) * pages * 4096 > memory_available // 2:
        raise ValueError("VM load must be >=16 MiB and combined load <= half MemAvailable")
    plan = []
    for cpu in cpus:
        plan.append({"cpu": cpu, "kind": "far", "vm_bytes": 0, "far_branch_pages": pages,
            "argv": ["taskset", "-c", str(cpu), args.stress_ng, "--far-branch", "1",
                     "--far-branch-pages", str(pages), "--timeout", str(args.seconds + 3600) + "s",
                     "--metrics-brief"]})
    # cpu labels this worker's log; affinity is the complete background set.
    plan.append({"cpu": cpus[0], "affinity": cpus, "kind": "vm", "vm_bytes": vm_bytes,
        "far_branch_pages": 0,
        "argv": ["taskset", "-c", ",".join(map(str, cpus)), args.stress_ng, "--vm", "1",
                 "--vm-bytes", str(vm_bytes), "--vm-keep", "--vm-madvise", "normal",
                 "--timeout", str(args.seconds + 3600) + "s", "--metrics-brief"]})
    return plan


def smt_stress_plan(args, layout, memory_available):
    cpus = sorted(set(layout["online"]) - {layout["victim"]})
    return base_pressure_plan(args, cpus, memory_available)


def external_pressure_plan(args, cpus, layout, memory_available, output):
    """Both instruction page sizes on every background CPU, including SMT peers."""
    far_cpus = sorted(set(layout["online"]) - {layout["victim"]}) if layout else sorted(set(cpus))
    if sorted(cpus) != far_cpus:
        raise ValueError("external CPU set does not match requested topology")
    plan = base_pressure_plan(args, far_cpus, memory_available)
    for cpu in far_cpus:
        ready = str(output / ("huge-far-cpu%d.ready.json" % cpu))
        plan.append({"cpu": cpu, "kind": "huge", "vm_bytes": 0, "far_branch_pages": 0,
                     "pages_2m": args.huge_far_pages, "ready": ready,
                     "argv": [str(Path(args.huge_far_branch).resolve()), str(cpu),
                              str(args.huge_far_pages), str(args.seconds + 3600), ready]})
    requested = sum(row["vm_bytes"] + row["far_branch_pages"] * 4096 +
                    row.get("pages_2m", 0) * 2097152 for row in plan)
    requested += args.pages * 4096 + args.pages_2m * 2097152 + 2097152
    if requested > memory_available // 2:
        raise ValueError("combined VM/instruction/decoy allocations exceed half MemAvailable")
    return plan


def huge_ready_errors(ready, worker, pid):
    expected = {"schema": 1, "pid": pid, "cpu": worker["cpu"],
                "pages_2m": worker["pages_2m"], "verified_pages_2m": worker["pages_2m"],
                "anon_huge_kb": worker["pages_2m"] * 2048,
                "seconds": int(worker["argv"][3])}
    return ["huge_ready_" + key for key, value in expected.items() if ready.get(key) != value]


def smt_health_errors(previous, current, plan, oom_start):
    errors = []
    before_workers = previous.get("smt_workers", [])
    workers = current.get("smt_workers", [])
    if len(workers) != len(plan) or len(before_workers) != len(plan):
        return ["smt_worker_set_mismatch"]
    for before, after, requested in zip(before_workers, workers, plan):
        cpu, kind = requested["cpu"], requested["kind"]
        prefix = "smt_cpu%d_" % cpu
        if (after["cpu"], after["kind"]) != (cpu, kind):
            errors.append(prefix + "role_mismatch")
        if after["returncode"] is not None:
            errors.append(prefix + "exited")
        if kind == "huge":
            errors.extend(prefix + error for error in huge_ready_errors(
                after.get("ready", {}), requested, after["pid"]))
        snapshot = after["snapshot"]
        if any(row["affinity"] != requested.get("affinity", [cpu]) for row in snapshot["members"]):
            errors.append(prefix + "affinity_escaped")
        prior = before["snapshot"]["groups"][kind]
        group = snapshot["groups"][kind]
        if not group["pids"] or group["ticks"] <= prior["ticks"]:
            errors.append(prefix + "no_progress")
        if not set(prior["pids"]).issubset(group["pids"]):
            errors.append(prefix + "worker_disappeared")
        old = {row["pid"]: row["start_ticks"] for row in before["snapshot"]["members"]}
        if any(row["pid"] in old and row["start_ticks"] != old[row["pid"]]
               for row in snapshot["members"]):
            errors.append(prefix + "pid_reused")
        if kind == "vm" and group["rss_bytes"] < requested["vm_bytes"] // 2:
            errors.append(prefix + "rss_too_small")
    if current["vmstat"].get("oom_kill", 0) != oom_start:
        errors.append("oom_kill_observed")
    return errors


class SMTStress:
    def __init__(self, plan, output):
        self.plan = plan
        self.processes = []
        try:
            for worker in plan:
                with (output / ("stress-cpu%d-%s.log" % (worker["cpu"], worker["kind"]))).open("w") as log:
                    self.processes.append(subprocess.Popen(worker["argv"], stdout=log,
                        stderr=subprocess.STDOUT, start_new_session=True))
        except BaseException:
            self.terminate()
            raise

    @property
    def pid(self):
        return self.processes[0].pid

    @property
    def returncode(self):
        return [process.returncode for process in self.processes]

    def poll(self):
        for process in self.processes:
            result = process.poll()
            if result is not None:
                return result
        return None

    def snapshot(self):
        records = process_records()
        workers = []
        groups = {kind: {"pids": [], "ticks": 0, "rss_bytes": 0} for kind in ("far", "vm", "huge")}
        for worker, process in zip(self.plan, self.processes):
            snapshot = stress_snapshot(process.pid, records)
            workers.append({"cpu": worker["cpu"], "kind": worker["kind"],
                            "pid": process.pid, "returncode": process.poll(), "snapshot": snapshot})
            if worker["kind"] == "huge":
                try:
                    workers[-1]["ready"] = json.loads(Path(worker["ready"]).read_text())
                except (OSError, ValueError):
                    workers[-1]["ready"] = {}
            group = groups[worker["kind"]]
            measured = snapshot["groups"][worker["kind"]]
            group["pids"].extend(measured["pids"])
            group["ticks"] += measured["ticks"]
            group["rss_bytes"] += measured["rss_bytes"]
        return {"smt_workers": workers, "groups": groups, "vmstat": vmstat()}

    def terminate(self):
        failures = []
        for process in self.processes:
            try:
                terminate_stress(process)
            except (OSError, subprocess.TimeoutExpired) as error:
                failures.append(error)
            finally:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        if failures:
            raise failures[0]


def load_snapshot(process):
    return process.snapshot() if isinstance(process, SMTStress) else stress_snapshot(process.pid)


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


def snapshot_sources(source, output):
    source_files = {}
    for filename in ("arch/x86_pts/pts_retention.c", "arch/x86_pts/pts_retention_asm.S",
                     "arch/x86_pts/x86_trp.S", "arch/x86_pts/pts_retention.h",
                     "arch/x86_pts/pts_retention_chain.h",
                     "arch/x86_pts/pts_exec_scan.c", "arch/x86_pts/include/asm/pts_exec_scan.h",
                     "arch/x86_pts/pts.c", "arch/x86_pts/pts_overhead_blocks.c",
                     "arch/x86_pts/Kconfig",
                     "tools/pts/test_trp_retention_x86_runner.py", "tools/pts/test_trp_retention_x86.py",
                     "tools/pts/test_x86_scan.py", "tools/pts/trp-huge-far-branch-x86.c",
                     "tools/pts/test_trp_retention_x86_mixed.py",
                     "tools/pts/test_trp_retention_x86_smt.py", "tools/pts/trp-retention-x86.md",
                     "arch/x86_pts/Kbuild", "arch/x86_pts/include/asm/pts.h",
                     "arch/x86_pts/pts_test.c", "arch/Kconfig", "x86_build.sh",
                     "tools/pts/trp-retention-x86.py", "tools/pts/trp-retention-x86.sh",
                     "tools/pts/trp-retention-audit-x86.py"):
        path = source / filename
        if path.is_file():
            snapshot = output / "source" / filename
            snapshot.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, snapshot)
            source_files[filename] = sha256_file(snapshot)
    return source_files


def collect_manifest(args, topo, output):
    source = Path(args.source).resolve()
    option = getattr(args, "option", "both")
    stress_requested = option in ("multi", "both")
    stress_path = shutil.which(args.stress_ng) if stress_requested else None
    stress_binary = ({"path": str(Path(stress_path).resolve()),
                      "sha256": sha256_file(stress_path)} if stress_path else None)
    git = command_output(["git", "-C", str(source), "rev-parse", "HEAD"])
    diff = command_output(["git", "-C", str(source), "diff", "--binary", "HEAD"], timeout=60)
    patch = diff.get("output", "")
    (output / "source.diff").write_text(patch)
    source_files = snapshot_sources(source, output)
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
            "critical_audit": audit,
            "profile": {"cpu": args.cpu,
                        **({"smt_mode": 1, "smt_sibling": args.sibling_cpu}
                           if getattr(args, "smt_test", False) else {}),
                        "pages": 0 if option == "multi" else args.pages + getattr(args, "pages_2m", 0),
                        **({"pages_4k": args.pages, "pages_2m": args.pages_2m}
                           if option != "multi" and getattr(args, "pages_2m", 0) else {}),
                        "shuffle": 0 if option == "multi" else int(args.shuffle),
                        "seed": args.seed,
                        "leaf_bytes": 0 if option == "multi" or getattr(args, "pages_2m", 0) else args.leaf_bytes,
                        "local_pressure": 0 if option == "multi" else 1,
                        "option": option, "requested_seconds": args.seconds,
                        "requested_hours": getattr(args, "time", None)},
            "control_profile": requested_control_profile(args),
            "sampling_interval_seconds": args.poll,
            "health_limit": ("Periodic CPU-time/RSS sampling cannot prove absence of sub-sample gaps."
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


def x86_control_errors(controls, expected_coverage=None):
    errors = []
    exception = controls.get("control_exception")
    if not isinstance(exception, int) or exception < 1:
        errors.append("exception_recovery_control_missing")
    coverage = controls.get("control_coverage")
    extended = expected_coverage is not None or any(key in controls for key in (
        "control_coverage", "control_boundaries", "control_vector_expected", "control_vector_entries"))
    if extended:
        if coverage != "trp_idt_v1":
            errors.append("unknown_control_coverage")
        if expected_coverage is not None and coverage != expected_coverage:
            errors.append("control_coverage_mismatch")
        if controls.get("control_boundaries") != 2:
            errors.append("boundary_controls_incomplete")
        expected = controls.get("control_vector_expected")
        if (not isinstance(expected, int) or expected <= 0 or
                controls.get("control_vector_entries") != expected):
            errors.append("vector_controls_incomplete")
    return errors


def has_x86_controls(status):
    return status.get("detector_arch") == "x86_64" or any(key in status for key in (
        "control_coverage", "control_boundaries", "control_vector_expected", "control_vector_entries"))


def recovered_exception_accounting(status):
    """Only explicitly opted-in, fully accounted recoveries may continue."""
    count = status.get("unexpected_exceptions")
    active = status.get("trial_active")
    return (status.get("exception_policy") == "continue_recovered" and
            isinstance(count, int) and count >= 0 and active in (0, 1) and
            status.get("incomplete_or_unclassified") == count + active)


def evaluate(manifest, controls, final, observations, errors):
    """Conservative verdict; missing prerequisites never become a PASS."""
    fail, missing = list(errors), []
    profile = manifest.get("profile", {})
    option = profile.get("option", "both")
    if profile.get("smt_mode") == 1:
        missing.append("smt_exploratory_only")
        for key in ("smt_mode", "smt_sibling"):
            if final.get(key) != profile.get(key) or (controls or {}).get(key) != profile.get(key):
                fail.append("smt_profile_mismatch_" + key)
        if manifest.get("topology", {}).get("smt") != "enabled":
            fail.append("smt_profile_not_enabled")
        if option not in ("multi", "both"):
            fail.append("smt_profile_wrong_mode")
        if not observations or any(not sample.get("health", {}).get("smt_workers") for sample in observations):
            missing.append("smt_per_cpu_health_missing")
    elif final.get("smt_mode", 0) or (controls or {}).get("smt_mode", 0):
        fail.append("unexpected_smt_profile")
    if option not in RUN_OPTIONS:
        fail.append("unknown_run_option")
    if option == "multi":
        if (profile.get("local_pressure"), profile.get("pages"),
                profile.get("shuffle"), profile.get("leaf_bytes")) != (0, 0, 0, 0):
            fail.append("mode_profile_inconsistent")
    elif option in ("local", "both"):
        pages = profile.get("pages")
        if (profile.get("local_pressure") != 1 or
                not isinstance(pages, int) or not 1 <= pages <= 2064 or
                profile.get("shuffle") not in (0, 1) or
                profile.get("leaf_bytes") not in ((0,) if profile.get("pages_2m") else (4096, 2097152))):
            fail.append("mode_profile_inconsistent")
    if profile.get("pages_2m"):
        if (not 1 <= profile.get("pages_4k", 0) <= 2048 or
                not 1 <= profile["pages_2m"] <= 16 or
                profile["pages"] != profile["pages_4k"] + profile["pages_2m"]):
            fail.append("mixed_profile_inconsistent")
        fail.extend(mixed_leaf_errors(final, profile))
    fail.extend(mixed_leaf_errors(controls or {}, manifest.get("control_profile") or {}))
    if manifest.get("external_pressure_schema") == 2:
        plan = manifest.get("external_pressure_plan", [])
        if manifest.get("external_pressure_scope") == "all_non_victim_logical_cpus_v1":
            expected = sorted(manifest.get("background_cpus", []))
            if profile.get("smt_mode") == 1:
                expected = sorted(set(manifest.get("topology", {}).get("online", [])) - {profile.get("cpu")})
            for kind in ("far", "huge"):
                if not expected or sorted(row["cpu"] for row in plan if row["kind"] == kind) != expected:
                    fail.append("external_cpu_coverage_" + kind)
            vm = [row for row in plan if row["kind"] == "vm"]
            if len(vm) != 1 or vm[0].get("affinity") != expected:
                fail.append("external_vm_placement")
        huge = [row for row in plan if row["kind"] == "huge"]
        if not huge or not manifest.get("huge_far_helper_binary", {}).get("sha256"):
            fail.append("huge_far_evidence_missing")
        previous_health = None
        for sample in observations:
            health = sample.get("health", {})
            workers = health.get("smt_workers", [])
            if len(workers) != len(plan):
                fail.append("external_worker_evidence_missing")
                continue
            for worker, row in zip(plan, workers):
                if worker["kind"] == "huge":
                    fail.extend(huge_ready_errors(row.get("ready", {}), worker, row["pid"]))
            if previous_health:
                fail.extend(smt_health_errors(previous_health, health, plan,
                    previous_health.get("vmstat", {}).get("oom_kill", 0)))
            previous_health = health
    if option == "local":
        missing.append("multicore_pressure_not_requested")
    elif option == "multi":
        missing.append("local_itlb_pressure_not_requested")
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
        if final["decoy_detections"]:
            fail.append("decoy_detections")
        if recovered_exception_accounting(final):
            if final["unexpected_exceptions"]:
                missing.append("recovered_exception_trials_excluded")
        else:
            for key in ("unexpected_exceptions", "incomplete_or_unclassified"):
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
    if has_x86_controls(final) or has_x86_controls(controls or {}):
        fail.extend(x86_control_errors(controls or {}, final.get("control_coverage")))
    if any(key in final for key in (
            "control_coverage", "control_boundaries", "control_vector_expected", "control_vector_entries")):
        fail.extend(x86_control_errors(final))
    control_profile = manifest.get("control_profile")
    control_keys = ("cpu", "pages", "shuffle", "seed", "leaf_bytes", "local_pressure")
    if not isinstance(control_profile, dict) or any(key not in control_profile for key in control_keys):
        missing.append("control_profile_missing")
    elif controls:
        for key in control_keys:
            if controls.get(key) != control_profile[key]:
                fail.append("control_profile_mismatch_" + key)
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
    if audit.get("critical_sequence_preserved") is not True:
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
        for key in ("cpu", "pages", "shuffle", "seed", "leaf_bytes", "local_pressure"):
            if key in profile and final.get(key) != profile[key]:
                fail.append("kernel_profile_mismatch_" + key)
        if ("requested_seconds" in profile and
                final.get("seconds") != profile["requested_seconds"]):
            fail.append("kernel_profile_mismatch_seconds")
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
    requested_complete = bool(not fail and controls and controls.get("controls_ok") == 1 and
                              isinstance(final.get("n_main"), int) and final["n_main"] > 0 and
                              final.get("state") == "complete" and
                              elapsed >= profile.get("requested_seconds", 0) > 0)
    result = {"schema": 1, "requested_run_complete": requested_complete,
              "verdict": verdict, "failure_reasons": sorted(set(fail)),
              "incomplete_prerequisites": sorted(set(missing)), "final": final,
              "controls": controls, "elapsed_seconds": elapsed,
              "trial_rate": final.get("n_main", 0) / elapsed if elapsed else None,
              "health_samples": len(observations), "option": option,
              "platform": manifest.get("platform_description"),
              "profile": manifest.get("profile"),
              "external_pressure_plan": manifest.get("external_pressure_plan", []),
              "accounting_definition":
              "n_main=expected_rejects+decoy_detections; attempted=n_main+incomplete_or_unclassified; unexpected_exceptions is a subset of incomplete_or_unclassified"}
    if verdict == "PASS":
        result["supported_statement"] = ("With SMT %s, a 24-hour test observed no remapped-TRP execution over %d PTBR switches "
            "under same-core pre-entry instruction-translation pressure and concurrent CPU and memory pressure on other cores "
            "on %s." % ("not present" if manifest["topology"]["smt"] == "not_present" else "disabled",
                          final["n_main"], manifest["platform_description"]))
    else:
        result["supported_statement"] = "No 24-hour retention claim is supported by this run."
    return result


def write_summary(output, summary):
    save_json(output / "summary.json", summary)
    fields = ["verdict", "requested_run_complete", "elapsed_seconds", "trial_rate"] + list(COUNTERS) + ["pages_4k", "pages_2m", "verified_pages_4k", "verified_pages_2m"]
    with (output / "summary.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerow({key: summary.get(key, summary["final"].get(key, "")) for key in fields})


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
    command = "controls %d %d %d %d %d" % (
        args.cpu, args.pages, args.shuffle, args.seed, args.leaf_bytes)
    if getattr(args, "pages_2m", 0):
        if before.get("mixed_test_supported") != 1:
            raise RuntimeError("booted kernel does not support mixed leaf tests")
        command = "controls_mixed %d %d %d %d %d" % (
            args.cpu, args.pages, args.pages_2m, int(args.shuffle), args.seed)
    if getattr(args, "smt_test", False):
        if before.get("smt_test_supported") != 1:
            raise RuntimeError("booted kernel does not support explicit SMT tests")
        if getattr(args, "option", None) == "both" and before.get("smt_local_test_supported") != 1:
            raise RuntimeError("booted kernel does not support SMT with local pressure")
        command = command.replace("controls ", "controls_smt ", 1).replace(
            "controls_mixed ", "controls_mixed_smt ", 1) + " %d" % args.sibling_cpu
    if getattr(args, "pages_2m", 0) and before.get("chain_jump") != "absolute64_xor":
        raise RuntimeError("booted kernel lacks the absolute64 chain fix; reboot into the updated PTS kernel")
    write_command(args.sysfs, command)
    started = time.monotonic()
    while True:
        state = recorder.status(args.sysfs, "controls")
        if state.get("id") == before.get("id"):
            raise RuntimeError("kernel command did not start a new run")
        recorder.owned_id = state.get("id")
        if state["state"] in TERMINAL:
            if state["state"] != "complete" or state.get("controls_ok") != 1:
                raise RuntimeError("diagnostic controls did not pass: state=%s last_error=%s" %
                                   (state.get("state"), state.get("last_error")))
            if state.get("control_baseline", 0) < 1 or state.get("control_positive", 0) < 1 or (
                    state.get("control_positive") != state.get("control_expected")):
                raise RuntimeError("positive/baseline coverage counters are incomplete")
            require_control_profile(state, requested_control_profile(args))
            if has_x86_controls(state):
                errors = x86_control_errors(state)
                if errors:
                    raise RuntimeError(", ".join(errors))
            return state
        if time.monotonic() - started > args.control_timeout:
            raise RuntimeError("controls timed out")
        time.sleep(min(args.poll, 1))


def controls_only(args):
    if platform.machine() not in ("x86_64", "amd64") or os.geteuid() != 0:
        raise ValueError("controls requires root on the Intel x86-64 PTS target")
    prepare_topology(args, topology())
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
    if isinstance(process, SMTStress):
        process.terminate()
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
    if platform.machine() not in ("x86_64", "amd64"):
        raise ValueError("run requires an Intel x86-64 target; use collect for host metadata")
    if os.geteuid() != 0:
        raise ValueError("run requires root for the kernel sysfs interface")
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
    if not has_multi and args.vm_mib:
        raise ValueError("--vm-mib applies only with multi pressure")
    topo = topology()
    smt = prepare_topology(args, topo)
    cpus = ([smt["sibling"]] + smt["memory_cpus"] if smt else
            background_cpus(topo, args.cpu) if has_multi else [])
    smt_plan = None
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
    vm_bytes = 0
    stress_command = None
    if has_multi:
        smt_plan = external_pressure_plan(args, cpus, smt, available_memory(), output)
        manifest["external_pressure_schema"] = 2
        manifest["external_pressure_scope"] = "all_non_victim_logical_cpus_v1"
        manifest["external_pressure_plan"] = smt_plan
        helper = Path(args.huge_far_branch).resolve()
        manifest["huge_far_helper_binary"] = {"path": str(helper), "sha256": sha256_file(helper)}
        if smt:
            manifest["smt_layout"] = smt
            manifest["smt_stress_plan"] = smt_plan
            manifest["vm_bytes_per_worker"] = (args.vm_mib or 512) * 1024**2
        vm_bytes = sum(worker["vm_bytes"] for worker in smt_plan)
        stress_command = smt_plan
    manifest["stress_command"] = stress_command
    manifest["vm_bytes"] = vm_bytes
    save_json(output / "manifest.json", manifest)
    owner = proc_record(Path("/proc") / str(os.getpid()))
    save_json(output / "runner.json", {"pid": os.getpid(), "start_ticks": owner["start_ticks"],
                                      "sysfs": str(args.sysfs), "output": str(output)})
    controls, final, observations, errors = {}, {}, [], []
    process, run_id, main_started, last_health = None, None, None, None
    oom_start = vmstat().get("oom_kill", 0) if has_multi else None
    try:
        if has_multi:
            recorder.event("dependency_preflight", dependency="stress-ng", result=manifest["stress_ng"])
            require_stress_preflight(manifest["stress_ng"])
            if has_multi:
                probe = command_output([args.stress_ng, "--help"])
                recorder.event("dependency_preflight", dependency="far-branch", result=probe)
                if probe.get("returncode") != 0 or any(option not in probe.get("output", "")
                        for option in ("--far-branch ", "--far-branch-pages ")):
                    raise RuntimeError("stress_ng_far_branch_unavailable")
        controls = wait_controls(args, recorder)
        save_json(output / "controls.json", controls)
        if stop_requested:
            raise RuntimeError("runner_interrupted")
        previous = None
        if has_multi:
            process = SMTStress(smt_plan, output)
            recorder.event("stress_started", pid=process.pid, argv=smt_plan)
            previous = load_snapshot(process)
            # No main clock is running during background-load startup.
            deadline = time.monotonic() + args.stress_start_timeout
            while True:
                time.sleep(min(args.poll, 3))
                if process.poll() is not None:
                    raise RuntimeError("stress_ng_exited_during_startup")
                current = load_snapshot(process)
                problems = (smt_health_errors(previous, current, smt_plan, oom_start) if smt_plan else
                            health_errors(previous, current, cpus, len(cpus), vm_bytes, oom_start))
                recorder.event("stress_warmup", health=current, errors=problems)
                if not problems:
                    previous = current
                    break
                if stop_requested or time.monotonic() > deadline:
                    raise RuntimeError("stress_startup_not_healthy:" + ",".join(problems))
                previous = current
        else:
            recorder.event("stress_not_requested", option=option)
        if stop_requested:
            raise RuntimeError("runner_interrupted")
        if smt and smt_layout(topology(), args.cpu, args.sibling_cpu) != smt:
            raise RuntimeError("smt_topology_changed")
        before = read_status(args.sysfs)[1]
        write_command(args.sysfs, main_run_command(args))
        main_started = time.monotonic()
        last_health = main_started
        final = recorder.status(args.sysfs, "main")
        run_id = final.get("id")
        if run_id is None or run_id == before.get("id"):
            raise RuntimeError("main_command_did_not_start_new_run")
        require_kernel_profile(final, manifest["profile"])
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
            current = load_snapshot(process) if has_multi else {}
            problems = (smt_health_errors(previous, current, smt_plan, oom_start) if smt_plan else
                        health_errors(previous, current, cpus, len(cpus), vm_bytes, oom_start)
                        if has_multi else [])
            if smt:
                if smt_layout(topology(), args.cpu, args.sibling_cpu) != smt:
                    problems.append("smt_topology_changed")
            if has_multi and process.poll() is not None:
                problems.append("stress_ng_exited_before_main_finished")
            final = recorder.status(args.sysfs, "main")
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
                    max_sample_age=max(main_poll * 3, 10), require_stress=has_multi)
                if heartbeat:
                    print(heartbeat, flush=True)
                    next_heartbeat = heartbeat_deadline(main_started, time.monotonic())
            if final.get("state") in ("running", "complete") and mixed_leaf_errors(final, manifest["profile"]):
                raise RuntimeError("mixed_main_leaf_verification_failed")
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
        if process and process.poll() is not None:
            errors.append("external_worker_exited_before_cleanup")
            recorder.event("error", message="external_worker_exited_before_cleanup")
        terminate_stress(process)
        if isinstance(process, SMTStress) and any(code not in (0, -signal.SIGTERM)
                                                  for code in process.returncode):
            errors.append("external_worker_nonzero_exit")
            recorder.event("error", message="external_worker_nonzero_exit")
        if has_multi:
            recorder.event("stress_stopped", returncode=process.returncode if process else None)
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
    finished, stress_stopped = False, False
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
    if not finished or (requires_stress and not stress_stopped):
        errors.append("runner_log_not_finished")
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
                         require_stress=True):
    """Compact liveness line after a fresh, valid sample; no retention verdict."""
    current_ns = time.monotonic_ns()
    age = (current_ns - sample_monotonic_ns) / 1e9 if sample_monotonic_ns is not None else 0
    active = status.get("trial_active")
    pending = status.get("incomplete_or_unclassified")
    recovered = recovered_exception_accounting(status)
    if (errors or status.get("state") != "running" or
            (not recovered and ((active, pending) not in ((0, 0), (1, 1)) or
                                status.get("unexpected_exceptions") != 0)) or
            status.get("decoy_detections") != 0 or
            status.get("last_error") != 0 or age < 0 or age > max_sample_age):
        return None
    completed = status.get("n_main")
    if (not isinstance(completed, int) or completed <= 0 or
            status.get("expected_rejects") != completed or status.get("attempted") != completed + pending or
            (previous_n_main is not None and completed <= previous_n_main)):
        return None
    if require_stress:
        cpu = health.get("groups", {}).get("far" if "smt_workers" in health else "cpu", {})
        vm = health.get("groups", {}).get("vm", {})
        if not cpu.get("pids") or not vm.get("pids"):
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
        item.add_argument("--smt-test", action="store_true", help="explicit exploratory SMT profile; run supports --option=multi or both")
        item.add_argument("--sibling-cpu", type=int, help="online sibling for far-branch; auto-select only if unambiguous")
        item.add_argument("--far-branch-pages", type=int, help="4K far-branch page request per execution worker (default 1024)")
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
        item.add_argument("--pages-2m", type=int, default=0, help="additional verified local 2M leaves (0..16)")
        item.add_argument("--huge-far-pages", type=int, default=16, help="verified external 2M leaves per execution CPU (1..32)")
        item.add_argument("--huge-far-branch", default=str(
            script_directory.parents[1] / "build_x86_pts/trp-huge-far-branch-x86"))
        item.add_argument("--leaf-bytes", type=int, choices=(4096, 2097152), default=4096,
                          help="actual pressure mapping leaf size; unsupported mappings fail explicitly")
        item.add_argument("--shuffle", action="store_true")
        item.add_argument("--seed", type=int, default=1)
        item.add_argument("--poll", type=float, default=60,
                          help="internal health/status sampling seconds (default 60; 1..60)")
        item.add_argument("--vm-mib", type=int, default=0,
                          help="total memory for one VM worker in all modes (default 512 MiB)")
        item.add_argument("--source", default=str(default_source))
        item.add_argument("--compiler", default="gcc")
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
        if args.command in ("run", "controls", "collect"):
            validate_pressure_options(args)
        if args.command == "run":
            return run_experiment(args)
        if args.command == "controls":
            return controls_only(args)
        if args.command == "collect":
            if args.smt_test:
                prepare_topology(args, topology())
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
