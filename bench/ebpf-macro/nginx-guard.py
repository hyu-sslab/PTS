#!/usr/bin/env python3
"""Validate the PTS nginx instance immediately before each wrk invocation."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import stat
import sys
import tempfile
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from pathlib import PurePosixPath
from typing import Any


SCHEMA = "pts-nginx-exec-guard-v1"
PORT = 8089
PORT_HEX = f"{PORT:04X}"
PID_RE = re.compile(rb"^[1-9][0-9]*\n?$")
MASTER_CMDLINE_RE = re.compile(r"^nginx: master process .+")
ENDPOINT_RE = re.compile(
    rf"^(?:[0-9A-F]{{8}}|[0-9A-F]{{32}}):{PORT_HEX}$"
)
BOOT_ID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
    r"[0-9a-f]{4}-[0-9a-f]{12}$"
)
MAX_STATE_BYTES = 1024 * 1024
ENV_PREFIX = "PTS_NGINX_GUARD_"

TOP_LEVEL_FIELDS = {
    "schema",
    "expected_connections",
    "runs_per_connection",
    "expected_total_events",
    "nginx_executable",
    "nginx_uid",
    "nginx_pid_file",
    "wrapper_executable",
    "boot_id",
    "events",
}
EVENT_FIELDS = {
    "sequence",
    "connection",
    "run",
    "master_pid",
    "master_starttime_ticks",
    "master_cmdline",
    "listener_owner_pids",
    "listener_endpoints",
    "checked_at",
    "checked_monotonic_ns",
}


class GuardError(RuntimeError):
    """The live nginx instance or state does not satisfy the benchmark contract."""


def fail(message: str) -> None:
    raise GuardError(message)


def strict_json_load(text: str) -> Any:
    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                fail(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    try:
        return json.loads(text, object_pairs_hook=reject_duplicates)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        fail(f"invalid guard state JSON: {error}")


def require_exact_int(value: Any, label: str, *, positive: bool = False) -> int:
    if type(value) is not int:
        fail(f"{label} must be an integer")
    if positive and value <= 0:
        fail(f"{label} must be positive")
    return value


def require_exact_str(value: Any, label: str) -> str:
    if type(value) is not str or not value:
        fail(f"{label} must be a non-empty string")
    return value


def canonical_regular_executable(path_text: str, label: str) -> Path:
    path = Path(path_text)
    if not path.is_absolute():
        fail(f"{label} must be an absolute path: {path}")
    try:
        canonical = path.resolve(strict=True)
        info = canonical.stat()
    except OSError as error:
        fail(f"cannot resolve {label}: {path}: {error}")
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o111 == 0:
        fail(f"{label} is not an executable regular file: {canonical}")
    return canonical


def canonical_path_text(path_text: str, label: str) -> Path:
    pure = PurePosixPath(path_text)
    if (
        not pure.is_absolute()
        or pure.as_posix() != path_text
        or any(part in {"", ".", ".."} for part in pure.parts)
    ):
        fail(f"{label} is not a canonical absolute path: {path_text!r}")
    return Path(path_text)


def resolve_invoked_executable(path_text: str, label: str) -> Path:
    path = Path(path_text)
    try:
        canonical = path.resolve(strict=True)
        info = canonical.stat()
    except OSError as error:
        fail(f"cannot resolve {label}: {path}: {error}")
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o111 == 0:
        fail(f"{label} is not an executable regular file: {canonical}")
    return canonical


def canonical_regular_file(path_text: str, label: str) -> Path:
    path = Path(path_text)
    if not path.is_absolute():
        fail(f"{label} must be an absolute path: {path}")
    try:
        canonical = path.resolve(strict=True)
        info = canonical.stat()
    except OSError as error:
        fail(f"cannot resolve {label}: {path}: {error}")
    if not stat.S_ISREG(info.st_mode):
        fail(f"{label} is not a regular file: {canonical}")
    return canonical


def parse_connections(text: str) -> list[int]:
    if not re.fullmatch(r"[1-9][0-9]*(?:,[1-9][0-9]*)*", text):
        fail(f"invalid connection list: {text!r}")
    values = [int(value) for value in text.split(",")]
    if len(values) != len(set(values)):
        fail("connection list contains duplicates")
    return values


def read_boot_id() -> str:
    try:
        value = Path("/proc/sys/kernel/random/boot_id").read_text(
            encoding="ascii"
        ).strip()
    except OSError as error:
        fail(f"cannot read kernel boot_id: {error}")
    if not BOOT_ID_RE.fullmatch(value):
        fail(f"invalid kernel boot_id: {value!r}")
    return value


def read_status_uids(pid: int) -> tuple[int, int, int, int]:
    try:
        lines = Path(f"/proc/{pid}/status").read_text(
            encoding="ascii", errors="strict"
        ).splitlines()
    except (OSError, UnicodeError) as error:
        fail(f"cannot read process UID: pid={pid}: {error}")
    for line in lines:
        if line.startswith("Uid:"):
            fields = line.split()
            if len(fields) != 5 or any(not value.isdigit() for value in fields[1:]):
                break
            return tuple(int(value) for value in fields[1:])  # type: ignore[return-value]
    fail(f"invalid Uid field in /proc/{pid}/status")


def read_process_executable(pid: int) -> Path:
    try:
        target = os.readlink(f"/proc/{pid}/exe")
        path = Path(target)
        if target.endswith(" (deleted)"):
            fail(f"process executable was deleted: pid={pid}: {target}")
        return path.resolve(strict=True)
    except OSError as error:
        fail(f"cannot resolve process executable: pid={pid}: {error}")


def read_process_cmdline(pid: int) -> str:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError as error:
        fail(f"cannot read process cmdline: pid={pid}: {error}")
    first = raw.split(b"\0", 1)[0]
    try:
        value = first.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        fail(f"master cmdline is not UTF-8: pid={pid}: {error}")
    if not MASTER_CMDLINE_RE.fullmatch(value):
        fail(f"process is not an nginx master: pid={pid}: cmdline={value!r}")
    return value


def read_process_starttime(pid: int) -> int:
    try:
        text = Path(f"/proc/{pid}/stat").read_text(
            encoding="ascii", errors="strict"
        )
    except (OSError, UnicodeError) as error:
        fail(f"cannot read process starttime: pid={pid}: {error}")
    closing = text.rfind(")")
    if closing < 0:
        fail(f"invalid /proc stat comm field: pid={pid}")
    fields = text[closing + 1 :].split()
    # fields[0] is process stat field 3 (state); starttime is field 22.
    if len(fields) <= 19 or not fields[19].isdigit():
        fail(f"invalid process starttime field: pid={pid}")
    value = int(fields[19])
    if value <= 0:
        fail(f"non-positive process starttime: pid={pid}")
    return value


def read_master_pid(pid_file: Path, expected_uid: int) -> int:
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = -1
    try:
        descriptor = os.open(pid_file, flags)
        info = os.fstat(descriptor)
    except OSError as error:
        fail(f"cannot open nginx pidfile: {pid_file}: {error}")
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        os.close(descriptor)
        fail(f"nginx pidfile is not a regular non-symlink: {pid_file}")
    if info.st_uid != expected_uid:
        os.close(descriptor)
        fail(
            "nginx pidfile owner mismatch: "
            f"path={pid_file} uid={info.st_uid} expected={expected_uid}"
        )
    try:
        with os.fdopen(descriptor, "rb", closefd=True) as stream:
            descriptor = -1
            raw = stream.read(65)
    except OSError as error:
        fail(f"cannot read nginx pidfile: {pid_file}: {error}")
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    if not PID_RE.fullmatch(raw):
        fail(f"nginx pidfile must contain one strict positive PID: {pid_file}")
    return int(raw.rstrip(b"\n"))


def listener_inodes_and_endpoints() -> tuple[set[str], list[str]]:
    inodes: set[str] = set()
    endpoints: set[str] = set()
    for table in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
        try:
            lines = table.read_text(encoding="ascii", errors="strict").splitlines()[1:]
        except (OSError, UnicodeError) as error:
            fail(f"cannot read TCP listener table {table}: {error}")
        for line in lines:
            fields = line.split()
            if len(fields) < 10 or fields[3] != "0A":
                continue
            try:
                address, port_hex = fields[1].rsplit(":", 1)
                port = int(port_hex, 16)
            except (ValueError, IndexError):
                fail(f"malformed TCP table row in {table}: {line!r}")
            if port != PORT:
                continue
            inode = fields[9]
            endpoint = f"{address.upper()}:{port_hex.upper()}"
            if not inode.isdigit() or not ENDPOINT_RE.fullmatch(endpoint):
                fail(f"malformed TCP 8089 listener row in {table}: {line!r}")
            inodes.add(inode)
            endpoints.add(endpoint)
    if not inodes:
        fail(f"no TCP listener exists on port {PORT}")
    return inodes, sorted(endpoints)


def listener_owners(
    inodes: set[str], expected_executable: Path, expected_uid: int
) -> tuple[list[int], dict[str, set[int]]]:
    socket_re = re.compile(r"^socket:\[([0-9]+)\]$")
    inode_owners: dict[str, set[int]] = {inode: set() for inode in inodes}
    owners: set[int] = set()
    try:
        proc_entries = list(Path("/proc").iterdir())
    except OSError as error:
        fail(f"cannot enumerate /proc: {error}")
    for proc in proc_entries:
        if not proc.name.isdigit():
            continue
        pid = int(proc.name)
        try:
            fds = list((proc / "fd").iterdir())
        except OSError:
            continue
        owned_inodes: set[str] = set()
        for fd in fds:
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            match = socket_re.fullmatch(target)
            if match and match.group(1) in inodes:
                owned_inodes.add(match.group(1))
        if not owned_inodes:
            continue
        executable = read_process_executable(pid)
        if executable != expected_executable:
            fail(
                "TCP 8089 listener executable mismatch: "
                f"pid={pid} actual={executable} expected={expected_executable}"
            )
        uids = read_status_uids(pid)
        if any(uid != expected_uid for uid in uids):
            fail(
                "TCP 8089 listener UID mismatch: "
                f"pid={pid} uids={uids} expected={expected_uid}"
            )
        owners.add(pid)
        for inode in owned_inodes:
            inode_owners[inode].add(pid)
    unresolved = sorted(inode for inode, pids in inode_owners.items() if not pids)
    if unresolved:
        fail(f"TCP 8089 listener has unresolved owner inodes: {','.join(unresolved)}")
    if not owners:
        fail("TCP 8089 listener has no process owners")
    return sorted(owners), inode_owners


def inspect_live_nginx(
    nginx_executable: Path, pid_file: Path, expected_uid: int
) -> dict[str, Any]:
    master_pid = read_master_pid(pid_file, expected_uid)
    master_executable = read_process_executable(master_pid)
    if master_executable != nginx_executable:
        fail(
            "nginx master executable mismatch: "
            f"pid={master_pid} actual={master_executable} expected={nginx_executable}"
        )
    master_uids = read_status_uids(master_pid)
    if any(uid != expected_uid for uid in master_uids):
        fail(
            "nginx master UID mismatch: "
            f"pid={master_pid} uids={master_uids} expected={expected_uid}"
        )
    cmdline = read_process_cmdline(master_pid)
    starttime = read_process_starttime(master_pid)

    inodes, endpoints = listener_inodes_and_endpoints()
    owner_pids, _ = listener_owners(inodes, nginx_executable, expected_uid)
    if master_pid not in owner_pids:
        fail(
            "nginx pidfile master is not a TCP 8089 listener owner: "
            f"master={master_pid} owners={owner_pids}"
        )

    # Close PID-reuse and pidfile replacement races before recording the event.
    if read_master_pid(pid_file, expected_uid) != master_pid:
        fail("nginx master pidfile changed during guard validation")
    if read_process_executable(master_pid) != nginx_executable:
        fail("nginx master executable changed during guard validation")
    if read_status_uids(master_pid) != master_uids:
        fail("nginx master UID changed during guard validation")
    if read_process_cmdline(master_pid) != cmdline:
        fail("nginx master cmdline changed during guard validation")
    if read_process_starttime(master_pid) != starttime:
        fail("nginx master starttime changed during guard validation")

    return {
        "master_pid": master_pid,
        "master_starttime_ticks": starttime,
        "master_cmdline": cmdline,
        "listener_owner_pids": owner_pids,
        "listener_endpoints": endpoints,
    }


def parse_connection(command: list[str], wrapper: Path) -> int:
    if len(command) != 6 or command[1:4] != ["-d", "90s", "-c"]:
        fail(f"unexpected PTS nginx wrapper argv: {command!r}")
    if command[0] != f"./{wrapper.name}":
        fail(
            "unexpected PTS nginx wrapper invocation: "
            f"actual={command[0]!r} expected='./{wrapper.name}'"
        )
    if command[5:] != ["https://127.0.0.1:8089/test.html"]:
        fail(f"unexpected PTS nginx target URL or extra arguments: {command!r}")
    if not command[4].isdigit() or int(command[4]) <= 0:
        fail(f"invalid wrk connection argument: {command[4]!r}")
    try:
        cwd = Path.cwd().resolve(strict=True)
    except OSError as error:
        fail(f"cannot resolve guard working directory: {error}")
    if cwd != wrapper.parent:
        fail(f"PTS nginx working directory mismatch: actual={cwd} expected={wrapper.parent}")
    return int(command[4])


def expected_state(
    connections: list[int],
    runs_per_connection: int,
    nginx_executable: Path,
    expected_uid: int,
    pid_file: Path,
    wrapper: Path,
    boot_id: str,
) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "expected_connections": connections,
        "runs_per_connection": runs_per_connection,
        "expected_total_events": len(connections) * runs_per_connection,
        "nginx_executable": str(nginx_executable),
        "nginx_uid": expected_uid,
        "nginx_pid_file": str(pid_file),
        "wrapper_executable": str(wrapper),
        "boot_id": boot_id,
        "events": [],
    }


def parse_timestamp(value: str, label: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as error:
        fail(f"{label} is not an ISO-8601 timestamp: {error}")
    if parsed.tzinfo is None:
        fail(f"{label} has no timezone")
    return parsed


def validate_state(
    state: Any, expected: dict[str, Any], *, require_complete: bool
) -> list[dict[str, Any]]:
    if type(state) is not dict or set(state) != TOP_LEVEL_FIELDS:
        fail("guard state top-level field set mismatch")
    for field in TOP_LEVEL_FIELDS - {"events"}:
        if state[field] != expected[field]:
            fail(
                f"guard state contract mismatch: field={field} "
                f"actual={state[field]!r} expected={expected[field]!r}"
            )
    events = state["events"]
    if type(events) is not list:
        fail("guard state events must be a list")
    total = expected["expected_total_events"]
    if len(events) > total:
        fail(f"guard state has too many events: {len(events)} > {total}")
    if require_complete and len(events) != total:
        fail(f"guard state is incomplete: events={len(events)} expected={total}")

    connections = expected["expected_connections"]
    runs = expected["runs_per_connection"]
    last_monotonic_ns: int | None = None
    group_identity: tuple[int, int] | None = None
    seen_group_identities: set[tuple[int, int]] = set()
    group_live_signature: tuple[str, tuple[int, ...], tuple[str, ...]] | None = None
    for offset, event in enumerate(events):
        if type(event) is not dict or set(event) != EVENT_FIELDS:
            fail(f"guard event field set mismatch: sequence={offset + 1}")
        group = offset // runs
        run = offset % runs + 1
        connection = connections[group]
        require_exact_int(event["sequence"], "event sequence", positive=True)
        require_exact_int(event["connection"], "event connection", positive=True)
        require_exact_int(event["run"], "event run", positive=True)
        if (
            event["sequence"] != offset + 1
            or event["connection"] != connection
            or event["run"] != run
        ):
            fail(
                "guard event order mismatch: "
                f"offset={offset} event={event['connection']}/{event['run']} "
                f"expected={connection}/{run}"
            )
        master_pid = require_exact_int(
            event["master_pid"], "event master_pid", positive=True
        )
        starttime = require_exact_int(
            event["master_starttime_ticks"],
            "event master_starttime_ticks",
            positive=True,
        )
        cmdline = require_exact_str(event["master_cmdline"], "event master_cmdline")
        if not MASTER_CMDLINE_RE.fullmatch(cmdline):
            fail(f"guard event master cmdline is invalid: sequence={offset + 1}")

        owners = event["listener_owner_pids"]
        if (
            type(owners) is not list
            or not owners
            or any(type(pid) is not int or pid <= 0 for pid in owners)
            or owners != sorted(set(owners))
            or master_pid not in owners
        ):
            fail(f"guard event listener owner PIDs are invalid: sequence={offset + 1}")
        endpoints = event["listener_endpoints"]
        if (
            type(endpoints) is not list
            or not endpoints
            or any(type(value) is not str or not ENDPOINT_RE.fullmatch(value) for value in endpoints)
            or endpoints != sorted(set(endpoints))
        ):
            fail(f"guard event listener endpoints are invalid: sequence={offset + 1}")
        parse_timestamp(
            require_exact_str(event["checked_at"], "event checked_at"),
            "event checked_at",
        )
        checked_monotonic_ns = require_exact_int(
            event["checked_monotonic_ns"],
            "event checked_monotonic_ns",
            positive=True,
        )
        if (
            last_monotonic_ns is not None
            and checked_monotonic_ns <= last_monotonic_ns
        ):
            fail(
                "guard event monotonic timestamps are not increasing: "
                f"sequence={offset + 1}"
            )
        last_monotonic_ns = checked_monotonic_ns

        identity = (master_pid, starttime)
        live_signature = (cmdline, tuple(owners), tuple(endpoints))
        if run == 1:
            if identity in seen_group_identities:
                fail(
                    "connection reused an earlier nginx master: "
                    f"connection={connection} identity={identity}"
                )
            seen_group_identities.add(identity)
            group_identity = identity
            group_live_signature = live_signature
        elif identity != group_identity:
            fail(
                "nginx master changed within one connection: "
                f"connection={connection} run={run} "
                f"actual={identity} expected={group_identity}"
            )
        elif live_signature != group_live_signature:
            fail(
                "nginx listener ownership changed within one connection: "
                f"connection={connection} run={run}"
            )
    return events


def read_state_file(
    path: Path, *, allow_empty: bool, expected_uid: int | None = None
) -> Any | None:
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = -1
    try:
        descriptor = os.open(path, flags)
        info = os.fstat(descriptor)
    except OSError as error:
        fail(f"cannot open guard state: {path}: {error}")
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
        os.close(descriptor)
        fail(f"guard state is not a regular non-symlink: {path}")
    if info.st_nlink != 1:
        os.close(descriptor)
        fail(f"guard state must have exactly one link: {path}")
    if expected_uid is not None and info.st_mode & 0o077:
        os.close(descriptor)
        fail(f"guard state has group/other permissions: {path}")
    if expected_uid is not None and info.st_uid != expected_uid:
        os.close(descriptor)
        fail(
            "guard state owner mismatch: "
            f"path={path} uid={info.st_uid} expected={expected_uid}"
        )
    if info.st_size > MAX_STATE_BYTES:
        os.close(descriptor)
        fail(f"guard state is too large: {info.st_size} bytes")
    try:
        with os.fdopen(descriptor, "rb", closefd=True) as stream:
            descriptor = -1
            raw = stream.read(MAX_STATE_BYTES + 1)
    except OSError as error:
        fail(f"cannot read guard state: {path}: {error}")
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    if len(raw) > MAX_STATE_BYTES:
        fail(f"guard state grew too large while reading: {len(raw)} bytes")
    if not raw:
        if allow_empty:
            return None
        fail("guard state is empty")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        fail(f"guard state is not UTF-8: {error}")
    return strict_json_load(text)


def atomic_write_bytes(path: Path, payload: bytes, label: str) -> None:
    descriptor = -1
    temporary = ""
    try:
        descriptor, temporary = tempfile.mkstemp(
            prefix=f".{path.name}.tmp.", dir=path.parent
        )
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb", closefd=True) as stream:
            descriptor = -1
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = ""
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except OSError as error:
        fail(f"cannot publish {label} atomically: {path}: {error}")
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if temporary:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def atomic_write_state(path: Path, state_value: dict[str, Any]) -> None:
    payload = (
        json.dumps(
            state_value,
            ensure_ascii=True,
            indent=2,
            sort_keys=True,
            separators=(",", ": "),
        )
        + "\n"
    ).encode("utf-8")
    if len(payload) > MAX_STATE_BYTES:
        fail(f"new guard state is too large: {len(payload)} bytes")
    atomic_write_bytes(path, payload, "guard state")


def open_lock(path: Path, expected_uid: int) -> int:
    flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags, 0o600)
        info = os.fstat(descriptor)
    except OSError as error:
        fail(f"cannot open guard state lock: {path}: {error}")
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_mode & 0o077
        or info.st_uid != expected_uid
    ):
        os.close(descriptor)
        fail(
            "guard state lock identity mismatch: "
            f"path={path} uid={info.st_uid} expected={expected_uid}"
        )
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
    except OSError as error:
        os.close(descriptor)
        fail(f"cannot lock guard state: {path}: {error}")
    return descriptor


def runtime_guard(
    args: argparse.Namespace,
    expected: dict[str, Any],
    state_path: Path,
    wrapper: Path,
    command: list[str],
) -> None:
    if os.getuid() != args.uid or os.geteuid() != args.uid:
        fail(
            "guard must run as the benchmark UID: "
            f"uid={os.getuid()} euid={os.geteuid()} expected={args.uid}"
        )
    if not command:
        fail("guard wrapper command is missing")
    actual_wrapper = resolve_invoked_executable(command[0], "actual wrapper")
    if actual_wrapper != wrapper:
        fail(
            "PTS wrapper executable mismatch: "
            f"actual={actual_wrapper} expected={wrapper}"
        )
    connection = parse_connection(command, wrapper)
    lock_path = Path(f"{state_path}.lock")
    descriptor = open_lock(lock_path, args.uid)
    try:
        state = read_state_file(
            state_path, allow_empty=True, expected_uid=args.uid
        )
        if state is None:
            state = expected
        events = validate_state(state, expected, require_complete=False)
        if len(events) >= expected["expected_total_events"]:
            fail("guard received an unexpected extra wrk invocation")
        offset = len(events)
        expected_connection = expected["expected_connections"][
            offset // expected["runs_per_connection"]
        ]
        expected_run = offset % expected["runs_per_connection"] + 1
        if connection != expected_connection:
            fail(
                "wrk connection order mismatch: "
                f"actual={connection} expected={expected_connection} "
                f"sequence={offset + 1}"
            )
        live = inspect_live_nginx(
            Path(expected["nginx_executable"]),
            Path(expected["nginx_pid_file"]),
            expected["nginx_uid"],
        )
        event = {
            "sequence": offset + 1,
            "connection": connection,
            "run": expected_run,
            **live,
            "checked_at": datetime.now(timezone.utc).isoformat(
                timespec="microseconds"
            ),
            "checked_monotonic_ns": time.monotonic_ns(),
        }
        state["events"].append(event)
        validate_state(state, expected, require_complete=False)
        atomic_write_state(state_path, state)
    finally:
        os.close(descriptor)
    os.execv(str(wrapper), command)


class GuardArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        fail(message)


def env_default(name: str) -> str | None:
    return os.environ.get(f"{ENV_PREFIX}{name}")


def build_parser() -> argparse.ArgumentParser:
    parser = GuardArgumentParser()
    parser.add_argument("--validate-state", action="store_true")
    parser.add_argument("--state", default=env_default("STATE"))
    parser.add_argument(
        "--nginx-executable", default=env_default("NGINX_EXECUTABLE")
    )
    parser.add_argument("--nginx-pid-file", default=env_default("PID_FILE"))
    parser.add_argument("--uid", default=env_default("UID"), type=int)
    parser.add_argument("--wrapper", default=env_default("WRAPPER"))
    parser.add_argument("--connections", default=env_default("CONNECTIONS"))
    parser.add_argument(
        "--runs-per-connection", default=env_default("RUNS"), type=int
    )
    parser.add_argument("command", nargs=argparse.REMAINDER)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    required = {
        "state": args.state,
        "nginx-executable": args.nginx_executable,
        "nginx-pid-file": args.nginx_pid_file,
        "uid": args.uid,
        "wrapper": args.wrapper,
        "connections": args.connections,
        "runs-per-connection": args.runs_per_connection,
    }
    missing = [name for name, value in required.items() if value is None]
    if missing:
        fail("missing required guard settings: " + ",".join(missing))
    if args.uid < 0:
        fail("UID must be non-negative")
    if args.runs_per_connection <= 0:
        fail("runs-per-connection must be positive")
    connections = parse_connections(args.connections)
    if args.validate_state:
        nginx_executable = canonical_path_text(
            args.nginx_executable, "nginx executable"
        )
        wrapper = canonical_path_text(args.wrapper, "PTS nginx wrapper")
    else:
        nginx_executable = canonical_regular_executable(
            args.nginx_executable, "nginx executable"
        )
        wrapper = canonical_regular_executable(
            args.wrapper, "PTS nginx wrapper"
        )
    pid_file = canonical_path_text(args.nginx_pid_file, "nginx pidfile")
    state_path = Path(args.state)
    if not state_path.is_absolute():
        fail(f"guard state must be an absolute path: {state_path}")
    try:
        state_parent = state_path.parent.resolve(strict=True)
    except OSError as error:
        fail(f"cannot resolve guard state parent: {state_path.parent}: {error}")
    state_path = state_parent / state_path.name
    if not args.validate_state:
        try:
            parent_info = state_parent.stat()
        except OSError as error:
            fail(f"cannot stat guard state parent: {state_parent}: {error}")
        if (
            not stat.S_ISDIR(parent_info.st_mode)
            or parent_info.st_uid != args.uid
            or parent_info.st_mode & 0o077
        ):
            fail(
                "guard state parent identity/permissions mismatch: "
                f"path={state_parent} uid={parent_info.st_uid} "
                f"mode={stat.S_IMODE(parent_info.st_mode):04o}"
            )
    validation_state: Any | None = None
    if args.validate_state:
        validation_state = read_state_file(state_path, allow_empty=False)
        if type(validation_state) is not dict:
            fail("guard state top-level value must be an object")
        boot_id = require_exact_str(
            validation_state.get("boot_id"), "guard state boot_id"
        )
        if not BOOT_ID_RE.fullmatch(boot_id):
            fail(f"invalid guard state boot_id: {boot_id!r}")
    else:
        boot_id = read_boot_id()
    expected = expected_state(
        connections,
        args.runs_per_connection,
        nginx_executable,
        args.uid,
        pid_file,
        wrapper,
        boot_id,
    )
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if args.validate_state:
        if command:
            fail("--validate-state does not accept a wrapper command")
        events = validate_state(
            validation_state, expected, require_complete=True
        )
        identities: list[str] = []
        for offset in range(0, len(events), args.runs_per_connection):
            event = events[offset]
            identities.append(
                f"{event['master_pid']}:{event['master_starttime_ticks']}"
            )
        print("validation=OK")
        print(f"schema={SCHEMA}")
        print(f"events={len(events)}")
        print(
            "connections="
            + ",".join(str(connection) for connection in connections)
        )
        print(f"runs_per_connection={args.runs_per_connection}")
        print("master_identities=" + ",".join(identities))
        return 0
    runtime_guard(args, expected, state_path, wrapper, command)
    return 0


def record_runtime_failure() -> None:
    path_text = os.environ.get(f"{ENV_PREFIX}FAILURE_STATUS")
    if not path_text:
        return
    path = Path(path_text)
    if not path.is_absolute():
        raise GuardError(f"failure status path is not absolute: {path}")
    parent = path.parent.resolve(strict=True)
    atomic_write_bytes(parent / path.name, b"125\n", "PTS failure status")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except GuardError as error:
        status_error = None
        if "--validate-state" not in sys.argv[1:]:
            try:
                record_runtime_failure()
            except GuardError as write_error:
                status_error = write_error
        print(f"nginx-guard: ERROR: {error}", file=sys.stderr)
        if status_error is not None:
            print(
                f"nginx-guard: ERROR: cannot record PTS failure: {status_error}",
                file=sys.stderr,
            )
        raise SystemExit(1)
    except Exception as error:  # Defensive: PTS ignores the raw child exit code.
        status_error = None
        if "--validate-state" not in sys.argv[1:]:
            try:
                record_runtime_failure()
            except GuardError as write_error:
                status_error = write_error
        print(
            f"nginx-guard: INTERNAL ERROR: {type(error).__name__}: {error}",
            file=sys.stderr,
        )
        traceback.print_exc(file=sys.stderr)
        if status_error is not None:
            print(
                f"nginx-guard: ERROR: cannot record PTS failure: {status_error}",
                file=sys.stderr,
            )
        raise SystemExit(1)
